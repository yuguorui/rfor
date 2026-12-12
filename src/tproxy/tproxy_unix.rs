use anyhow::{anyhow, Context, Result};
use socket2::{SockAddr, SockRef};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;

use tracing::{error, info, warn, debug};

use crate::{rules::prepare_socket_bypass_mangle, utils::ToV6SockAddr, get_settings};
use crate::stats::UDP_STATS;
use std::{collections::hash_map, sync::Arc, time::Instant};

use super::common;
use super::common::{canonical_ipv6, is_udp_peer_closed, unmap_ipv4_mapped};

#[cfg(target_os = "freebsd")]
use super::ipfw_freebsd;

#[cfg(target_os = "openbsd")]
use super::pf_openbsd;

// OpenBSD exposes these as ancillary-data options but the libc crate does not
// currently define them.
#[cfg(target_os = "openbsd")]
const IP_RECVDSTPORT: i32 = 33;
#[cfg(target_os = "openbsd")]
const IPV6_RECVDSTPORT: i32 = 64;

fn setup_sockopt_int(fd: i32, level: i32, option: i32, value: i32) -> std::io::Result<()> {
    let ret = unsafe {
        nix::libc::setsockopt(
            fd,
            level,
            option,
            &value as *const _ as *const nix::libc::c_void,
            std::mem::size_of_val(&value) as nix::libc::socklen_t,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn setup_raw_bindany(fd: i32, is_v4: bool) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        if is_v4 {
            setup_sockopt_int(fd, nix::libc::SOL_IP, nix::libc::IP_TRANSPARENT, 1)
        } else {
            setup_sockopt_int(fd, nix::libc::SOL_IPV6, nix::libc::IPV6_TRANSPARENT, 1)
        }
    }
    #[cfg(target_os = "openbsd")]
    {
        let _ = is_v4;
        setup_sockopt_int(fd, nix::libc::SOL_SOCKET, nix::libc::SO_BINDANY, 1)
    }
    #[cfg(target_os = "freebsd")]
    {
        if is_v4 {
            setup_sockopt_int(fd, nix::libc::IPPROTO_IP, nix::libc::IP_BINDANY, 1)
        } else {
            setup_sockopt_int(fd, nix::libc::IPPROTO_IPV6, nix::libc::IPV6_BINDANY, 1)
        }
    }
}

/// Relay an upstream UDP `ECONNREFUSED` back to the LAN client as a spoofed-source
/// ICMPv4 (Type 3 Code 3) or ICMPv6 (Type 1 Code 4) Port Unreachable packet so
/// QUIC/UDP clients fail fast instead of waiting for handshake timeout.
async fn send_icmp_port_unreachable(
    source_sockaddr: std::net::SocketAddr,
    target_sockaddr: std::net::SocketAddr,
    orig_payload: &[u8],
) {
    use nix::libc;
    use std::net::{IpAddr, SocketAddr};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let client = unmap_ipv4_mapped(source_sockaddr);
    let server = unmap_ipv4_mapped(target_sockaddr);

    let (domain, proto, is_v4, icmp_pkt) = match (client, server) {
        (SocketAddr::V4(c4), SocketAddr::V4(s4)) => (
            libc::AF_INET,
            libc::IPPROTO_ICMP,
            true,
            common::build_icmp_port_unreachable_v4(c4, s4, orig_payload),
        ),
        (SocketAddr::V6(c6), SocketAddr::V6(s6)) => (
            libc::AF_INET6,
            libc::IPPROTO_ICMPV6,
            false,
            common::build_icmp_port_unreachable_v6(c6, s6, orig_payload),
        ),
        _ => return,
    };

    let owned_fd = unsafe {
        let fd = libc::socket(
            domain,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            proto,
        );
        if fd < 0 {
            debug!(
                "failed to open raw ICMP socket for port unreachable ({} -> {}): {}",
                server,
                client,
                std::io::Error::last_os_error()
            );
            return;
        }
        OwnedFd::from_raw_fd(fd)
    };
    let raw_fd = owned_fd.as_raw_fd();

    if let Err(err) = setup_raw_bindany(raw_fd, is_v4) {
        debug!("failed to set bindany on raw ICMP socket: {}", err);
        return;
    }
    if let Err(err) =
        crate::rules::prepare_socket_bypass_mangle_for_addr(raw_fd, Some(client.ip())).await
    {
        debug!("failed to mark raw ICMP socket: {}", err);
        return;
    }

    let bind_addr = socket2::SockAddr::from(SocketAddr::new(server.ip(), 0));
    let dst_addr = socket2::SockAddr::from(SocketAddr::new(
        match client.ip() {
            IpAddr::V4(ip) => IpAddr::V4(ip),
            IpAddr::V6(ip) => IpAddr::V6(ip),
        },
        0,
    ));

    let rc = unsafe {
        if libc::bind(
            raw_fd,
            bind_addr.as_ptr() as *const libc::sockaddr,
            bind_addr.len(),
        ) < 0
        {
            debug!(
                "failed to bind raw ICMP socket to {}: {}",
                server.ip(),
                std::io::Error::last_os_error()
            );
            return;
        }
        libc::sendto(
            raw_fd,
            icmp_pkt.as_ptr() as *const libc::c_void,
            icmp_pkt.len(),
            0,
            dst_addr.as_ptr() as *const libc::sockaddr,
            dst_addr.len(),
        )
    };
    if rc < 0 {
        debug!(
            "failed to send ICMP port unreachable {} -> {}: {}",
            server,
            client,
            std::io::Error::last_os_error()
        );
    } else {
        debug!(
            "sent ICMP port unreachable {} -> {} ({} bytes)",
            server, client, rc
        );
    }
}

fn setup_iptransparent_opts(sock: &SockRef) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let fd = sock.as_raw_fd();

    #[cfg(target_os = "linux")]
    {
        setup_sockopt_int(fd, nix::libc::SOL_IP, nix::libc::IP_TRANSPARENT, 1)?;
        if let Err(err) = setup_sockopt_int(fd, nix::libc::SOL_IPV6, nix::libc::IPV6_TRANSPARENT, 1)
        {
            if err.raw_os_error() != Some(nix::libc::ENOPROTOOPT) {
                return Err(err);
            }
        }
        return Ok(());
    }

    #[cfg(target_os = "openbsd")]
    return setup_sockopt_int(fd, nix::libc::SOL_SOCKET, nix::libc::SO_BINDANY, 1);

    #[cfg(target_os = "freebsd")]
    {
        let local_addr = sock.local_addr()?.as_socket().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::Unsupported, "socket has no IP address")
        })?;
        let (level, option) = match local_addr.ip() {
            std::net::IpAddr::V4(_) => (nix::libc::IPPROTO_IP, nix::libc::IP_BINDANY),
            std::net::IpAddr::V6(_) => (nix::libc::IPPROTO_IPV6, nix::libc::IPV6_BINDANY),
        };
        setup_sockopt_int(fd, level, option, 1)
    }
}

fn setup_udp_orig_dst_opts(fd: i32, is_ipv6: bool) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        setup_sockopt_int(fd, nix::libc::SOL_IP, nix::libc::IP_RECVORIGDSTADDR, 1)?;
        if is_ipv6 {
            setup_sockopt_int(fd, nix::libc::SOL_IPV6, nix::libc::IPV6_RECVORIGDSTADDR, 1)?;
        }
    }
    #[cfg(target_os = "freebsd")]
    if is_ipv6 {
        setup_sockopt_int(fd, nix::libc::IPPROTO_IPV6, nix::libc::IPV6_ORIGDSTADDR, 1)?;
        let _ = setup_sockopt_int(fd, nix::libc::IPPROTO_IP, nix::libc::IP_ORIGDSTADDR, 1);
    } else {
        setup_sockopt_int(fd, nix::libc::IPPROTO_IP, nix::libc::IP_ORIGDSTADDR, 1)?;
    }
    #[cfg(target_os = "openbsd")]
    if is_ipv6 {
        setup_sockopt_int(fd, nix::libc::IPPROTO_IPV6, nix::libc::IPV6_RECVPKTINFO, 1)?;
        setup_sockopt_int(fd, nix::libc::IPPROTO_IPV6, IPV6_RECVDSTPORT, 1)?;
    } else {
        setup_sockopt_int(fd, nix::libc::IPPROTO_IP, nix::libc::IP_RECVDSTADDR, 1)?;
        setup_sockopt_int(fd, nix::libc::IPPROTO_IP, IP_RECVDSTPORT, 1)?;
    }
    Ok(())
}

fn new_tproxy_listener_socket(
    addr: std::net::SocketAddr,
    sock_type: socket2::Type,
) -> Result<socket2::Socket> {
    use socket2::{Domain, Socket};

    let socket = Socket::new(Domain::for_address(addr), sock_type, None)?;
    socket.set_nonblocking(true)?;
    socket.set_reuse_address(true)?;
    #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    setup_iptransparent_opts(&SockRef::from(&socket))
        .context("failed to set transparent socket option")?;
    Ok(socket)
}

fn bind_tcp_listener(addr: std::net::SocketAddr) -> Result<TcpListener> {
    let socket = new_tproxy_listener_socket(addr, socket2::Type::STREAM)?;
    socket.bind(&SockAddr::from(addr))?;
    socket.listen(1024)?;
    Ok(TcpListener::from_std(socket.into())?)
}

fn bind_udp_listener(addr: std::net::SocketAddr) -> Result<UdpSocket> {
    use std::os::unix::io::AsRawFd;

    let socket = new_tproxy_listener_socket(addr, socket2::Type::DGRAM)?;
    setup_udp_orig_dst_opts(socket.as_raw_fd(), addr.is_ipv6())
        .context("failed to set UDP original-destination option")?;
    crate::utils::tune_udp_socket_buffers(
        &SockRef::from(&socket),
        crate::utils::UDP_LISTENER_SOCKBUF_BYTES,
    );
    socket.bind(&SockAddr::from(addr))?;
    Ok(UdpSocket::from_std(socket.into())?)
}

fn parse_tproxy_listen(listen_addr: &str) -> Result<std::net::SocketAddr> {
    let address: std::net::SocketAddr = listen_addr
        .parse()
        .context("invalid tproxy-listen address")?;
    if address.port() == 0 {
        return Err(anyhow!("tproxy-listen port must not be 0"));
    }
    Ok(address)
}

fn listener_addrs(listen_addr: &str, disable_ipv6: bool) -> Result<Vec<std::net::SocketAddr>> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    let address = parse_tproxy_listen(listen_addr)?;
    let port = address.port();

    if cfg!(target_os = "openbsd") {
        // PF divert-to addresses the loopback socket explicitly; only the port is used.
        let mut addrs = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)];
        if !disable_ipv6 {
            addrs.push(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port));
        }
        Ok(addrs)
    } else if cfg!(target_os = "freebsd") && address.is_ipv6() && address.ip().is_unspecified() {
        let mut addrs = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)];
        if !disable_ipv6 {
            addrs.push(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port));
        }
        Ok(addrs)
    } else {
        let _ = (disable_ipv6, port);
        Ok(vec![address])
    }
}

pub async fn tproxy_worker() -> Result<()> {
    let (listen_addr, udp_enable, disable_ipv6, udp_max_sessions) = {
        let settings = get_settings().read().await;
        let Some(listen_addr) = settings.tproxy_listen.clone() else {
            return Ok(());
        };
        (
            listen_addr,
            settings.udp_enable,
            settings.disable_ipv6,
            settings.udp_max_sessions,
        )
    };
    let parsed_listen = parse_tproxy_listen(&listen_addr)?;

    // Bind and configure all listeners before installing firewall rules so
    // diverted packets never hit an unbound port during startup.
    let mut listeners = Vec::new();
    for address in listener_addrs(&listen_addr, disable_ipv6)? {
        let tcp = bind_tcp_listener(address)?;
        let udp = if udp_enable {
            Some(bind_udp_listener(address)?)
        } else {
            None
        };
        listeners.push((address, tcp, udp));
    }

    if let Err(err) = environment_setup(parsed_listen).await {
        clean_environment().await.unwrap_or(());
        return Err(err);
    }

    let mut tasks = tokio::task::JoinSet::new();
    for (address, tcp, udp) in listeners {
        tasks.spawn(accept_socket_loop(tcp, address));
        if let Some(udp) = udp {
            tasks.spawn(udp_socket_loop(udp, address, udp_max_sessions));
        }
    }
    info!("tproxy listen: {}", listen_addr);

    let result = loop {
        match tasks.join_next().await {
            Some(Ok(Ok(()))) => continue,
            Some(Ok(Err(err))) => break Err(err),
            Some(Err(err)) => {
                break Err(anyhow!("tproxy task failed: {}", err))
            }
            None => break Ok(()),
        }
    };

    let cleanup_res = clean_environment().await;
    tasks.abort_all();
    cleanup_res?;
    result
}

pub(crate) fn is_self_listener_target(
    target: std::net::SocketAddr,
    listen_addr: std::net::SocketAddr,
) -> bool {
    let canonical = |ip: std::net::IpAddr| match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(v6)),
        v4 => v4,
    };
    if target.port() != listen_addr.port() {
        return false;
    }
    let target_ip = canonical(target.ip());
    let listen_ip = canonical(listen_addr.ip());
    if listen_ip.is_unspecified() {
        target_ip.is_loopback()
            || target_ip.is_unspecified()
            || is_local_ip(target_ip).unwrap_or(false)
    } else {
        target_ip == listen_ip
    }
}

async fn accept_socket_loop(
    listener: TcpListener,
    listen_addr: std::net::SocketAddr,
) -> Result<()> {
    loop {
        match listener.accept().await {
            Ok((mut socket, peer_addr)) => {
                tokio::spawn(async move {
                    let local_addr = match socket.local_addr() {
                        Ok(addr) => addr,
                        Err(err) => {
                            error!("failed to get TPROXY destination address: {}", err);
                            return;
                        }
                    };
                    if is_self_listener_target(local_addr, listen_addr) {
                        debug!(
                            "tproxy tcp: dropping direct connection to listener itself ({} -> {})",
                            peer_addr, local_addr
                        );
                        return;
                    }
                    if let Err(e) = handle_tcp(&mut socket, peer_addr, local_addr).await {
                        error!(
                            "TCP connection failed: {} -> {}, error: {:#}",
                            peer_addr, local_addr, e
                        );
                    }
                });
            }
            Err(e) => warn!("couldn't get client: {:?}", e),
        }
    }
}

fn parse_sockaddr_storage(
    sockaddr_storage: &nix::libc::sockaddr_storage,
    namelen: nix::libc::socklen_t,
) -> std::io::Result<std::net::SocketAddr> {
    if namelen == 0
        || (namelen as usize) > std::mem::size_of::<nix::libc::sockaddr_storage>()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid msg_namelen: {namelen}"),
        ));
    }
    unsafe { socket2::SockAddr::new(*sockaddr_storage, namelen) }
        .as_socket()
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "failed to parse sockaddr_storage.",
            )
        })
}

#[cfg(not(target_os = "openbsd"))]
fn parse_cmsg_orig_dst_addr(msghdr: &nix::libc::msghdr) -> std::io::Result<std::net::SocketAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    let min_hdr_len = unsafe { nix::libc::CMSG_LEN(0) as usize };
    let v4_min_len = unsafe {
        nix::libc::CMSG_LEN(std::mem::size_of::<nix::libc::sockaddr_in>() as u32) as usize
    };
    let v6_min_len = unsafe {
        nix::libc::CMSG_LEN(std::mem::size_of::<nix::libc::sockaddr_in6>() as u32) as usize
    };

    let mut cmsgptr = unsafe { nix::libc::CMSG_FIRSTHDR(msghdr) };
    if cmsgptr.is_null() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "no control message is valid.",
        ));
    }

    while !cmsgptr.is_null() {
        let header = unsafe { &*cmsgptr };
        let cmsg_len = header.cmsg_len as usize;
        if cmsg_len < min_hdr_len {
            break;
        }
        let cmsg_data = unsafe { nix::libc::CMSG_DATA(cmsgptr) } as *const nix::libc::c_uchar;

        if header.cmsg_level == nix::libc::IPPROTO_IP
            && header.cmsg_type == nix::libc::IP_ORIGDSTADDR
            && cmsg_len >= v4_min_len
        {
            // SAFETY: cmsg_data points to a sufficiently large sockaddr_in in the
            // control buffer, as checked above. read_unaligned avoids assuming
            // CMSG_DATA's alignment.
            let addr =
                unsafe { std::ptr::read_unaligned(cmsg_data as *const nix::libc::sockaddr_in) };
            let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
            let port = u16::from_be(addr.sin_port);
            if port == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "original IPv4 destination port is 0.",
                ));
            }
            return Ok(SocketAddr::new(IpAddr::V4(ip), port).to_ipv6_sockaddr());
        }

        if header.cmsg_level == nix::libc::IPPROTO_IPV6
            && header.cmsg_type == nix::libc::IPV6_ORIGDSTADDR
            && cmsg_len >= v6_min_len
        {
            // SAFETY: same as above, for sockaddr_in6.
            let addr =
                unsafe { std::ptr::read_unaligned(cmsg_data as *const nix::libc::sockaddr_in6) };
            let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
            let port = u16::from_be(addr.sin6_port);
            if port == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "original IPv6 destination port is 0.",
                ));
            }
            return Ok(SocketAddr::new(IpAddr::V6(ip), port).to_ipv6_sockaddr());
        }

        cmsgptr = unsafe { nix::libc::CMSG_NXTHDR(msghdr, cmsgptr) };
    }

    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "no target sockaddr received.",
    ))
}

#[cfg(target_os = "openbsd")]
fn parse_openbsd_orig_dst_addr(
    msghdr: &nix::libc::msghdr,
) -> std::io::Result<std::net::SocketAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    let min_hdr_len = unsafe { nix::libc::CMSG_LEN(0) as usize };
    let mut ipv4 = None;
    let mut ipv4_port = None;
    let mut ipv6 = None;
    let mut ipv6_port = None;

    let mut cmsgptr = unsafe { nix::libc::CMSG_FIRSTHDR(msghdr) };
    while !cmsgptr.is_null() {
        let header = unsafe { &*cmsgptr };
        let cmsg_len = header.cmsg_len as usize;
        if cmsg_len < min_hdr_len {
            break;
        }
        let data = unsafe { nix::libc::CMSG_DATA(cmsgptr) } as *const nix::libc::c_uchar;

        if header.cmsg_level == nix::libc::IPPROTO_IP
            && header.cmsg_type == nix::libc::IP_RECVDSTADDR
            && cmsg_len
                >= unsafe {
                    nix::libc::CMSG_LEN(std::mem::size_of::<nix::libc::in_addr>() as u32) as usize
                }
        {
            let addr = unsafe { std::ptr::read_unaligned(data as *const nix::libc::in_addr) };
            ipv4 = Some(Ipv4Addr::from(u32::from_be(addr.s_addr)));
        } else if header.cmsg_level == nix::libc::IPPROTO_IP
            && header.cmsg_type == IP_RECVDSTPORT
            && cmsg_len >= unsafe { nix::libc::CMSG_LEN(2) as usize }
        {
            let port = unsafe { std::ptr::read_unaligned(data as *const u16) };
            ipv4_port = Some(u16::from_be(port));
        } else if header.cmsg_level == nix::libc::IPPROTO_IPV6
            && header.cmsg_type == nix::libc::IPV6_PKTINFO
            && cmsg_len
                >= unsafe {
                    nix::libc::CMSG_LEN(std::mem::size_of::<nix::libc::in6_pktinfo>() as u32) as usize
                }
        {
            let info = unsafe { std::ptr::read_unaligned(data as *const nix::libc::in6_pktinfo) };
            ipv6 = Some(Ipv6Addr::from(info.ipi6_addr.s6_addr));
        } else if header.cmsg_level == nix::libc::IPPROTO_IPV6
            && header.cmsg_type == IPV6_RECVDSTPORT
            && cmsg_len >= unsafe { nix::libc::CMSG_LEN(2) as usize }
        {
            let port = unsafe { std::ptr::read_unaligned(data as *const u16) };
            ipv6_port = Some(u16::from_be(port));
        }

        cmsgptr = unsafe { nix::libc::CMSG_NXTHDR(msghdr, cmsgptr) };
    }

    if let (Some(addr), Some(port)) = (ipv4, ipv4_port) {
        if port == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "OpenBSD original IPv4 destination port is 0.",
            ));
        }
        return Ok(SocketAddr::new(IpAddr::V4(addr), port));
    }
    if let (Some(addr), Some(port)) = (ipv6, ipv6_port) {
        if port == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "OpenBSD original IPv6 destination port is 0.",
            ));
        }
        return Ok(SocketAddr::new(IpAddr::V6(addr), port));
    }

    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "no OpenBSD original destination address/port received.",
    ))
}

#[derive(Debug, PartialEq, Eq)]
enum RecvMsgOutcome {
    Packet {
        size: usize,
        source: std::net::SocketAddr,
        target: std::net::SocketAddr,
    },
    /// Drained a batch of empty (0-byte) or malformed packets; yield cooperatively and continue.
    SkippedBatch,
    /// Persistent unaddressed zero-byte reads (`SHUT_RD` / closed socket).
    Eof,
}

fn parse_orig_dst_addr(msghdr: &nix::libc::msghdr) -> std::io::Result<std::net::SocketAddr> {
    #[cfg(target_os = "openbsd")]
    {
        Ok(parse_openbsd_orig_dst_addr(msghdr)?.to_ipv6_sockaddr())
    }
    #[cfg(not(target_os = "openbsd"))]
    {
        parse_cmsg_orig_dst_addr(msghdr)
    }
}

/// Non-blocking `recvmsg` wrapper for TPROXY/divert UDP listeners.
///
/// Empty (0-byte) UDP datagrams and packets with missing/truncated/invalid
/// control metadata are skipped in-place (up to `MAX_SKIP_BATCH`) so a single
/// 0-byte or malformed datagram never terminates `udp_socket_loop` or `rfor`.
fn recvmsg_wrapper(fd: i32, buffer: &mut [u8]) -> std::io::Result<RecvMsgOutcome> {
    const MAX_SKIP_BATCH: usize = 64;
    let mut skipped = 0usize;
    let mut unaddressed_zeros = 0usize;

    loop {
        let mut iovec_buffer = nix::libc::iovec {
            iov_base: buffer.as_mut_ptr() as *mut nix::libc::c_void,
            iov_len: buffer.len(),
        };
        let mut control = [0u8; 0x200];
        let mut source_storage: nix::libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut msghdr: nix::libc::msghdr = unsafe { std::mem::zeroed() };
        msghdr.msg_name = &mut source_storage as *mut _ as *mut nix::libc::c_void;
        msghdr.msg_namelen =
            std::mem::size_of::<nix::libc::sockaddr_storage>() as nix::libc::socklen_t;
        msghdr.msg_iov = &mut iovec_buffer;
        msghdr.msg_iovlen = 1;
        msghdr.msg_control = control.as_mut_ptr() as *mut nix::libc::c_void;
        msghdr.msg_controllen = control.len() as _;
        msghdr.msg_flags = 0;

        let ret = unsafe { nix::libc::recvmsg(fd, &mut msghdr, 0) };
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }

        if ret == 0 {
            if msghdr.msg_namelen == 0 || source_storage.ss_family == 0 {
                unaddressed_zeros += 1;
                if unaddressed_zeros >= 2 {
                    return Ok(RecvMsgOutcome::Eof);
                }
            } else {
                unaddressed_zeros = 0;
                debug!("tproxy udp: ignoring 0-byte datagram");
            }
        } else if (msghdr.msg_flags & nix::libc::MSG_CTRUNC) != 0 {
            unaddressed_zeros = 0;
            debug!("tproxy udp: dropping datagram with truncated control message (MSG_CTRUNC)");
        } else {
            unaddressed_zeros = 0;
            match parse_sockaddr_storage(&source_storage, msghdr.msg_namelen)
                .and_then(|src| Ok((src.to_ipv6_sockaddr(), parse_orig_dst_addr(&msghdr)?)))
            {
                Ok((source, target)) => {
                    return Ok(RecvMsgOutcome::Packet {
                        size: ret as usize,
                        source,
                        target,
                    });
                }
                Err(err) => {
                    debug!("tproxy udp: dropping datagram with invalid metadata: {}", err);
                }
            }
        }

        skipped += 1;
        if skipped >= MAX_SKIP_BATCH {
            return Ok(RecvMsgOutcome::SkippedBatch);
        }
    }
}

fn is_fatal_udp_listener_error(err: &std::io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(nix::libc::EBADF | nix::libc::ENOTSOCK)
    )
}

async fn udp_socket_loop(
    udp_socket: UdpSocket,
    listen_addr: std::net::SocketAddr,
    max_sessions: crate::settings::SessionLimit,
) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    use tokio::io::Interest;

    let r = Arc::new(udp_socket);
    let mut buffer = vec![0u8; 0x10000];
    let mut last_err_log: Option<Instant> = None;

    loop {
        let ready = r.ready(Interest::READABLE).await?;
        match r.try_io(Interest::READABLE, || {
            recvmsg_wrapper(r.as_raw_fd(), &mut buffer)
        }) {
            Ok(RecvMsgOutcome::Packet {
                size,
                source: source_sockaddr,
                target: target_sockaddr,
            }) => {
                if is_self_listener_target(target_sockaddr, listen_addr) {
                    debug!(
                        "tproxy udp: dropping datagram addressed to listener itself ({} -> {})",
                        source_sockaddr, target_sockaddr
                    );
                    continue;
                }
                let prefilled_data = bytes::Bytes::copy_from_slice(&buffer[..size]);
                let Some(session) = common::dispatch_udp_session(
                    source_sockaddr,
                    target_sockaddr,
                    prefilled_data,
                    max_sessions,
                ) else {
                    continue;
                };

                info!(
                    "udp relay: create tunnel {:?} <-> {:?} (active sessions: {})",
                    source_sockaddr, target_sockaddr, session.active_sessions
                );

                tokio::spawn(async move {
                    let result = relay_udp_packet(
                        session.packet_rx,
                        source_sockaddr,
                        target_sockaddr,
                    )
                    .await;
                    drop(session.lease);

                    if let Err(e) = result {
                        error!("Failed to relay udp packet: {}", e);
                    }
                });
            }
            Ok(RecvMsgOutcome::SkippedBatch) => {
                tokio::task::yield_now().await;
            }
            Ok(RecvMsgOutcome::Eof) => {
                warn!("tproxy udp listener reached EOF, stopping listener loop");
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if ready.is_read_closed() {
                    warn!("tproxy udp listener read closed, stopping listener loop");
                    return Ok(());
                }
            }
            Err(e) if is_fatal_udp_listener_error(&e) => {
                return Err(e.into());
            }
            Err(e) => {
                let now = Instant::now();
                if last_err_log.map_or(true, |prev| now.duration_since(prev).as_secs() >= 5) {
                    warn!("tproxy udp recvmsg transient error (continuing): {}", e);
                    last_err_log = Some(now);
                }
                if matches!(
                    e.raw_os_error(),
                    Some(nix::libc::ENOBUFS | nix::libc::ENOMEM)
                ) {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                } else {
                    tokio::task::yield_now().await;
                }
            }
        }
    }
}

fn udp_native_sockaddr(addr: std::net::SocketAddr, disable_ipv6: bool) -> std::net::SocketAddr {
    if disable_ipv6 {
        unmap_ipv4_mapped(addr)
    } else {
        native_sockaddr(addr)
    }
}

/// FreeBSD and OpenBSD bind transparent reply sockets in the target's native
/// family. Internal rfor addresses use IPv4-mapped IPv6, so unmap them before
/// bind or connect on an AF_INET socket.
pub(crate) fn native_sockaddr(addr: std::net::SocketAddr) -> std::net::SocketAddr {
    #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
    if let std::net::SocketAddr::V6(v6) = addr {
        if let Some(v4) = v6.ip().to_ipv4_mapped() {
            return std::net::SocketAddr::V4(std::net::SocketAddrV4::new(v4, v6.port()));
        }
    }
    addr
}

async fn udp_socket_bind_to_any_with_flag(
    bind_sockaddr: std::net::SocketAddr,
    disable_ipv6: bool,
) -> Result<tokio::net::UdpSocket> {
    use nix::libc;
    use std::os::fd::AsRawFd;
    use std::os::fd::FromRawFd;
    use std::os::fd::OwnedFd;
    use tokio::net::UdpSocket;

    #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
    let bind_sockaddr = native_sockaddr(bind_sockaddr);

    // Linux historically uses an IPv6 socket even for IPv4 targets so that the
    // reply socket can carry both address families. On the BSDs, keeping the
    // target's native family avoids IPv4-mapped-address edge cases in the
    // transparent bind options.
    #[cfg(target_os = "linux")]
    let bind_sockaddr = if disable_ipv6 {
        unmap_ipv4_mapped(bind_sockaddr)
    } else {
        bind_sockaddr.to_ipv6_sockaddr()
    };

    let domain = if cfg!(any(target_os = "freebsd", target_os = "openbsd")) {
        if bind_sockaddr.is_ipv4() {
            libc::AF_INET
        } else {
            libc::AF_INET6
        }
    } else if disable_ipv6 {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };

    let owned_fd = unsafe {
        let fd = libc::socket(
            domain,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK,
            0,
        );
        if fd < 0 {
            return Err(anyhow!(
                "failed to create socket: {}",
                std::io::Error::last_os_error()
            ));
        }
        // Take ownership immediately so Drop closes the fd on any error below
        OwnedFd::from_raw_fd(fd)
    };

    setup_iptransparent_opts(&SockRef::from(&owned_fd))
        .map_err(|err| anyhow!("failed to set transparent bind option: {}", err))?;

    unsafe {
        let raw_fd = owned_fd.as_raw_fd();

        let ret = libc::setsockopt(
            raw_fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &1 as *const _ as *const libc::c_void,
            std::mem::size_of::<i32>() as u32,
        );
        if ret < 0 {
            return Err(anyhow!(
                "failed to set SO_REUSEADDR: {}",
                std::io::Error::last_os_error()
            ));
        }

        // Allow multiple connected transparent reply sockets for the same
        // target address/port. This is required for concurrent DNS clients;
        // the connected remote addresses still provide the demultiplex key.
        #[cfg(any(target_os = "openbsd", target_os = "freebsd"))]
        {
            let ret = libc::setsockopt(
                raw_fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEPORT,
                &1 as *const _ as *const libc::c_void,
                std::mem::size_of::<i32>() as u32,
            );
            if ret < 0 {
                return Err(anyhow!(
                    "failed to set SO_REUSEPORT: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }

        let addr = socket2::SockAddr::from(bind_sockaddr);
        let addr_len = addr.len();
        let addr_stor = addr.as_storage();
        let ret = libc::bind(
            raw_fd,
            &addr_stor as *const _ as *const libc::sockaddr,
            addr_len as libc::socklen_t,
        );
        if ret < 0 {
            return Err(anyhow!(
                "failed to bind to target address {}: {}",
                bind_sockaddr,
                std::io::Error::last_os_error()
            ));
        }
    }
    let source_socket =
        UdpSocket::from_std(std::net::UdpSocket::from(owned_fd))?;
    crate::utils::tune_udp_socket_buffers(
        &SockRef::from(&source_socket),
        crate::utils::UDP_SESSION_SOCKBUF_BYTES,
    );
    prepare_socket_bypass_mangle(source_socket.as_raw_fd()).await?;
    return Ok(source_socket);
}

async fn relay_udp_packet(
    mut packet_rx: mpsc::Receiver<bytes::Bytes>,
    source_sockaddr: std::net::SocketAddr,
    target_sockaddr: std::net::SocketAddr,
) -> Result<()> {
    let settings = get_settings().read().await;
    let udp_fullcone = settings.udp_fullcone;
    let udp_timeout = settings.udp_timeout;
    let fullcone_max_sockets = settings.udp_fullcone_max_sockets;
    let fullcone_socket_timeout = settings.udp_fullcone_socket_timeout;
    let fullcone_rate_limit = settings.udp_fullcone_rate_limit;
    let disable_ipv6 = settings.disable_ipv6;
    let dns_drop_nxdomain = matches!(
        settings.drop_reply.dns,
        crate::settings::DnsDropReply::Nxdomain
    );
    drop(settings);

    // A native AF_INET socket cannot use an IPv4-mapped IPv6 address.
    let wire_target = udp_native_sockaddr(target_sockaddr, disable_ipv6);

    let (target_socket, dst_addr, sniffed_proto, buffered_packets, is_proxy) =
        match common::prepare_udp_route(
            &mut packet_rx,
            source_sockaddr,
            target_sockaddr,
            wire_target,
            dns_drop_nxdomain,
        )
        .await?
        {
            common::UdpRouteOutcome::Empty => return Ok(()),
            common::UdpRouteOutcome::Dropped { nxdomain_reply, .. } => {
                // Reply from the original DNS server's address, like the normal
                // relay path does with source_socket.
                if let Some(resp) = nxdomain_reply {
                    match udp_socket_bind_to_any_with_flag(target_sockaddr, disable_ipv6).await {
                        Ok(sock) => {
                            if let Err(e) = sock
                                .send_to(
                                    &resp,
                                    udp_native_sockaddr(source_sockaddr, disable_ipv6),
                                )
                                .await
                            {
                                debug!("failed to send NXDOMAIN response: {}", e);
                            }
                        }
                        Err(e) => debug!("failed to bind NXDOMAIN reply socket: {}", e),
                    }
                }
                return Ok(());
            }
            common::UdpRouteOutcome::Ready {
                target_socket,
                dst_addr,
                sniffed_proto,
                buffered_packets,
                is_proxy,
                ..
            } => (target_socket, dst_addr, sniffed_proto, buffered_packets, is_proxy),
        };

    // Prepare the intermediate socket which is connected to the source, which should bind to the target address,
    // and pretend to be the target.
    let source_socket = udp_socket_bind_to_any_with_flag(target_sockaddr, disable_ipv6).await?;
    let native_source = udp_native_sockaddr(source_sockaddr, disable_ipv6);
    source_socket
        .connect(native_source)
        .await
        .with_context(|| {
            format!(
                "failed to connect transparent reply socket {} -> {}",
                target_sockaddr, native_source
            )
        })?;

    // Preserve sniffed domain names (e.g. QUIC SNI) for SOCKS5 upstreams while keeping
    // DNS queries addressed to the original DNS server IP (`wire_target`).
    let send_target = if sniffed_proto == Some(crate::sniffer::SniffedProtocol::Dns) {
        crate::rules::TargetAddr::Ip(wire_target)
    } else {
        dst_addr.clone()
    };

    // Keep a small sample of the latest client UDP payload so we can quote it in
    // an ICMP/ICMPv6 Port Unreachable reply if the upstream peer rejects with ECONNREFUSED.
    let mut last_client_payload: Vec<u8> = buffered_packets
        .last()
        .map(|p| p[..p.len().min(64)].to_vec())
        .unwrap_or_default();

    // Send all buffered packets (including the initial packet)
    for packet in &buffered_packets {
        if let Err(e) = target_socket
            .send_to(packet, &send_target)
            .await
        {
            if is_udp_peer_closed(&e) {
                send_icmp_port_unreachable(source_sockaddr, target_sockaddr, packet).await;
                return Ok(());
            }
            return Err(e.into());
        }

        // Track packet bytes
        UDP_STATS.add_bytes(packet.len() as u64);
    }

    // FullconeSocketEntry: tracks socket with its last activity time for LRU eviction
    struct FullconeSocketEntry {
        socket: UdpSocket,
        last_active: Instant,
    }

    let mut socket_sets = hash_map::HashMap::<std::net::SocketAddr, FullconeSocketEntry>::new();
    let mut rate_limiter = common::FullconeRateLimiter::new(fullcone_rate_limit);

    // Apply the shorter DNS timeout only after the payload has been identified
    // as DNS; do not infer the protocol from the destination port.
    let timeout = common::udp_session_timeout(sniffed_proto, udp_timeout);
    let socket_idle_timeout = fullcone_socket_timeout.as_duration();
    let mut last_active = tokio::time::Instant::now();
    let sleep = tokio::time::sleep_until(last_active + timeout);
    tokio::pin!(sleep);

    // Cleanup interval for stale fullcone sockets (every 10 seconds)
    let cleanup_interval = tokio::time::interval(std::time::Duration::from_secs(10));
    tokio::pin!(cleanup_interval);

    const BUFFER_SIZE: usize = 0x10000;
    const UDP_BURST_BATCH: usize = 32;
    let mut dst_buffer = vec![0u8; BUFFER_SIZE];
    let mut src_buffer = vec![0u8; BUFFER_SIZE];
    loop {
        tokio::select! {
            // Handle packets forwarded from other tasks via channel
            Some(first_packet) = packet_rx.recv() => {
                let mut batch_bytes = 0u64;
                let mut closed = false;
                let mut next_pkt = Some(first_packet);
                for i in 0..UDP_BURST_BATCH {
                    let packet = if i == 0 {
                        next_pkt.take().unwrap()
                    } else {
                        match packet_rx.try_recv() {
                            Ok(p) => p,
                            Err(_) => break,
                        }
                    };
                    last_client_payload.clear();
                    last_client_payload.extend_from_slice(&packet[..packet.len().min(64)]);
                    match target_socket.send_to(&packet, &send_target).await {
                        Ok(_) => {
                            batch_bytes += packet.len() as u64;
                            debug!("udp relay (forwarded): {:?} -> {} with bytes {}",
                                   source_sockaddr, &dst_addr, packet.len());
                        }
                        Err(e) if is_udp_peer_closed(&e) => {
                            debug!(
                                "udp target {:?} refused forwarded packet (ECONNREFUSED), relaying ICMP port unreachable",
                                target_sockaddr
                            );
                            send_icmp_port_unreachable(
                                source_sockaddr,
                                target_sockaddr,
                                &last_client_payload,
                            )
                            .await;
                            closed = true;
                            break;
                        }
                        Err(e) => {
                            error!("Failed to send forwarded udp packet to target: {}", e);
                        }
                    }
                }
                if batch_bytes > 0 {
                    UDP_STATS.add_bytes(batch_bytes);
                    last_active = tokio::time::Instant::now();
                }
                if closed {
                    break;
                }
            },
            data = common::recv_udp_connected(&source_socket, &mut src_buffer) => {
                match data {
                    Ok(0) => {
                        debug!(
                            "udp relay closing session for {} on source socket EOF",
                            target_sockaddr
                        );
                        break;
                    }
                    Ok(size) => {
                        last_active = tokio::time::Instant::now();
                        last_client_payload.clear();
                        last_client_payload.extend_from_slice(&src_buffer[..size.min(64)]);
                        match target_socket.send_to(&src_buffer[..size], &send_target).await {
                            Ok(_) => {
                                UDP_STATS.add_bytes(size as u64);
                                debug!("udp relay: {:?} -> {} with bytes {}", source_sockaddr, &dst_addr, size);
                            }
                            Err(e) if is_udp_peer_closed(&e) => {
                                debug!(
                                    "udp target {:?} refused packet (ECONNREFUSED), relaying ICMP port unreachable",
                                    target_sockaddr
                                );
                                send_icmp_port_unreachable(
                                    source_sockaddr,
                                    target_sockaddr,
                                    &last_client_payload,
                                )
                                .await;
                                break;
                            }
                            Err(e) => {
                                error!("Failed to send udp packet to target: {}", e);
                                break;
                            }
                        }
                    }
                    Err(e) if is_udp_peer_closed(&e) => {
                        debug!(
                            "udp source {:?} closed port (ICMP port unreachable): {}",
                            source_sockaddr, e
                        );
                        break;
                    }
                    Err(e) => {
                        error!("Failed to receive udp packet from source: {}", e);
                        break;
                    }
                }
            },
            val = target_socket.recv_from(&mut dst_buffer) => {
                match val {
                    Ok((range, _)) if range.is_empty() => {
                        debug!(
                            "udp relay closing session for {} on target socket EOF",
                            target_sockaddr
                        );
                        break;
                    }
                    Ok((range, addr)) => {
                        let payload = &dst_buffer[range];
                        let size = payload.len();
                        let matches_sent_domain = match (&addr, &send_target) {
                            (
                                crate::rules::TargetAddr::Domain { name: rname, port: rport, .. },
                                crate::rules::TargetAddr::Domain { name: sname, port: sport, .. },
                            ) => rname == sname && rport == sport,
                            _ => false,
                        };

                        let r = if matches_sent_domain {
                            crate::rules::fast_udp_send(&source_socket, payload).await
                        } else if let Some(resp_ip) = common::extract_udp_response_ip(&addr) {
                            let is_expected_target = resp_ip.to_ipv6_sockaddr() == target_sockaddr.to_ipv6_sockaddr();

                            if is_expected_target
                                || (is_proxy
                                    && !udp_fullcone
                                    && matches!(send_target, crate::rules::TargetAddr::Domain { .. })
                                    && resp_ip.port() == target_sockaddr.port())
                            {
                                crate::rules::fast_udp_send(&source_socket, payload).await
                            } else if udp_fullcone {
                                // Full-cone NAT: accept packets from non-original addresses

                                match socket_sets.get_mut(&resp_ip) {
                                    Some(entry) => {
                                        // Update last active time
                                        entry.last_active = Instant::now();
                                        crate::rules::fast_udp_send(&entry.socket, payload).await
                                    }
                                    None => {
                                        // Rate limit check for new socket creation
                                        if !rate_limiter.try_acquire() {
                                            Ok(0)
                                        } else {
                                                // Check if we've reached the maximum number of sockets
                                                if fullcone_max_sockets.is_reached(socket_sets.len()) {
                                                    // Evict the least recently used socket
                                                    if let Some(oldest_addr) = socket_sets
                                                        .iter()
                                                        .min_by_key(|(_, entry)| entry.last_active)
                                                        .map(|(addr, _)| *addr)
                                                    {
                                                        socket_sets.remove(&oldest_addr);
                                                    }
                                                }

                                            // Create new socket with graceful error handling
                                            match udp_socket_bind_to_any_with_flag(resp_ip, disable_ipv6).await {
                                                Ok(sock) => {
                                                    match sock
                                                        .connect(udp_native_sockaddr(
                                                            source_sockaddr,
                                                            disable_ipv6,
                                                        ))
                                                        .await
                                                    {
                                                        Ok(_) => {
                                                            let ret = crate::rules::fast_udp_send(&sock, payload).await;
                                                            socket_sets.insert(resp_ip, FullconeSocketEntry {
                                                                socket: sock,
                                                                last_active: Instant::now(),
                                                            });
                                                            ret
                                                        }
                                                        Err(e) => {
                                                            warn!("Failed to connect fullcone socket to source {}: {}", source_sockaddr, e);
                                                            Ok(0)
                                                        }
                                                    }
                                                }
                                                Err(e) => {
                                                    warn!("Failed to create fullcone socket for {}: {}", resp_ip, e);
                                                    Ok(0) // Don't break the session, just skip this packet
                                                }
                                            }
                                        }
                                    }
                                }
                            } else {
                                Ok(0 as usize)
                            }
                        } else {
                            Ok(0 as usize)
                        };

                        match r {
                            Ok(sent) => {
                                if sent > 0 {
                                    last_active = tokio::time::Instant::now();
                                    UDP_STATS.add_bytes(size as u64);
                                }
                            }
                            Err(e) if is_udp_peer_closed(&e) => {
                                debug!(
                                    "udp source {:?} closed port while sending reply (ICMP port unreachable): {}",
                                    source_sockaddr, e
                                );
                                break;
                            }
                            Err(e) => {
                                error!("Failed to send back udp packet to source: {}", e);
                                break;
                            }
                        }
                    }
                    Err(e) if is_udp_peer_closed(&e) => {
                        debug!(
                            "udp target {:?} refused packet (ECONNREFUSED), relaying ICMP port unreachable",
                            target_sockaddr
                        );
                        send_icmp_port_unreachable(
                            source_sockaddr,
                            target_sockaddr,
                            &last_client_payload,
                        )
                        .await;
                        break;
                    }
                    Err(e) => {
                        error!("Failed to receive udp packet from target: {}", e);
                        break;
                    }
                }
            },
            _ = cleanup_interval.tick() => {
                // Cleanup stale fullcone sockets based on per-socket timeout
                let now = Instant::now();
                socket_sets.retain(|_addr, entry| {
                    now.duration_since(entry.last_active) < socket_idle_timeout
                });
            },
            _ = &mut sleep => {
                let deadline = last_active + timeout;
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
                sleep.as_mut().reset(deadline);
            }
        }
    }

    Ok(())
}

fn is_local_ip(ip: std::net::IpAddr) -> std::io::Result<bool> {
    use nix::sys::socket::{AddressFamily, SockaddrLike};

    let interfaces = nix::ifaddrs::getifaddrs().map_err(|err| {
        std::io::Error::other(format!(
            "failed to enumerate interface addresses: {}",
            err
        ))
    })?;
    let wanted_ip = canonical_ipv6(ip);

    Ok(interfaces
        .filter_map(|interface| interface.address)
        .any(|address| {
            let interface_ip = match address.family() {
                Some(AddressFamily::Inet) => address
                    .as_sockaddr_in()
                    .map(|address| std::net::IpAddr::V4(address.ip())),
                Some(AddressFamily::Inet6) => address
                    .as_sockaddr_in6()
                    .map(|address| std::net::IpAddr::V6(address.ip())),
                _ => None,
            };

            interface_ip.is_some_and(|interface_ip| canonical_ipv6(interface_ip) == wanted_ip)
        }))
}

pub fn tproxy_bind_src(sock: SockRef, src_sock: std::net::SocketAddr) -> tokio::io::Result<()> {
    // Preserving the original source endpoint is only useful for remote TPROXY
    // clients. If the source is already assigned to this host (for example, a
    // local unbound query), binding the outbound socket to that endpoint can
    // make our transparent reply socket send packets back to our own outbound
    // socket, creating a UDP reflection loop.
    if is_local_ip(src_sock.ip())? {
        return Ok(());
    }

    let is_v4_sock = sock
        .local_addr()?
        .as_socket()
        .is_some_and(|addr| addr.is_ipv4());
    let src_sock = if is_v4_sock {
        unmap_ipv4_mapped(src_sock)
    } else {
        src_sock.to_ipv6_sockaddr()
    };
    setup_iptransparent_opts(&sock)?;
    #[cfg(target_os = "linux")]
    if src_sock.port() == 0 && matches!(sock.r#type(), Ok(socket2::Type::STREAM)) {
        use std::os::unix::io::AsRawFd;
        // Defer ephemeral port selection until connect(2) knows the full 4-tuple.
        let _ = setup_sockopt_int(
            sock.as_raw_fd(),
            nix::libc::SOL_IP,
            nix::libc::IP_BIND_ADDRESS_NO_PORT,
            1,
        );
    }
    match sock.bind(&SockAddr::from(src_sock)) {
        Ok(_) => {}
        Err(err) => match err.kind() {
            // Another socket may temporarily own this source endpoint while a
            // local application is being proxied. Let the kernel choose an
            // ephemeral source endpoint instead.
            std::io::ErrorKind::AddrInUse => {}
            _ => return Err(err),
        },
    };
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::is_local_ip;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn interface_addresses_include_loopback() {
        let mapped_loopback = Ipv4Addr::LOCALHOST.to_ipv6_mapped();

        assert!(is_local_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap());
        assert!(is_local_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)).unwrap());
        assert!(is_local_ip(IpAddr::V6(mapped_loopback)).unwrap());
    }

    #[test]
    fn listener_addrs_rejects_port_zero() {
        assert!(super::listener_addrs("127.0.0.1:0", false).is_err());
        assert!(super::listener_addrs("[::]:0", false).is_err());
        assert!(super::listener_addrs("127.0.0.1:15080", true).is_ok());
    }

    #[test]
    fn parse_sockaddr_storage_validates_namelen_and_family() {
        let zeroed: nix::libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        assert!(super::parse_sockaddr_storage(&zeroed, 0).is_err());
        assert!(super::parse_sockaddr_storage(
            &zeroed,
            (std::mem::size_of::<nix::libc::sockaddr_storage>() + 1) as nix::libc::socklen_t
        )
        .is_err());
        assert!(super::parse_sockaddr_storage(
            &zeroed,
            std::mem::size_of::<nix::libc::sockaddr_in>() as nix::libc::socklen_t
        )
        .is_err());

        let target: std::net::SocketAddr = "198.51.100.10:5353".parse().unwrap();
        let sa = socket2::SockAddr::from(target);
        let sa_len = sa.len();
        let parsed = super::parse_sockaddr_storage(&sa.as_storage(), sa_len).unwrap();
        assert_eq!(parsed, target);
    }

    #[cfg(not(target_os = "openbsd"))]
    #[test]
    fn parse_cmsg_orig_dst_advances_past_other_cmsg_and_rejects_invalid() {
        use crate::utils::ToV6SockAddr;

        #[repr(C, align(8))]
        struct AlignedControl([u8; 256]);

        let mut buf = AlignedControl([0u8; 256]);
        let cmsg1_space = unsafe { nix::libc::CMSG_SPACE(4) as usize };
        let sin_size = std::mem::size_of::<nix::libc::sockaddr_in>() as u32;
        let cmsg2_space = unsafe { nix::libc::CMSG_SPACE(sin_size) as usize };
        let total_space = cmsg1_space + cmsg2_space;

        let mut msghdr: nix::libc::msghdr = unsafe { std::mem::zeroed() };
        msghdr.msg_control = buf.0.as_mut_ptr() as *mut nix::libc::c_void;
        msghdr.msg_controllen = total_space as _;

        // First cmsg: unrelated SOL_SOCKET control message (previously triggered infinite loop).
        let first = unsafe { nix::libc::CMSG_FIRSTHDR(&msghdr) };
        assert!(!first.is_null());
        unsafe {
            (*first).cmsg_level = nix::libc::SOL_SOCKET;
            (*first).cmsg_type = 0x7fff;
            (*first).cmsg_len = nix::libc::CMSG_LEN(4) as _;
        }

        // Second cmsg: IP_ORIGDSTADDR for 198.51.100.10:53.
        let second = unsafe { nix::libc::CMSG_NXTHDR(&msghdr, first) };
        assert!(!second.is_null());
        let mut sin: nix::libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sin.sin_family = nix::libc::AF_INET as _;
        sin.sin_port = 53u16.to_be();
        sin.sin_addr.s_addr = u32::from(Ipv4Addr::new(198, 51, 100, 10)).to_be();
        unsafe {
            (*second).cmsg_level = nix::libc::IPPROTO_IP;
            (*second).cmsg_type = nix::libc::IP_ORIGDSTADDR;
            (*second).cmsg_len = nix::libc::CMSG_LEN(sin_size) as _;
            std::ptr::write_unaligned(
                nix::libc::CMSG_DATA(second) as *mut nix::libc::sockaddr_in,
                sin,
            );
        }

        let parsed = super::parse_cmsg_orig_dst_addr(&msghdr).unwrap();
        let expected: std::net::SocketAddr = "198.51.100.10:53".parse().unwrap();
        assert_eq!(parsed, expected.to_ipv6_sockaddr());

        // Port 0 must be rejected rather than allowed to bind an ephemeral port.
        sin.sin_port = 0;
        unsafe {
            std::ptr::write_unaligned(
                nix::libc::CMSG_DATA(second) as *mut nix::libc::sockaddr_in,
                sin,
            );
        }
        assert!(super::parse_cmsg_orig_dst_addr(&msghdr).is_err());

        // Zero cmsg_len must terminate cleanly rather than spinning in CMSG_NXTHDR.
        unsafe {
            (*first).cmsg_len = 0;
        }
        assert!(super::parse_cmsg_orig_dst_addr(&msghdr).is_err());
    }

    #[cfg(target_os = "openbsd")]
    #[test]
    fn parse_openbsd_orig_dst_handles_v4_and_rejects_port_zero_or_zero_len() {
        #[repr(C, align(8))]
        struct AlignedControl([u8; 256]);

        let mut buf = AlignedControl([0u8; 256]);
        let addr_size = std::mem::size_of::<nix::libc::in_addr>() as u32;
        let cmsg1_space = unsafe { nix::libc::CMSG_SPACE(addr_size) as usize };
        let cmsg2_space = unsafe { nix::libc::CMSG_SPACE(2) as usize };

        let mut msghdr: nix::libc::msghdr = unsafe { std::mem::zeroed() };
        msghdr.msg_control = buf.0.as_mut_ptr() as *mut nix::libc::c_void;
        msghdr.msg_controllen = (cmsg1_space + cmsg2_space) as _;

        let first = unsafe { nix::libc::CMSG_FIRSTHDR(&msghdr) };
        let second = unsafe { nix::libc::CMSG_NXTHDR(&msghdr, first) };
        assert!(!first.is_null() && !second.is_null());

        let in_addr = nix::libc::in_addr {
            s_addr: u32::from(Ipv4Addr::new(198, 51, 100, 10)).to_be(),
        };
        unsafe {
            (*first).cmsg_level = nix::libc::IPPROTO_IP;
            (*first).cmsg_type = nix::libc::IP_RECVDSTADDR;
            (*first).cmsg_len = nix::libc::CMSG_LEN(addr_size) as _;
            std::ptr::write_unaligned(
                nix::libc::CMSG_DATA(first) as *mut nix::libc::in_addr,
                in_addr,
            );

            (*second).cmsg_level = nix::libc::IPPROTO_IP;
            (*second).cmsg_type = super::IP_RECVDSTPORT;
            (*second).cmsg_len = nix::libc::CMSG_LEN(2) as _;
            std::ptr::write_unaligned(nix::libc::CMSG_DATA(second) as *mut u16, 53u16.to_be());
        }

        let parsed = super::parse_openbsd_orig_dst_addr(&msghdr).unwrap();
        assert_eq!(parsed, "198.51.100.10:53".parse().unwrap());

        unsafe {
            std::ptr::write_unaligned(nix::libc::CMSG_DATA(second) as *mut u16, 0u16);
        }
        assert!(super::parse_openbsd_orig_dst_addr(&msghdr).is_err());

        unsafe {
            (*first).cmsg_len = 0;
        }
        assert!(super::parse_openbsd_orig_dst_addr(&msghdr).is_err());
    }

    #[test]
    fn recvmsg_wrapper_skips_zero_byte_and_missing_cmsg_datagrams() {
        use std::os::unix::io::AsRawFd;

        let recv_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        recv_sock.set_nonblocking(true).unwrap();
        let dst = recv_sock.local_addr().unwrap();
        let send_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();

        // 1. Single 0-byte UDP packet + non-empty packet without ORIGDSTADDR cmsg:
        //    both must be drained without returning a non-WouldBlock error.
        send_sock.send_to(&[], dst).unwrap();
        send_sock.send_to(b"missing-cmsg", dst).unwrap();

        let mut buf = [0u8; 256];
        let err = super::recvmsg_wrapper(recv_sock.as_raw_fd(), &mut buf)
            .expect_err("expected WouldBlock after draining skipped datagrams");
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);

        // 2. Flood > MAX_SKIP_BATCH (64) 0-byte datagrams returns SkippedBatch cooperatively.
        for _ in 0..70 {
            let _ = send_sock.send_to(&[], dst);
        }
        let outcome = super::recvmsg_wrapper(recv_sock.as_raw_fd(), &mut buf).unwrap();
        assert_eq!(outcome, super::RecvMsgOutcome::SkippedBatch);
    }

    #[tokio::test]
    async fn udp_socket_loop_survives_zero_byte_and_malformed_packets() {
        use std::os::unix::io::AsRawFd;
        use std::time::Duration;

        let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        std_sock.set_nonblocking(true).unwrap();
        let dst = std_sock.local_addr().unwrap();
        let raw_fd = std_sock.as_raw_fd();
        let listener = tokio::net::UdpSocket::from_std(std_sock).unwrap();

        let handle = tokio::spawn(super::udp_socket_loop(
            listener,
            dst,
            crate::settings::SessionLimit::from_raw(16),
        ));
        let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // Send 0-byte UDP datagrams, >64-packet flood, and direct datagrams missing ORIGDSTADDR cmsg.
        for _ in 0..70 {
            sender.send_to(&[], dst).await.unwrap();
        }
        for _ in 0..10 {
            sender.send_to(b"direct-without-cmsg", dst).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(
            !handle.is_finished(),
            "udp_socket_loop exited after 0-byte or missing-cmsg UDP packets"
        );

        // SHUT_RD must terminate udp_socket_loop cleanly without spinning.
        if unsafe { nix::libc::shutdown(raw_fd, nix::libc::SHUT_RD) } == 0 {
            let exit = tokio::time::timeout(Duration::from_millis(500), handle)
                .await
                .expect("udp_socket_loop did not stop after SHUT_RD")
                .expect("udp_socket_loop panicked");
            assert!(exit.is_ok(), "expected clean Ok(()) exit on SHUT_RD: {exit:?}");
        } else {
            handle.abort();
        }
    }

    #[test]
    fn self_listener_target_detected_across_loopback_and_mapped_addrs() {
        let wild_v6: std::net::SocketAddr = "[::]:15080".parse().unwrap();
        assert!(super::is_self_listener_target(
            "127.0.0.1:15080".parse().unwrap(),
            wild_v6
        ));
        assert!(super::is_self_listener_target(
            "[::ffff:127.0.0.1]:15080".parse().unwrap(),
            wild_v6
        ));
        assert!(super::is_self_listener_target(
            "[::1]:15080".parse().unwrap(),
            wild_v6
        ));
        assert!(!super::is_self_listener_target(
            "198.51.100.53:53".parse().unwrap(),
            wild_v6
        ));
        assert!(!super::is_self_listener_target(
            "127.0.0.1:53".parse().unwrap(),
            wild_v6
        ));
    }
}

async fn handle_tcp(
    inbound: &mut tokio::net::TcpStream,
    peer_addr: std::net::SocketAddr,
    local_addr: std::net::SocketAddr,
) -> Result<()> {
    use crate::utils::transfer_tcp_with_initial_data;

    let Some(sniffed) = common::sniff_tcp_route(inbound, peer_addr, local_addr).await? else {
        return Ok(());
    };
    let rt_context = sniffed.context.to_owned();
    transfer_tcp_with_initial_data(inbound, sniffed.context, sniffed.initial_data)
        .await
        .context(format!("Failed request `{}`", rt_context))?;

    Ok(())
}

#[cfg(target_os = "linux")]
fn cleanup_iptables(proxy_chain: &str, mark_chain: &str) -> Result<(), Box<dyn std::error::Error>> {
    for bin in ["iptables", "ip6tables"] {
        for (parent_chain, target_chain) in [("PREROUTING", proxy_chain), ("OUTPUT", mark_chain)] {
            let out = match std::process::Command::new(bin)
                .args(["--wait", "5", "-t", "mangle", "-S", parent_chain])
                .output()
            {
                Ok(out) => out,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound && bin == "ip6tables" => {
                    continue;
                }
                Err(err) => return Err(Box::new(err)),
            };
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                let prefix = format!("-A {} ", parent_chain);
                for line in text.lines() {
                    if let Some(rest) = line.strip_prefix(&prefix) {
                        let rule_args: Vec<&str> = rest.split_whitespace().collect();
                        if rule_args
                            .windows(2)
                            .any(|w| w == ["-j", target_chain])
                        {
                            while std::process::Command::new(bin)
                                .args(["--wait", "5", "-t", "mangle", "-D", parent_chain])
                                .args(&rule_args)
                                .stdout(std::process::Stdio::null())
                                .stderr(std::process::Stdio::null())
                                .status()
                                .map(|s| s.success())
                                .unwrap_or(false)
                            {}
                        }
                    }
                }
            }
            let _ = std::process::Command::new(bin)
                .args(["--wait", "5", "-t", "mangle", "-F", target_chain])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            let _ = std::process::Command::new(bin)
                .args(["--wait", "5", "-t", "mangle", "-X", target_chain])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn __setup_iptables(
    ipt: &iptables::IPTables,
    proxy_chain: &str,
    mark_chain: &str,
    tproxy_port: u16,
    xmark: u32,
    direct_mark: u32,
    ports: &str,
    local_traffic: bool,
    udp_enable: bool,
    reserved_ip: &[String],
) -> Result<(), Box<dyn std::error::Error>> {

    let table = "mangle";
    ipt.new_chain(table, proxy_chain)?;
    for ip in reserved_ip {
        ipt.append(table, proxy_chain, &format!("-d {} -j RETURN", ip))?;
    }

    // skip traffic access local addr
    ipt.append(
        table,
        proxy_chain,
        &format!("-m addrtype --dst-type LOCAL -j RETURN"),
    )?;

    // skip local traffic with direct_mark
    ipt.append(
        table,
        proxy_chain,
        &format!("-j RETURN -m mark --mark {}", direct_mark),
    )?;

    ipt.append(
        table,
        proxy_chain,
        &format!(
            "-p tcp --match multiport --dports {} -j TPROXY --tproxy-mark {} --on-port {}",
            ports,
            xmark,
            tproxy_port,
        ),
    )?;

    if udp_enable {
        ipt.append(
            table,
            proxy_chain,
            &format!(
                "-p udp --match multiport --dports {} -j TPROXY --tproxy-mark {} --on-port {}",
                ports,
                xmark,
                tproxy_port,
            ),
        )?;
    }

    ipt.append(
        table,
        proxy_chain,
        &format!(
            "-p tcp --match multiport --sports {} -j MARK --set-mark {}",
            ports,
            xmark,
        ),
    )?;

    ipt.append(table, "PREROUTING", &format!("-j {}", proxy_chain))?;

    if local_traffic {
        ipt.new_chain(table, mark_chain)?;
        for ip in reserved_ip {
            ipt.append(table, mark_chain, &format!("-d {} -j RETURN", ip))?;
        }

        // skip traffic access local addr
        ipt.append(
            table,
            mark_chain,
            &format!("-m addrtype --dst-type LOCAL -j RETURN"),
        )?;

        // ignore traffic from rfor
        ipt.append(
            table,
            mark_chain,
            &format!("-j RETURN -m mark --mark {}", direct_mark),
        )?;

        ipt.append(
            table,
            mark_chain,
            &format!(
                "-p tcp --match multiport --dports {} -j MARK --set-mark {}",
                ports,
                xmark,
            ),
        )?;

        if udp_enable {
            ipt.append(
                table,
                mark_chain,
                &format!(
                    "-p udp --match multiport --dports {} -j MARK --set-mark {}",
                    ports,
                    xmark,
                ),
            )?;
        }

        ipt.append(table, "OUTPUT", &format!("-j {}", mark_chain))?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn set_iptables(
    proxy_chain: &str,
    mark_chain: &str,
    tproxy_port: u16,
    xmark: u32,
    direct_mark: u32,
    ports: &str,
    local_traffic: bool,
    bypass_cidrs: &crate::settings::BypassCidrs,
) -> Result<()> {
    let reserved_v4 = bypass_cidrs.merged_v4(
        &[
            "0.0.0.0/8",
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "169.254.0.0/16",
            "255.255.255.255/32",
        ],
        &[],
    );
    __setup_iptables(
        &iptables::new(false)
            .map_err(|e| anyhow!("command iptables not found: {}", e))?,
        proxy_chain,
        mark_chain,
        tproxy_port,
        xmark,
        direct_mark,
        ports,
        local_traffic,
        get_settings().read().await.udp_enable,
        &reserved_v4,
    )
    .map_err(|e| {
        error!("failed adding ipv4 iptable rules: {}", e);
        tokio::io::Error::new(
            tokio::io::ErrorKind::Other,
            format!("failed adding ipv4 iptable rules, {}.", e.to_string()),
        )
    })?;

    if !get_settings().read().await.disable_ipv6 {
        let reserved_v6 = bypass_cidrs.merged_v6(
            &[
                "::1/128",
                "100::/64",
                "2002::/16",
                "fc00::/7",
                "fe80::/10",
                "ff00::/8",
                "::ffff:0:0/96",
                "::ffff:0:0:0/96",
            ],
            &[],
        );
        __setup_iptables(
            &iptables::new(true)
                .map_err(|e| anyhow!("command ip6tables not found: {}", e))?,
            proxy_chain,
            mark_chain,
            tproxy_port,
            xmark,
            direct_mark,
            ports,
            local_traffic,
            get_settings().read().await.udp_enable,
            &reserved_v6,
        )
        .map_err(|e| {
            error!("failed adding ipv6 iptable rules: {}", e);
            tokio::io::Error::new(
                tokio::io::ErrorKind::Other,
                format!("failed adding ipv6 iptable rules, {}.", e.to_string()),
            )
        })?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn __cleanup_ip_rule(
    handle: &rtnetlink::Handle,
    ip_version: rtnetlink::IpVersion,
    route_table_index: u8,
    _fwmark: u32,
) -> Result<()> {
    use futures::TryStreamExt;

    // ip rule del
    let mut rule_msg_stream = handle.rule().get(ip_version.to_owned()).execute();
    loop {
        if let Some(r) = rule_msg_stream.try_next().await? {
            if r.header.table == route_table_index {
                handle.rule().del(r).execute().await?;
            }
            continue;
        }
        break;
    }

    // ip route del
    let mut rule_msg_stream = handle.route().get(ip_version.to_owned()).execute();
    loop {
        if let Some(r) = rule_msg_stream.try_next().await? {
            if r.header.table == route_table_index {
                handle.route().del(r).execute().await?;
            }
            continue;
        }
        break;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn cleanup_ip_rule(route_table_index: u8, fwmark: u32) -> Result<()> {
    use rtnetlink::new_connection;

    let (connection, handle, _) =
        new_connection().context("failed to open rtnetlink connection")?;
    tokio::spawn(connection);

    __cleanup_ip_rule(&handle, rtnetlink::IpVersion::V4, route_table_index, fwmark)
        .await
        .context("Failed to cleanup IPv4 route rules.")?;
    __cleanup_ip_rule(&handle, rtnetlink::IpVersion::V6, route_table_index, fwmark)
        .await
        .context("Failed to cleanup IPv6 route rules.")?;

    Ok(())
}

#[cfg(target_os = "linux")]
async fn get_link_by_name(
    handle: &rtnetlink::Handle,
    name: String,
) -> Result<Option<netlink_packet_route::link::LinkMessage>, rtnetlink::Error> {
    use futures::TryStreamExt;

    let mut links = handle.link().get().match_name(name.clone()).execute();
    if let Some(msg) = links.try_next().await? {
        return Ok(Some(msg));
    } else {
        return Ok(None);
    }
}

#[cfg(target_os = "linux")]
async fn set_ip_rule(route_table_index: u8, fwmark: u32) -> Result<()> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use netlink_packet_route::rule::RuleAttribute;
    use netlink_packet_route::route::{RouteType, RouteScope};

    use rtnetlink::new_connection;

    let (connection, handle, _) = new_connection()?;
    tokio::spawn(connection);

    // ip rule add
    let mut rule = handle
        .rule()
        .add()
        .v4()
        .table_id(route_table_index.into())
        .action(netlink_packet_route::rule::RuleAction::ToTable);
    rule.message_mut().attributes.push(RuleAttribute::FwMark(fwmark));
    rule.execute().await?;

    if !get_settings().read().await.disable_ipv6 {
        let mut rule = handle
            .rule()
            .add()
            .v6()
            .table_id(route_table_index.into())
            .action(netlink_packet_route::rule::RuleAction::ToTable);
        rule.message_mut().attributes.push(RuleAttribute::FwMark(fwmark));
        rule.execute().await?;
    }

    // ip route add
    // Scope host for local routes, see also /etc/iproute2/rt_scopes
    let lo_link_index = get_link_by_name(&handle, "lo".to_owned())
        .await?
        .ok_or_else(|| anyhow!("no loopback interface found"))?
        .header
        .index;

    // Add default IPv4 route.
    let mut route = handle
        .route()
        .add()
        .v4()
        .destination_prefix(Ipv4Addr::new(0, 0, 0, 0), 0)
        .output_interface(lo_link_index)
        .table_id(route_table_index.into())
        .scope(RouteScope::Host);
    route.message_mut().header.kind = RouteType::Local;
    route.execute().await?;

    if !get_settings().read().await.disable_ipv6 {
        // Add default IPv6 route.
        let mut route = handle
            .route()
            .add()
            .v6()
            .destination_prefix(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), 0)
            .output_interface(lo_link_index)
            .table_id(route_table_index.into())
            .scope(RouteScope::Host);
        route.message_mut().header.kind = RouteType::Local;
        route.execute().await?;
    }

    Ok(())
}

async fn environment_setup(listen_addr: std::net::SocketAddr) -> Result<()> {
    let port = listen_addr.port();
    let settings = get_settings().read().await;
    match &settings.intercept_mode {
        crate::settings::InterceptMode::MANUAL => Ok(()),
        #[cfg(target_os = "linux")]
        crate::settings::InterceptMode::REDIRECT { .. } => Ok(()),
        #[cfg(target_os = "linux")]
        crate::settings::InterceptMode::TPROXY {
            local_traffic,
            ports,
            proxy_mark,
            direct_mark,
            proxy_chain,
            rule_table_index,
            mark_chain,
        } => {
            if crate::utils::geteuid() != 0 {
                return Err(anyhow!("Must be root to set the iptables."));
            }
            let (
                local_traffic,
                ports,
                proxy_mark,
                direct_mark,
                proxy_chain,
                rule_table_index,
                mark_chain,
                bypass_cidrs,
            ) = (
                *local_traffic,
                ports.clone(),
                *proxy_mark,
                *direct_mark,
                proxy_chain.clone(),
                *rule_table_index,
                mark_chain.clone(),
                settings.bypass_cidrs.clone(),
            );
            drop(settings);

            cleanup_iptables(&proxy_chain, &mark_chain)
                .map_err(|err| anyhow!("Failed on cleaning up iptables rules: {}", err))?;
            set_iptables(
                &proxy_chain,
                &mark_chain,
                port,
                proxy_mark,
                direct_mark,
                &ports.to_colon_string(),
                local_traffic,
                &bypass_cidrs,
            )
            .await
            .map_err(|err| anyhow!("Failed on setting up iptables rules: {}", err))?;
            cleanup_ip_rule(rule_table_index, proxy_mark).await?;
            set_ip_rule(rule_table_index, proxy_mark).await
        }
        #[cfg(target_os = "freebsd")]
        crate::settings::InterceptMode::IPFW {
            local_traffic,
            ports,
            rule_base,
            proxy_chain,
        } => {
            let (local_traffic, ports, rule_base, proxy_chain, bypass_cidrs, udp_enable, enable_ipv6) =
                (
                    *local_traffic,
                    ports.clone(),
                    *rule_base,
                    proxy_chain.clone(),
                    settings.bypass_cidrs.clone(),
                    settings.udp_enable,
                    !settings.disable_ipv6 && listen_addr.is_ipv6(),
                );
            drop(settings);

            ipfw_freebsd::setup(
                port,
                &ports,
                local_traffic,
                rule_base,
                &proxy_chain,
                enable_ipv6,
                udp_enable,
                &bypass_cidrs,
            )
            .await
        }
        #[cfg(target_os = "openbsd")]
        crate::settings::InterceptMode::PF {
            local_traffic,
            ports,
            proxy_chain,
        } => {
            if *local_traffic {
                return Err(anyhow!(
                    "OpenBSD PF local-traffic is not supported; only forwarded traffic is intercepted"
                ));
            }
            let (ports, proxy_chain, bypass_cidrs, udp_enable, disable_ipv6) = (
                ports.clone(),
                proxy_chain.clone(),
                settings.bypass_cidrs.clone(),
                settings.udp_enable,
                settings.disable_ipv6,
            );
            let bind_ranges: Vec<ipnet::Ipv6Net> = settings
                .routetable
                .outbounds()
                .iter()
                .filter_map(|outbound| outbound.bind_range.as_ref())
                .flat_map(|range| range.iter())
                .collect();
            drop(settings);

            pf_openbsd::setup(
                port,
                &ports,
                &proxy_chain,
                disable_ipv6,
                udp_enable,
                &bind_ranges,
                &bypass_cidrs,
            )
            .await
        }
        _ => Err(anyhow!(
            "selected traffic-intercept mode is not supported on this platform"
        )),
    }
}

pub async fn clean_environment() -> Result<()> {
    static CLEAN_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = CLEAN_ENV_LOCK.lock().await;

    let settings = get_settings().read().await;
    #[cfg(target_os = "linux")]
    if let crate::settings::InterceptMode::REDIRECT { proxy_chain, .. } = &settings.intercept_mode {
        let proxy_chain = proxy_chain.clone();
        drop(settings);
        return crate::redirect::cleanup_nat_iptables(&proxy_chain)
            .map_err(|e| anyhow!("failed to clean redirect iptables rules: {}", e));
    }

    let Some(raw_listen) = settings.tproxy_listen.as_deref() else {
        return Ok(());
    };
    let port = parse_tproxy_listen(raw_listen)?.port();

    match &settings.intercept_mode {
        crate::settings::InterceptMode::MANUAL => Ok(()),
        #[cfg(target_os = "linux")]
        crate::settings::InterceptMode::REDIRECT { .. } => Ok(()),
        #[cfg(target_os = "linux")]
        crate::settings::InterceptMode::TPROXY {
            proxy_mark,
            proxy_chain,
            rule_table_index,
            mark_chain,
            ..
        } => {
            let _ = port;
            let (proxy_chain, mark_chain, proxy_mark, rule_table_index) = (
                proxy_chain.clone(),
                mark_chain.clone(),
                *proxy_mark,
                *rule_table_index,
            );
            drop(settings);

            cleanup_iptables(&proxy_chain, &mark_chain)
                .map_err(|e| anyhow!("failed to clean iptables rules: {}", e))?;
            cleanup_ip_rule(rule_table_index, proxy_mark).await
        }
        #[cfg(target_os = "freebsd")]
        crate::settings::InterceptMode::IPFW { proxy_chain, .. } => {
            let proxy_chain = proxy_chain.clone();
            drop(settings);
            ipfw_freebsd::cleanup(&proxy_chain, port).await
        }
        #[cfg(target_os = "openbsd")]
        crate::settings::InterceptMode::PF { proxy_chain, .. } => {
            let proxy_chain = proxy_chain.clone();
            drop(settings);
            pf_openbsd::cleanup(&proxy_chain, port).await
        }
        _ => Ok(()),
    }
}
