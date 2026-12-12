use std::time::Duration;

use fast_socks5::server::Socks5ServerProtocol;
use fast_socks5::ReplyError;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::UdpSocket;
use tokio::net::{TcpListener, TcpStream};

use anyhow::{Context, Result};
use tracing::{debug, error, info, warn};

use crate::stats::UDP_STATS;
use crate::{
    rules::{InboundProtocol, RouteContext},
    utils::transfer_tcp,
    get_settings,
};

const SOCKS5_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// SOCKS5 listeners use the default routing table.
async fn bind_listener(listen_addr: &str) -> Result<TcpListener> {
    #[cfg(target_os = "openbsd")]
    {
        use socket2::{Domain, Type};
        use std::net::SocketAddr;

        let addr: SocketAddr = listen_addr
            .parse()
            .context("invalid socks5-listen address")?;
        let domain = if addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = socket2::Socket::new(domain, Type::STREAM, None)?;
        socket.set_nonblocking(true)?;
        socket.set_reuse_address(true)?;
        if addr.is_ipv6() {
            socket.set_only_v6(true)?;
        }
        socket.bind(&socket2::SockAddr::from(addr))?;
        socket.listen(1024)?;
        let listener: std::net::TcpListener = socket.into();
        Ok(TcpListener::from_std(listener)?)
    }
    #[cfg(not(target_os = "openbsd"))]
    {
        Ok(TcpListener::bind(listen_addr).await?)
    }
}

async fn bind_udp_relay(bind_addr: &str) -> Result<UdpSocket> {
    let sock = {
        #[cfg(target_os = "openbsd")]
        {
            use socket2::{Domain, Type};
            use std::net::SocketAddr;

            let addr: SocketAddr = bind_addr.parse().context("invalid UDP relay address")?;
            let domain = if addr.is_ipv4() {
                Domain::IPV4
            } else {
                Domain::IPV6
            };
            let socket = socket2::Socket::new(domain, Type::DGRAM, None)?;
            socket.set_nonblocking(true)?;
            if addr.is_ipv6() {
                socket.set_only_v6(true)?;
            }
            socket.bind(&socket2::SockAddr::from(addr))?;
            let socket: std::net::UdpSocket = socket.into();
            UdpSocket::from_std(socket)?
        }
        #[cfg(not(target_os = "openbsd"))]
        {
            UdpSocket::bind(bind_addr).await?
        }
    };
    crate::utils::tune_udp_socket_buffers(
        &socket2::SockRef::from(&sock),
        crate::utils::UDP_SESSION_SOCKBUF_BYTES,
    );
    Ok(sock)
}

pub async fn socks5_worker() -> Result<()> {

    if get_settings().read().await.socks5_listen.is_none() {
        return Ok(());
    }

    let Some(listen_addr) = get_settings().read().await.socks5_listen.clone() else {
        return Ok(());
    };
    info!("socks5 listen: {}", listen_addr);

    let listener = bind_listener(&listen_addr).await?;

    loop {
        match listener.accept().await {
            Ok((mut _socket, _)) => {
                tokio::spawn(async {
                    socks5_instance(_socket).await.unwrap_or_else(|e| {
                        error!("socks5 error: {:#}", e);
                    });
                });
            }
            Err(e) => warn!("couldn't get client: {:?}", e),
        }
    }
}

async fn socks5_instance(socket: TcpStream) -> Result<()> {
    // The UDP relay must be bound in the same address family the client used
    // to reach us: OpenBSD IPv6 sockets are v6-only by default, so a single
    // [::]:0 listener silently drops datagrams from IPv4 SOCKS clients.
    let local_addr = socket.local_addr()?;
    let (proto, cmd, target_addr) = tokio::time::timeout(SOCKS5_HANDSHAKE_TIMEOUT, async {
        Socks5ServerProtocol::accept_no_auth(socket)
            .await?
            .read_command()
            .await
    })
    .await
    .context("SOCKS5 handshake timed out")??;

    let empty_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(0, 0, 0, 0));
    let empty_sockaddr = std::net::SocketAddr::new(empty_ip, 0);
    match cmd {
        fast_socks5::Socks5Command::TCPConnect => {
            let mut inner = proto.reply_success(empty_sockaddr).await?;
            let src_addr = inner.peer_addr()?;

            let dst_addr = crate::rules::TargetAddr::try_from_socks5(target_addr)?;
            let context = RouteContext {
                src_addr,
                dst_addr,
                inbound_proto: Some(InboundProtocol::SOCKS5),
                socket_type: crate::rules::SocketType::STREAM,
                sniffed_proto: None,
            };

            transfer_tcp(&mut inner, context.clone()).await.with_context(
                || format!("failed to relay {}", context),
            )?;
        }
        fast_socks5::Socks5Command::TCPBind => {
            proto.reply_error(&ReplyError::CommandNotSupported).await?;
            return Err(ReplyError::CommandNotSupported.into());
        }
        fast_socks5::Socks5Command::UDPAssociate => {
            // Bind the relay in the client's address family and reply with the
            // normalized local IP of the control socket so clients (including
            // fast-socks5 on macOS) can connect() directly to BND.ADDR:BND.PORT.
            let local_ip = match local_addr.ip() {
                std::net::IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map(std::net::IpAddr::V4)
                    .unwrap_or(std::net::IpAddr::V6(v6)),
                ip => ip,
            };
            let (bind_addr, relay_ip) = if local_ip.is_ipv4() {
                ("0.0.0.0:0", local_ip)
            } else {
                ("[::]:0", local_ip)
            };
            let peer_sock = bind_udp_relay(bind_addr).await?;

            let udp_port = peer_sock.local_addr()?.port();
            let mut inner = proto
                .reply_success(std::net::SocketAddr::new(relay_ip, udp_port))
                .await?;

            transfer_udp(&mut inner, peer_sock).await?;
        }
    }

    Ok(())
}

struct UdpSessionStatsGuard;

impl UdpSessionStatsGuard {
    fn start() -> Self {
        UDP_STATS.session_start();
        Self
    }
}

impl Drop for UdpSessionStatsGuard {
    fn drop(&mut self) {
        UDP_STATS.session_end(0);
    }
}

async fn transfer_udp<T: AsyncRead + AsyncWrite + Unpin + Send>(
    parent_sock: &mut T,
    inbound: UdpSocket,
) -> Result<()> {
    let udp_timeout = get_settings().read().await.udp_timeout.as_duration();
    transfer_udp_with_timeout(parent_sock, inbound, udp_timeout).await
}

async fn transfer_udp_with_timeout<T: AsyncRead + AsyncWrite + Unpin + Send>(
    parent_sock: &mut T,
    inbound: UdpSocket,
    udp_timeout: Duration,
) -> Result<()> {
    let _stats_guard = UdpSessionStatsGuard::start();
    let mut ctrl_buf = [0u8; 0x400];
    let mut req_buf = vec![0u8; 0x10000];
    let sleep = tokio::time::sleep(udp_timeout);
    tokio::pin!(sleep);

    // 1. Wait for the first valid (non-fragmented) UDP datagram while watching
    //    the TCP control socket for EOF and enforcing idle timeout so abandoned
    //    UDP ASSOCIATE sessions never leak sockets or tasks.
    let (client_addr, first_dst, first_data) = loop {
        tokio::select! {
            ctrl = parent_sock.read(&mut ctrl_buf) => {
                match ctrl {
                    Ok(0) => return Ok(()),
                    Ok(_) => continue,
                    Err(e) => return Err(e.into()),
                }
            }
            _ = &mut sleep => return Ok(()),
            recv = inbound.recv_from(&mut req_buf) => {
                let (size, client_addr) = recv?;
                let (frag, dst_addr, hdr_len) =
                    crate::rules::parse_socks5_udp_packet(&req_buf[..size])?;
                if frag != 0 {
                    debug!(
                        "socks5 udp associate: dropping fragmented initial datagram (frag={})",
                        frag
                    );
                    continue;
                }
                break (client_addr, dst_addr, req_buf[hdr_len..size].to_vec());
            }
        }
    };

    // 1.1 Connect the inbound socket to the client address
    inbound.connect(client_addr).await?;

    let context = RouteContext {
        src_addr: client_addr,
        dst_addr: first_dst,
        inbound_proto: Some(InboundProtocol::SOCKS5),
        socket_type: crate::rules::SocketType::DGRAM,
        sniffed_proto: None,
    };

    // 2. Resolve route and drop SETTINGS read guard before async connect / handshake
    let (outbound, debug_timing, disable_ipv6, udp_fullcone, route_dur) = {
        let settings = get_settings().read().await;
        let (outbound, dur) = settings.routetable.resolve_dgram_outbound(&context)?;
        (
            outbound,
            settings.debug,
            settings.disable_ipv6,
            settings.udp_fullcone,
            dur,
        )
    };
    let dgram_sock = crate::rules::RouteTable::connect_dgram_outbound(
        outbound,
        &context,
        debug_timing,
        disable_ipv6,
        !udp_fullcone,
        route_dur,
    )
    .await?;
    dgram_sock.send_to(&first_data, &context.dst_addr).await?;
    UDP_STATS.add_bytes(first_data.len() as u64);
    let mut last_active = tokio::time::Instant::now();
    sleep.as_mut().reset(last_active + udp_timeout);

    // 3. Start the UDP request/response loop.
    //
    // RFC 1928 keeps the UDP associate alive through the TCP control
    // connection, so watch it for EOF alongside idle timeout and tear the
    // session down once the client disconnects or goes idle.
    // Reserve headroom before the receive slice so SOCKS5 UDP response headers
    // can be prepended in-place with zero payload copy and a single flat `send(2)`.
    const HEADROOM: usize = crate::rules::MAX_SOCKS5_UDP_HEADER_LEN;
    let is_socks5_out = dgram_sock.is_socks5();
    let mut resp_buf = vec![0u8; HEADROOM + 0x10000];
    let mut hdr = [0u8; HEADROOM];
    loop {
        tokio::select! {
            ctrl = parent_sock.read(&mut ctrl_buf) => {
                match ctrl {
                    Ok(0) => break,
                    Ok(_) => continue,
                    Err(e) => return Err(e.into()),
                }
            }
            recv = inbound.recv(&mut req_buf) => {
                let size = recv?;
                let (frag, dst, hdr_len, is_v4_mapped) =
                    crate::rules::parse_socks5_udp_packet_ref(&req_buf[..size])?;
                if frag != 0 {
                    // RFC 1928 Section 7: implementations that do not support fragmentation
                    // MUST drop fragmented datagrams without closing the association.
                    debug!("socks5 udp associate: dropping fragmented datagram (frag={})", frag);
                    continue;
                }
                let payload_len = size - hdr_len;
                if is_socks5_out && !is_v4_mapped {
                    // Already a valid RFC 1928 SOCKS5 UDP datagram: forward raw bytes
                    // directly with zero re-encoding and zero payload copy.
                    dgram_sock.send_raw_socks5(&req_buf[..size]).await?;
                } else {
                    dgram_sock.send_to_ref(&req_buf[hdr_len..size], dst).await?;
                }
                UDP_STATS.add_bytes(payload_len as u64);
                last_active = tokio::time::Instant::now();
            }
            resp = dgram_sock.recv_from(&mut resp_buf[HEADROOM..]) => {
                let (range, remote_addr) = resp?;
                if range.is_empty() {
                    break;
                }
                let payload_start = HEADROOM + range.start;
                let payload_end = HEADROOM + range.end;
                let payload_len = payload_end - payload_start;
                let hdr_len = crate::rules::encode_socks5_udp_header(&remote_addr, &mut hdr)?;
                let pkt_start = payload_start - hdr_len;
                resp_buf[pkt_start..payload_start].copy_from_slice(&hdr[..hdr_len]);
                crate::rules::fast_udp_send(&inbound, &resp_buf[pkt_start..payload_end]).await?;
                UDP_STATS.add_bytes(payload_len as u64);
                last_active = tokio::time::Instant::now();
            }
            _ = &mut sleep => {
                let deadline = last_active + udp_timeout;
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
                sleep.as_mut().reset(deadline);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn transfer_udp_exits_when_tcp_control_closes_before_first_datagram() {
        let (client_ctrl, mut server_ctrl) = tokio::io::duplex(64);
        let inbound = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let task = tokio::spawn(async move {
            transfer_udp_with_timeout(&mut server_ctrl, inbound, Duration::from_secs(30)).await
        });

        drop(client_ctrl);
        let res = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("transfer_udp leaked when TCP control closed before first UDP datagram")
            .unwrap();
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn transfer_udp_times_out_when_idle_before_first_datagram() {
        let (_client_ctrl, mut server_ctrl) = tokio::io::duplex(64);
        let inbound = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let res = tokio::time::timeout(
            Duration::from_secs(1),
            transfer_udp_with_timeout(&mut server_ctrl, inbound, Duration::from_millis(50)),
        )
        .await
        .expect("transfer_udp did not honor idle timeout");
        assert!(res.is_ok());
    }
}
