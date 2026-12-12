//! Shared TPROXY TCP sniffing, UDP session dispatch, QUIC/DNS aggregation,
//! and address/rate-limit helpers used across Unix and macOS data planes.

use anyhow::Result;
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use once_cell::sync::Lazy;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::AsyncRead;
use tokio::sync::mpsc;
use tracing::{debug, error, warn};

use crate::get_settings;
use crate::rules::{
    DomainName, InboundProtocol, OutboundTarget, ProxyDgram, RouteContext, SocketType, TargetAddr,
};
use crate::settings::{RateLimit, SessionLimit, TimeoutSecs};
use crate::sniffer::{QuicParseResult, QuicSniAggregator, SniffedHost, SniffedProtocol};
use crate::stats::UDP_STATS;
use crate::utils::ToV6SockAddr;

/// Channel buffer size for forwarding packets to existing UDP sessions.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(super) const UDP_SESSION_CHANNEL_SIZE: usize = 32;

/// DNS exchanges are request/response flows; use a shorter idle timeout than generic UDP.
pub(super) const DNS_UDP_TIMEOUT_SECS: u64 = 10;

pub(super) const QUIC_SNI_MAX_BUFFERED_PACKETS: usize = 16;
pub(super) const QUIC_SNI_AGGREGATION_TIMEOUT_MS: u64 = 300;

/// Unmap an IPv4-mapped IPv6 socket address (`::ffff:a.b.c.d`) back to native IPv4.
pub(crate) fn unmap_ipv4_mapped(addr: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = addr {
        if let Some(v4) = v6.ip().to_ipv4_mapped() {
            return SocketAddr::V4(SocketAddrV4::new(v4, v6.port()));
        }
    }
    addr
}

/// Normalize an IPv4 or IPv6 address into `rfor`'s canonical IPv6 form.
pub(crate) fn canonical_ipv6(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    }
}

/// Treat `ECONNREFUSED` on a connected UDP reply socket as normal peer close.
pub(crate) fn is_udp_peer_closed(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::ConnectionRefused
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
const ICMP_QUOTED_PAYLOAD_MAX: usize = 64;

#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build an RFC 792 ICMPv4 Destination Unreachable / Port Unreachable (Type 3, Code 3)
/// payload quoting the client's original IPv4 + UDP header and up to 64 payload bytes.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) fn build_icmp_port_unreachable_v4(
    client: SocketAddrV4,
    server: SocketAddrV4,
    orig_payload: &[u8],
) -> Vec<u8> {
    let quoted = &orig_payload[..orig_payload.len().min(ICMP_QUOTED_PAYLOAD_MAX)];
    let orig_udp_len = (8usize + orig_payload.len()).min(u16::MAX as usize) as u16;
    let orig_ip_len = (20usize + orig_udp_len as usize).min(u16::MAX as usize) as u16;

    let mut pkt = Vec::with_capacity(8 + 20 + 8 + quoted.len());
    // ICMPv4 header: type=3 (Dest Unreach), code=3 (Port Unreach), checksum=0, unused=0
    pkt.extend_from_slice(&[3, 3, 0, 0, 0, 0, 0, 0]);

    // Quoted inner IPv4 header (client -> server, proto=UDP)
    let ip_start = pkt.len();
    pkt.push(0x45); // Version 4, IHL 5
    pkt.push(0); // DSCP/ECN
    pkt.extend_from_slice(&orig_ip_len.to_be_bytes());
    pkt.extend_from_slice(&[0, 0]); // Identification
    pkt.extend_from_slice(&[0x40, 0x00]); // Flags=DF, Frag offset=0
    pkt.push(64); // TTL
    pkt.push(17); // Protocol = UDP
    pkt.extend_from_slice(&[0, 0]); // Header checksum placeholder
    pkt.extend_from_slice(&client.ip().octets());
    pkt.extend_from_slice(&server.ip().octets());
    let ip_cksum = internet_checksum(&pkt[ip_start..ip_start + 20]);
    pkt[ip_start + 10..ip_start + 12].copy_from_slice(&ip_cksum.to_be_bytes());

    // Quoted inner UDP header
    pkt.extend_from_slice(&client.port().to_be_bytes());
    pkt.extend_from_slice(&server.port().to_be_bytes());
    pkt.extend_from_slice(&orig_udp_len.to_be_bytes());
    pkt.extend_from_slice(&[0, 0]); // UDP checksum (optional for IPv4)
    pkt.extend_from_slice(quoted);

    let icmp_cksum = internet_checksum(&pkt);
    pkt[2..4].copy_from_slice(&icmp_cksum.to_be_bytes());
    pkt
}

/// Build an RFC 4443 ICMPv6 Destination Unreachable / Port Unreachable (Type 1, Code 4)
/// payload quoting the client's original IPv6 + UDP header and up to 64 payload bytes.
/// The outer ICMPv6 checksum field is left zero because `IPPROTO_ICMPV6` raw sockets
/// compute and fill it in the kernel (RFC 3542).
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) fn build_icmp_port_unreachable_v6(
    client: SocketAddrV6,
    server: SocketAddrV6,
    orig_payload: &[u8],
) -> Vec<u8> {
    let quoted = &orig_payload[..orig_payload.len().min(ICMP_QUOTED_PAYLOAD_MAX)];
    let orig_udp_len = (8usize + orig_payload.len()).min(u16::MAX as usize) as u16;

    let mut pkt = Vec::with_capacity(8 + 40 + 8 + quoted.len());
    // ICMPv6 header: type=1 (Dest Unreach), code=4 (Port Unreach), checksum=0 (kernel-filled), unused=0
    pkt.extend_from_slice(&[1, 4, 0, 0, 0, 0, 0, 0]);

    // Quoted inner IPv6 header (client -> server, Next Header = UDP)
    pkt.extend_from_slice(&[0x60, 0, 0, 0]); // Version 6
    pkt.extend_from_slice(&orig_udp_len.to_be_bytes());
    pkt.push(17); // Next Header = UDP
    pkt.push(64); // Hop Limit
    pkt.extend_from_slice(&client.ip().octets());
    pkt.extend_from_slice(&server.ip().octets());

    // Quoted inner UDP header
    pkt.extend_from_slice(&client.port().to_be_bytes());
    pkt.extend_from_slice(&server.port().to_be_bytes());
    pkt.extend_from_slice(&orig_udp_len.to_be_bytes());
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(quoted);
    pkt
}

#[cfg(unix)]
pub(crate) enum UdpRecvOutcome {
    Data(usize, Option<SocketAddr>),
    ZeroAddressed,
    Eof,
}

#[cfg(unix)]
fn parse_raw_sockaddr_storage(
    storage: &nix::libc::sockaddr_storage,
    len: nix::libc::socklen_t,
) -> Option<SocketAddr> {
    if len == 0 {
        return None;
    }
    let family = storage.ss_family as i32;
    if family == nix::libc::AF_INET
        && (len as usize) >= std::mem::size_of::<nix::libc::sockaddr_in>()
    {
        let sin = unsafe { &*(storage as *const _ as *const nix::libc::sockaddr_in) };
        let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
        let port = u16::from_be(sin.sin_port);
        Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
    } else if family == nix::libc::AF_INET6
        && (len as usize) >= std::mem::size_of::<nix::libc::sockaddr_in6>()
    {
        let sin6 = unsafe { &*(storage as *const _ as *const nix::libc::sockaddr_in6) };
        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
        let port = u16::from_be(sin6.sin6_port);
        Some(SocketAddr::V6(std::net::SocketAddrV6::new(
            ip,
            port,
            sin6.sin6_flowinfo,
            sin6.sin6_scope_id,
        )))
    } else {
        None
    }
}

#[cfg(unix)]
pub(crate) fn recv_udp_msg(fd: i32, buf: &mut [u8]) -> std::io::Result<UdpRecvOutcome> {
    loop {
        let mut storage = std::mem::MaybeUninit::<nix::libc::sockaddr_storage>::uninit();
        // Only clear `ss_family` (2 bytes) instead of zeroing the full 128-byte storage.
        unsafe {
            std::ptr::addr_of_mut!((*storage.as_mut_ptr()).ss_family).write(0);
        }
        let mut namelen =
            std::mem::size_of::<nix::libc::sockaddr_storage>() as nix::libc::socklen_t;

        let ret = unsafe {
            nix::libc::recvfrom(
                fd,
                buf.as_mut_ptr() as *mut nix::libc::c_void,
                buf.len(),
                0,
                storage.as_mut_ptr() as *mut nix::libc::sockaddr,
                &mut namelen,
            )
        };
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        // SAFETY: `recvfrom` initialized `storage` up to `namelen` bytes (or left `ss_family == 0`).
        let storage = unsafe { storage.assume_init_ref() };
        if ret == 0 {
            if namelen == 0 || storage.ss_family == 0 {
                return Ok(UdpRecvOutcome::Eof);
            }
            return Ok(UdpRecvOutcome::ZeroAddressed);
        }
        let peer = parse_raw_sockaddr_storage(storage, namelen);
        return Ok(UdpRecvOutcome::Data(ret as usize, peer));
    }
}

/// Read from a connected UDP socket using `recvmsg` so addressed 0-byte datagrams
/// are ignored without false EOF, sticky `SHUT_RD` EOF returns `Ok(0)`, and
/// `EPOLLERR` (`ECONNREFUSED`) wakes immediately without spinning.
#[cfg_attr(not(any(target_os = "macos", target_os = "linux", target_os = "freebsd", target_os = "openbsd")), allow(dead_code))]
pub(crate) async fn recv_udp_connected(
    sock: &tokio::net::UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<usize> {
    use std::os::unix::io::AsRawFd;
    use tokio::io::Interest;

    loop {
        let ready = sock.ready(Interest::READABLE | Interest::ERROR).await?;
        let try_interest = if ready.is_readable() || ready.is_read_closed() {
            Interest::READABLE
        } else {
            Interest::ERROR
        };
        match sock.try_io(try_interest, || recv_udp_msg(sock.as_raw_fd(), buf)) {
            Ok(UdpRecvOutcome::Data(size, _)) => return Ok(size),
            Ok(UdpRecvOutcome::ZeroAddressed) => continue,
            Ok(UdpRecvOutcome::Eof) => return Ok(0),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if ready.is_read_closed() {
                    return Ok(0);
                }
                continue;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Choose the UDP idle timeout, applying the shorter DNS timeout only when the
/// payload itself was identified as DNS.
pub(crate) fn udp_session_timeout(
    sniffed_proto: Option<SniffedProtocol>,
    default_timeout: TimeoutSecs,
) -> Duration {
    if sniffed_proto == Some(SniffedProtocol::Dns) {
        Duration::from_secs(DNS_UDP_TIMEOUT_SECS)
    } else {
        default_timeout.as_duration()
    }
}

pub(crate) struct SniffedTcpRoute {
    pub(crate) context: RouteContext,
    pub(crate) initial_data: Vec<u8>,
}

/// Sniff HTTP/TLS/DNS-over-TCP on an inbound transparent stream and build its `RouteContext`.
pub(crate) async fn sniff_tcp_route<S: AsyncRead + Unpin>(
    inbound: &mut S,
    peer_addr: SocketAddr,
    orig_dst: SocketAddr,
) -> std::io::Result<Option<SniffedTcpRoute>> {
    sniff_tcp_route_with_proto(inbound, peer_addr, orig_dst, InboundProtocol::TPROXY).await
}

/// Sniff HTTP/TLS/DNS-over-TCP on an inbound stream with an explicit `InboundProtocol`.
pub(crate) async fn sniff_tcp_route_with_proto<S: AsyncRead + Unpin>(
    inbound: &mut S,
    peer_addr: SocketAddr,
    orig_dst: SocketAddr,
    inbound_proto: InboundProtocol,
) -> std::io::Result<Option<SniffedTcpRoute>> {
    let Some(sniffed) = crate::sniffer::sniff_tcp(inbound).await? else {
        return Ok(None);
    };
    let mut domain = sniffed.host.and_then(|s| {
        DomainName::try_from(s.host.as_str())
            .ok()
            .map(|name| (name, s.protocol))
    });

    if domain.is_none() && orig_dst.port() == 53 {
        domain = crate::sniffer::dns_parse::parse_host_tcp(&sniffed.data)
            .and_then(|s| DomainName::try_from(s.as_str()).ok())
            .map(|name| (name, Some(SniffedProtocol::Dns)));
    }

    let sniffed_proto = domain.as_ref().and_then(|(_, proto)| *proto);
    let target_addr = match domain {
        Some((name, _)) => TargetAddr::Domain {
            name,
            port: orig_dst.port(),
            resolved: Some(orig_dst),
        },
        None => TargetAddr::Ip(orig_dst),
    };

    Ok(Some(SniffedTcpRoute {
        context: RouteContext {
            src_addr: peer_addr,
            dst_addr: target_addr,
            inbound_proto: Some(inbound_proto),
            socket_type: SocketType::STREAM,
            sniffed_proto,
        },
        initial_data: sniffed.data,
    }))
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
struct UdpSessionKey {
    source: SocketAddr,
    target: SocketAddr,
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
impl UdpSessionKey {
    fn new(source: SocketAddr, target: SocketAddr) -> Self {
        Self {
            source: source.to_ipv6_sockaddr(),
            target: target.to_ipv6_sockaddr(),
        }
    }
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct UdpSessionId(u64);

#[cfg_attr(target_os = "macos", allow(dead_code))]
static NEXT_UDP_SESSION_ID: AtomicU64 = AtomicU64::new(1);

#[cfg_attr(target_os = "macos", allow(dead_code))]
fn next_udp_session_id() -> UdpSessionId {
    UdpSessionId(NEXT_UDP_SESSION_ID.fetch_add(1, Ordering::Relaxed))
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
struct UdpSessionEntry {
    id: UdpSessionId,
    packet_tx: mpsc::Sender<bytes::Bytes>,
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
struct UdpSessionTable {
    sessions: DashMap<UdpSessionKey, UdpSessionEntry>,
    track_stats: bool,
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
impl UdpSessionTable {
    fn new(track_stats: bool) -> Self {
        Self {
            sessions: DashMap::new(),
            track_stats,
        }
    }

    fn dispatch(
        &'static self,
        source_sockaddr: SocketAddr,
        target_sockaddr: SocketAddr,
        prefilled_data: bytes::Bytes,
        max_sessions: SessionLimit,
    ) -> Option<NewUdpSession> {
        let pkt_len = prefilled_data.len();
        let session_key = UdpSessionKey::new(source_sockaddr, target_sockaddr);

        // Existing sessions must remain usable after the global new-session limit
        // has been reached. Check the map before checking `len()`, and avoid
        // calling `len()` while holding a shard entry lock.
        if let Some(session) = self.sessions.get(&session_key) {
            let session_id = session.id;
            match handle_forward_result(
                session.packet_tx.try_send(prefilled_data.clone()),
                session_id,
                source_sockaddr,
                target_sockaddr,
                pkt_len,
            ) {
                None => return None,
                Some(stale_id) => {
                    drop(session);
                    self.sessions
                        .remove_if(&session_key, |_, entry| entry.id == stale_id);
                    debug!(
                        "udp relay: removed stale session {:?} <-> {:?}",
                        source_sockaddr, target_sockaddr
                    );
                }
            }
        }

        if max_sessions.is_reached(self.sessions.len()) {
            let label = if self.track_stats {
                "udp relay"
            } else {
                "udp bypass"
            };
            warn!(
                "{}: max sessions limit ({}) reached, dropping new session {:?} <-> {:?}",
                label, max_sessions, source_sockaddr, target_sockaddr
            );
            return None;
        }

        match self.sessions.entry(session_key) {
            Entry::Occupied(entry) => {
                let session_id = entry.get().id;
                if let Some(stale_id) = handle_forward_result(
                    entry.get().packet_tx.try_send(prefilled_data),
                    session_id,
                    source_sockaddr,
                    target_sockaddr,
                    pkt_len,
                ) {
                    drop(entry);
                    self.sessions
                        .remove_if(&session_key, |_, entry| entry.id == stale_id);
                    debug!(
                        "udp relay: removed stale session {:?} <-> {:?}",
                        source_sockaddr, target_sockaddr
                    );
                }
                None
            }
            Entry::Vacant(entry) => {
                let (tx, rx) = mpsc::channel(UDP_SESSION_CHANNEL_SIZE);
                if let Err(e) = tx.try_send(prefilled_data) {
                    error!("Failed to send init packet to new UDP session: {}", e);
                    return None;
                }

                let id = next_udp_session_id();
                entry.insert(UdpSessionEntry { id, packet_tx: tx });
                let lease = UdpSessionLease::new(self, session_key, id);
                Some(NewUdpSession {
                    packet_rx: rx,
                    lease,
                    active_sessions: self.sessions.len(),
                })
            }
        }
    }
}

/// Removes the session and updates stats when the relay task exits, including
/// early error/panic exits. Only removes the matching generation.
#[cfg_attr(target_os = "macos", allow(dead_code))]
#[must_use = "the lease must be held for the lifetime of the relay task"]
pub(super) struct UdpSessionLease {
    table: &'static UdpSessionTable,
    key: UdpSessionKey,
    id: UdpSessionId,
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
impl UdpSessionLease {
    fn new(table: &'static UdpSessionTable, key: UdpSessionKey, id: UdpSessionId) -> Self {
        if table.track_stats {
            UDP_STATS.session_start();
        }
        Self { table, key, id }
    }
}

impl Drop for UdpSessionLease {
    fn drop(&mut self) {
        self.table
            .sessions
            .remove_if(&self.key, |_, entry| entry.id == self.id);
        if self.table.track_stats {
            UDP_STATS.session_end(0);
        }
    }
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
static UDP_SESSIONS: Lazy<UdpSessionTable> = Lazy::new(|| UdpSessionTable::new(true));

#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(super) struct NewUdpSession {
    pub(super) packet_rx: mpsc::Receiver<bytes::Bytes>,
    pub(super) lease: UdpSessionLease,
    pub(super) active_sessions: usize,
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
fn handle_forward_result(
    res: std::result::Result<(), mpsc::error::TrySendError<bytes::Bytes>>,
    id: UdpSessionId,
    source_sockaddr: SocketAddr,
    target_sockaddr: SocketAddr,
    pkt_len: usize,
) -> Option<UdpSessionId> {
    match res {
        Ok(()) => {
            debug!(
                "udp relay: forwarded packet to existing session {:?} <-> {:?}, {} bytes",
                source_sockaddr, target_sockaddr, pkt_len
            );
            None
        }
        Err(mpsc::error::TrySendError::Full(_)) => {
            warn!(
                "udp relay: channel full for session {:?} <-> {:?}, packet dropped",
                source_sockaddr, target_sockaddr
            );
            None
        }
        Err(mpsc::error::TrySendError::Closed(_)) => Some(id),
    }
}

/// Route an incoming UDP packet into an active session channel or create a new
/// session when `max_sessions` allows.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(super) fn dispatch_udp_session(
    source_sockaddr: SocketAddr,
    target_sockaddr: SocketAddr,
    prefilled_data: bytes::Bytes,
    max_sessions: SessionLimit,
) -> Option<NewUdpSession> {
    UDP_SESSIONS.dispatch(source_sockaddr, target_sockaddr, prefilled_data, max_sessions)
}

async fn sniff_host_with_quic_aggregation(
    packet_rx: &mut mpsc::Receiver<bytes::Bytes>,
) -> (Option<SniffedHost>, Vec<bytes::Bytes>) {
    let mut buffered_packets = Vec::new();

    let Some(init_packet) = packet_rx.recv().await else {
        return (None, buffered_packets);
    };

    buffered_packets.push(init_packet.clone());

    if let Some(host) = crate::sniffer::dns_parse::parse_host(&init_packet) {
        debug!("DNS query domain parsed from first packet: {}", host);
        return (
            Some(SniffedHost {
                host,
                protocol: Some(SniffedProtocol::Dns),
            }),
            buffered_packets,
        );
    }

    let mut aggregator = QuicSniAggregator::new();
    match aggregator.process_packet(&init_packet) {
        QuicParseResult::Success(host) => {
            debug!("QUIC SNI parsed from first packet: {}", host.host);
            return (Some(host), buffered_packets);
        }
        QuicParseResult::NeedMoreData(dest_cid) => {
            debug!(
                "QUIC SNI needs more packets, dest_cid: {:x?}, waiting for additional packets",
                dest_cid
            );
        }
        QuicParseResult::Failed(e) => {
            debug!("QUIC parsing failed: {}, trying other protocols", e);
            if let Some(host) = crate::sniffer::parse_host(&init_packet) {
                return (
                    Some(SniffedHost {
                        host,
                        protocol: None,
                    }),
                    buffered_packets,
                );
            }
            return (None, buffered_packets);
        }
    }

    let timeout = tokio::time::sleep(Duration::from_millis(QUIC_SNI_AGGREGATION_TIMEOUT_MS));
    tokio::pin!(timeout);

    loop {
        if buffered_packets.len() >= QUIC_SNI_MAX_BUFFERED_PACKETS {
            debug!(
                "QUIC SNI aggregation: reached max buffered packets ({}), giving up",
                QUIC_SNI_MAX_BUFFERED_PACKETS
            );
            break;
        }

        tokio::select! {
            maybe_packet = packet_rx.recv() => {
                let Some(packet) = maybe_packet else {
                    break;
                };
                buffered_packets.push(packet.clone());

                match aggregator.process_packet(&packet) {
                    QuicParseResult::Success(host) => {
                        debug!(
                            "QUIC SNI parsed after {} packets: {}",
                            buffered_packets.len(),
                            host.host
                        );
                        return (Some(host), buffered_packets);
                    }
                    QuicParseResult::NeedMoreData(_) => {
                        debug!(
                            "QUIC SNI still needs more packets after {} packets",
                            buffered_packets.len()
                        );
                    }
                    QuicParseResult::Failed(e) => {
                        debug!(
                            "QUIC parsing failed after {} packets: {}",
                            buffered_packets.len(),
                            e
                        );
                        break;
                    }
                }
            }
            _ = &mut timeout => {
                debug!(
                    "QUIC SNI aggregation timeout after {}ms with {} packets",
                    QUIC_SNI_AGGREGATION_TIMEOUT_MS,
                    buffered_packets.len()
                );
                break;
            }
        }
    }

    (None, buffered_packets)
}

pub(crate) enum UdpRouteOutcome {
    Empty,
    Dropped {
        nxdomain_reply: Option<Vec<u8>>,
        #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
        dst_addr: TargetAddr,
        #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
        outbound_name: String,
    },
    Ready {
        target_socket: ProxyDgram,
        dst_addr: TargetAddr,
        sniffed_proto: Option<SniffedProtocol>,
        buffered_packets: Vec<bytes::Bytes>,
        #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
        outbound_name: String,
        is_proxy: bool,
    },
}

/// Sniff UDP payloads (DNS / QUIC / fallback) and resolve the outbound `ProxyDgram`.
pub(crate) async fn prepare_udp_route(
    packet_rx: &mut mpsc::Receiver<bytes::Bytes>,
    source_sockaddr: SocketAddr,
    target_sockaddr: SocketAddr,
    wire_target: SocketAddr,
    dns_drop_nxdomain: bool,
) -> Result<UdpRouteOutcome> {
    let (host, buffered_packets) = sniff_host_with_quic_aggregation(packet_rx).await;
    if buffered_packets.is_empty() {
        return Ok(UdpRouteOutcome::Empty);
    }

    let sniffed_proto = host.as_ref().and_then(|h| h.protocol);
    let dst_addr = match host.and_then(|h| DomainName::try_from(h.host.as_str()).ok()) {
        None => TargetAddr::Ip(wire_target),
        Some(name) => TargetAddr::Domain {
            name,
            port: target_sockaddr.port(),
            resolved: Some(target_sockaddr),
        },
    };

    let ctx = RouteContext {
        src_addr: source_sockaddr,
        dst_addr: dst_addr.clone(),
        inbound_proto: Some(InboundProtocol::TPROXY),
        socket_type: SocketType::DGRAM,
        sniffed_proto,
    };

    // Resolve synchronously and drop the SETTINGS read guard before any async DNS /
    // SOCKS5 handshake or socket-mark lookup so concurrent reloads can never deadlock.
    let (outbound, debug_timing, disable_ipv6, udp_fullcone, route_dur) = {
        let settings = get_settings().read().await;
        let (outbound, dur) = settings.routetable.resolve_dgram_outbound(&ctx)?;
        (
            outbound,
            settings.debug,
            settings.disable_ipv6,
            settings.udp_fullcone,
            dur,
        )
    };
    let outbound_name = outbound.name().to_string();
    let is_drop = matches!(outbound.target(), OutboundTarget::Drop);
    let is_proxy = matches!(outbound.target(), OutboundTarget::Socks5(_));

    let target_socket = match crate::rules::RouteTable::connect_dgram_outbound(
        outbound,
        &ctx,
        debug_timing,
        disable_ipv6,
        !udp_fullcone,
        route_dur,
    )
    .await
    {
        Ok(sock) => sock,
        Err(_) if is_drop => {
            let nxdomain_reply = build_dns_drop_reply(
                dns_drop_nxdomain,
                sniffed_proto,
                &buffered_packets[0],
            );
            return Ok(UdpRouteOutcome::Dropped {
                nxdomain_reply,
                dst_addr,
                outbound_name,
            });
        }
        Err(err) => return Err(err.into()),
    };

    Ok(UdpRouteOutcome::Ready {
        target_socket,
        dst_addr,
        sniffed_proto,
        buffered_packets,
        outbound_name,
        is_proxy,
    })
}

/// Only synthesize an NXDOMAIN response when `drop-reply.dns: nxdomain` is enabled
/// AND the dropped payload was actually identified as DNS.
pub(crate) fn build_dns_drop_reply(
    dns_drop_nxdomain: bool,
    sniffed_proto: Option<SniffedProtocol>,
    first_packet: &[u8],
) -> Option<Vec<u8>> {
    if dns_drop_nxdomain && sniffed_proto == Some(SniffedProtocol::Dns) {
        crate::sniffer::dns_parse::build_nxdomain_response(first_packet)
    } else {
        None
    }
}

/// Extract an IP address from a `ProxyDgram` response target, warning when
/// full-cone NAT encounters an unresolved domain response.
pub(crate) fn extract_udp_response_ip(addr: &TargetAddr) -> Option<SocketAddr> {
    match addr {
        TargetAddr::Ip(ip) => Some(*ip),
        TargetAddr::Domain {
            resolved: Some(ip), ..
        } => Some(*ip),
        TargetAddr::Domain {
            name,
            port,
            resolved: None,
        } => {
            warn!(
                "udp relay (fullcone): received response from domain {}:{} without resolved IP",
                name, port
            );
            None
        }
    }
}

/// Token-bucket rate limiter (refilled per second) for new full-cone peer state.
pub(crate) struct FullconeRateLimiter {
    tokens: u32,
    last_refill: Instant,
    limit: RateLimit,
}

impl FullconeRateLimiter {
    pub(crate) fn new(limit: RateLimit) -> Self {
        let initial = limit.get().map_or(0, std::num::NonZeroU32::get);
        Self {
            tokens: initial,
            last_refill: Instant::now(),
            limit,
        }
    }

    pub(crate) fn try_acquire(&mut self) -> bool {
        let Some(max_tokens) = self.limit.get().map(std::num::NonZeroU32::get) else {
            return true;
        };
        let now = Instant::now();
        if now.duration_since(self.last_refill).as_secs() >= 1 {
            self.tokens = max_tokens;
            self.last_refill = now;
        }
        if self.tokens > 0 {
            self.tokens -= 1;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static UDP_SESSION_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn udp_session_lease_removes_only_its_generation() {
        let _guard = UDP_SESSION_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let key = UdpSessionKey::new(
            "127.0.0.1:65100".parse().unwrap(),
            "127.0.0.1:65101".parse().unwrap(),
        );
        let (first_tx, _first_rx) = mpsc::channel(1);
        let first_id = next_udp_session_id();
        UDP_SESSIONS.sessions.insert(
            key,
            UdpSessionEntry {
                id: first_id,
                packet_tx: first_tx,
            },
        );
        let lease = UdpSessionLease::new(&*UDP_SESSIONS, key, first_id);

        let (second_tx, _second_rx) = mpsc::channel(1);
        let second_id = next_udp_session_id();
        UDP_SESSIONS.sessions.insert(
            key,
            UdpSessionEntry {
                id: second_id,
                packet_tx: second_tx,
            },
        );

        drop(lease);
        let preserved = UDP_SESSIONS
            .sessions
            .get(&key)
            .map(|entry| entry.id == second_id)
            .unwrap_or(false);
        UDP_SESSIONS.sessions.remove(&key);
        assert!(preserved, "old lease removed the replacement session");
    }

    #[test]
    fn dispatch_udp_session_routes_existing_and_enforces_limit() {
        let _guard = UDP_SESSION_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let src1: SocketAddr = "127.0.0.1:65200".parse().unwrap();
        let dst1: SocketAddr = "127.0.0.1:65201".parse().unwrap();
        let src2: SocketAddr = "127.0.0.1:65202".parse().unwrap();
        let dst2: SocketAddr = "127.0.0.1:65203".parse().unwrap();

        let limit_one = SessionLimit::from_raw(1);
        let mut s1 = dispatch_udp_session(src1, dst1, bytes::Bytes::from_static(b"one"), limit_one)
            .expect("first session should be created");
        assert_eq!(
            s1.packet_rx.try_recv().unwrap(),
            bytes::Bytes::from_static(b"one")
        );

        // Existing session still receives packets even while max_sessions == 1 is reached.
        assert!(
            dispatch_udp_session(src1, dst1, bytes::Bytes::from_static(b"two"), limit_one)
                .is_none()
        );
        assert_eq!(
            s1.packet_rx.try_recv().unwrap(),
            bytes::Bytes::from_static(b"two")
        );

        // New session is rejected when active session count >= max_sessions.
        assert!(
            dispatch_udp_session(src2, dst2, bytes::Bytes::from_static(b"blocked"), limit_one)
                .is_none()
        );

        drop(s1.lease);
        drop(s1.packet_rx);

        // Replacement session is allowed once the prior lease drops.
        let s2 = dispatch_udp_session(src2, dst2, bytes::Bytes::from_static(b"ok"), limit_one)
            .expect("second session should be created after first lease drops");
        drop(s2.lease);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn recv_udp_connected_returns_eof_after_shutdown_read() {
        use std::os::fd::AsRawFd;

        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(peer.local_addr().unwrap()).await.unwrap();

        let ret = unsafe { nix::libc::shutdown(sock.as_raw_fd(), nix::libc::SHUT_RD) };
        assert_eq!(
            ret,
            0,
            "shutdown(SHUT_RD) failed: {}",
            std::io::Error::last_os_error()
        );

        let mut buf = [0u8; 64];
        let size = tokio::time::timeout(
            Duration::from_millis(500),
            recv_udp_connected(&sock, &mut buf),
        )
        .await
        .expect("recv_udp_connected hung after SHUT_RD")
        .expect("recv_udp_connected errored after SHUT_RD");
        assert_eq!(size, 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn recv_udp_connected_skips_empty_datagram_and_delivers_payload() {
        let recv_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let recv_addr = recv_sock.local_addr().unwrap();
        let send_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let send_addr = send_sock.local_addr().unwrap();
        recv_sock.connect(send_addr).await.unwrap();
        send_sock.connect(recv_addr).await.unwrap();

        send_sock.send(b"").await.unwrap();
        let follow_up = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            send_sock.send(b"payload").await.unwrap();
        });

        let mut buf = [0u8; 64];
        let size = tokio::time::timeout(
            Duration::from_millis(500),
            recv_udp_connected(&recv_sock, &mut buf),
        )
        .await
        .expect("recv_udp_connected timed out waiting for follow-up datagram")
        .expect("recv_udp_connected failed");
        follow_up.await.unwrap();
        assert_eq!(&buf[..size], b"payload");
    }

    #[test]
    fn fullcone_rate_limiter_enforces_rate_and_allows_zero_unlimited() {
        let mut limited = FullconeRateLimiter::new(RateLimit::from_raw(2));
        assert!(limited.try_acquire());
        assert!(limited.try_acquire());
        assert!(!limited.try_acquire());

        let mut unlimited = FullconeRateLimiter::new(RateLimit::unlimited());
        for _ in 0..10 {
            assert!(unlimited.try_acquire());
        }
    }

    #[test]
    fn drop_reply_dns_only_fires_for_sniffed_dns_protocol() {
        // Construct a valid DNS query packet so build_nxdomain_response would succeed if called.
        let mut dns_pkt = Vec::new();
        dns_pkt.extend_from_slice(&0x1234u16.to_be_bytes());
        dns_pkt.extend_from_slice(&0x0100u16.to_be_bytes());
        dns_pkt.extend_from_slice(&1u16.to_be_bytes());
        dns_pkt.extend_from_slice(&0u16.to_be_bytes());
        dns_pkt.extend_from_slice(&0u16.to_be_bytes());
        dns_pkt.extend_from_slice(&0u16.to_be_bytes());
        dns_pkt.push(7);
        dns_pkt.extend_from_slice(b"example");
        dns_pkt.push(3);
        dns_pkt.extend_from_slice(b"com");
        dns_pkt.push(0);
        dns_pkt.extend_from_slice(&1u16.to_be_bytes());
        dns_pkt.extend_from_slice(&1u16.to_be_bytes());

        assert!(build_dns_drop_reply(true, Some(SniffedProtocol::Dns), &dns_pkt).is_some());
        assert!(build_dns_drop_reply(false, Some(SniffedProtocol::Dns), &dns_pkt).is_none());
        assert!(build_dns_drop_reply(true, None, &dns_pkt).is_none());
        assert!(build_dns_drop_reply(true, Some(SniffedProtocol::QuicV1), &dns_pkt).is_none());
    }

    #[test]
    fn icmp_port_unreachable_builders_encode_headers_and_checksums() {
        let c4: SocketAddrV4 = "192.168.51.235:54321".parse().unwrap();
        let s4: SocketAddrV4 = "198.51.100.10:443".parse().unwrap();
        let payload = vec![0xab; 1200];
        let v4 = build_icmp_port_unreachable_v4(c4, s4, &payload);
        assert_eq!(v4[0], 3); // Dest Unreachable
        assert_eq!(v4[1], 3); // Port Unreachable
        assert_eq!(v4.len(), 8 + 20 + 8 + ICMP_QUOTED_PAYLOAD_MAX);
        // Checksum over entire ICMPv4 packet verifies to 0
        assert_eq!(internet_checksum(&v4), 0);
        // Quoted IPv4 header checksum verifies to 0
        assert_eq!(internet_checksum(&v4[8..28]), 0);
        assert_eq!(&v4[20..24], &c4.ip().octets());
        assert_eq!(&v4[24..28], &s4.ip().octets());
        assert_eq!(&v4[28..30], &c4.port().to_be_bytes());
        assert_eq!(&v4[30..32], &s4.port().to_be_bytes());

        let c6: SocketAddrV6 = "[2408:8240:214:e9f0::1234]:54321".parse().unwrap();
        let s6: SocketAddrV6 = "[2408:874c:1ff:10:5e::3]:443".parse().unwrap();
        let v6 = build_icmp_port_unreachable_v6(c6, s6, &payload);
        assert_eq!(v6[0], 1); // Dest Unreachable
        assert_eq!(v6[1], 4); // Port Unreachable
        assert_eq!(v6.len(), 8 + 40 + 8 + ICMP_QUOTED_PAYLOAD_MAX);
        assert_eq!(v6[14], 17); // Next Header = UDP
        assert_eq!(&v6[16..32], &c6.ip().octets());
        assert_eq!(&v6[32..48], &s6.ip().octets());
        assert_eq!(&v6[48..50], &c6.port().to_be_bytes());
        assert_eq!(&v6[50..52], &s6.port().to_be_bytes());
    }
}
