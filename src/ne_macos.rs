//! Embedded macOS `NETransparentProxyProvider` flow bridge.
//!
//! Feeds `NEAppProxyTCPFlow` and `NEAppProxyUDPFlow` directly into `rfor`'s
//! real sniffer (`HTTP Host` / `TLS SNI` / `DNS` / `QUIC v1 & v2`),
//! `RouteTable`, `BypassFilter`, `PortFilter`, `AppFilter`, and outbound
//! connectors while tracking per-app live traffic telemetry for the macOS GUI.

use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::fs::{DirBuilder, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once, OnceLock, RwLock};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use dashmap::DashMap;
use ipnet::{Ipv4Net, Ipv6Net};
use iprange::IpRange;
use serde::{Serialize, Serializer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

use crate::get_settings;
use crate::rules::{DomainName, OutboundTarget, TargetAddr};
use crate::settings::{
    AppFilterMode, AppPattern, BypassCidrs, InterceptMode, PortSet, SessionLimit, Settings,
};
use crate::sniffer::SniffedProtocol;
use crate::stats::UDP_STATS;
use crate::tproxy::common;
use crate::utils::transfer_stream_with_outbound;

/// Default private and reserved IPv4 ranges excluded from transparent proxy routing.
const LOCAL_USERSPACE_BYPASS_V4: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
];

/// Default private and reserved IPv6 ranges excluded from transparent proxy routing.
const LOCAL_USERSPACE_BYPASS_V6: &[&str] = &[
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

#[derive(Debug, Clone, Default)]
struct BypassFilter {
    v4: IpRange<Ipv4Net>,
    v6: IpRange<Ipv6Net>,
}

impl BypassFilter {
    fn for_local(bypass_cidrs: &BypassCidrs) -> Self {
        let mut v4 = IpRange::new();
        for raw in LOCAL_USERSPACE_BYPASS_V4 {
            let net: Ipv4Net = raw.parse().expect("valid built-in IPv4 bypass CIDR");
            v4.add(net.trunc());
        }
        for &net in &bypass_cidrs.v4 {
            v4.add(net.trunc());
        }
        v4.simplify();

        let mut v6 = IpRange::new();
        for raw in LOCAL_USERSPACE_BYPASS_V6 {
            let net: Ipv6Net = raw.parse().expect("valid built-in IPv6 bypass CIDR");
            v6.add(net.trunc());
        }
        for &net in &bypass_cidrs.v6 {
            v6.add(net.trunc());
        }
        v6.simplify();

        Self { v4, v6 }
    }

    fn matches(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.v4.contains(&v4),
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    self.v4.contains(&mapped)
                } else {
                    self.v6.contains(&v6)
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
struct PortFilter {
    ports: PortSet,
}

impl PortFilter {
    fn from_port_set(ports: PortSet) -> Self {
        Self { ports }
    }

    #[cfg(test)]
    fn parse(ports: &str) -> Result<Self> {
        Ok(Self {
            ports: PortSet::parse(ports)?,
        })
    }

    fn matches(&self, port: u16) -> bool {
        self.ports.matches(port)
    }
}

type UdpReplyMsg = (Vec<u8>, SocketAddr, SocketAddr);

fn allow_fullcone_peer(
    peers: &mut HashMap<SocketAddr, Instant>,
    rate_limiter: &mut common::FullconeRateLimiter,
    peer: SocketAddr,
    max_peers: SessionLimit,
    peer_timeout: Duration,
) -> bool {
    let now = Instant::now();
    if let Some(last) = peers.get_mut(&peer) {
        *last = now;
        return true;
    }

    peers.retain(|_, ts| now.duration_since(*ts) < peer_timeout);
    if !rate_limiter.try_acquire() {
        return false;
    }

    if max_peers.is_reached(peers.len()) {
        if let Some(oldest) = peers
            .iter()
            .min_by_key(|(_, ts)| *ts)
            .map(|(addr, _)| *addr)
        {
            peers.remove(&oldest);
        }
    }

    peers.insert(peer, now);
    true
}

async fn relay_udp_packet(
    mut packet_rx: mpsc::Receiver<Bytes>,
    reply_tx: mpsc::Sender<UdpReplyMsg>,
    source_sockaddr: SocketAddr,
    target_sockaddr: SocketAddr,
    identity: AppIdentity,
) -> Result<()> {
    let settings = get_settings().read().await;
    let udp_fullcone = settings.udp_fullcone;
    let udp_timeout = settings.udp_timeout;
    let fullcone_max_sockets = settings.udp_fullcone_max_sockets;
    let fullcone_socket_timeout = settings.udp_fullcone_socket_timeout;
    let fullcone_rate_limit = settings.udp_fullcone_rate_limit;
    let dns_drop_nxdomain = matches!(
        settings.drop_reply.dns,
        crate::settings::DnsDropReply::Nxdomain
    );
    drop(settings);

    let (target_socket, dst_addr, sniffed_proto, buffered_packets, is_proxy) =
        match common::prepare_udp_route(
            &mut packet_rx,
            source_sockaddr,
            target_sockaddr,
            target_sockaddr,
            dns_drop_nxdomain,
        )
        .await?
        {
            common::UdpRouteOutcome::Empty => return Ok(()),
            common::UdpRouteOutcome::Dropped {
                nxdomain_reply,
                dst_addr,
                outbound_name,
            } => {
                let target_label = match &dst_addr {
                    TargetAddr::Domain { name, port, .. } => format!("{name}:{port}"),
                    TargetAddr::Ip(addr) => addr.to_string(),
                };
                record_flow_event(
                    &identity,
                    FlowProtocol::Udp,
                    target_label,
                    FlowAction::Drop,
                    &outbound_name,
                    0,
                );
                if let Some(resp) = nxdomain_reply {
                    let _ = reply_tx.try_send((resp, target_sockaddr, source_sockaddr));
                }
                return Ok(());
            }
            common::UdpRouteOutcome::Ready {
                target_socket,
                dst_addr,
                sniffed_proto,
                buffered_packets,
                outbound_name,
                is_proxy,
            } => {
                let target_label = match &dst_addr {
                    TargetAddr::Domain { name, port, .. } => format!("{name}:{port}"),
                    TargetAddr::Ip(addr) => addr.to_string(),
                };
                let action = if is_proxy {
                    FlowAction::Proxy
                } else {
                    FlowAction::Direct
                };
                record_flow_event(
                    &identity,
                    FlowProtocol::Udp,
                    target_label,
                    action,
                    &outbound_name,
                    0,
                );
                (
                    target_socket,
                    dst_addr,
                    sniffed_proto,
                    buffered_packets,
                    is_proxy,
                )
            }
        };

    // For DNS queries, `dst_addr` holds the *queried* domain for routing, while the packet
    // itself must still be addressed to the original DNS server IP (`target_sockaddr`).
    // For non-DNS flows (e.g. QUIC SNI), preserve `TargetAddr::Domain` so SOCKS5 upstreams
    // receive `ATYP=DOMAIN` and can apply domain rules / remote DNS (direct UDP sockets still
    // use `resolved: Some(target_sockaddr)` without re-resolving).
    let send_target = if sniffed_proto == Some(SniffedProtocol::Dns) {
        TargetAddr::Ip(target_sockaddr)
    } else {
        dst_addr.clone()
    };

    for packet in &buffered_packets {
        target_socket.send_to(packet, &send_target).await?;
        UDP_STATS.add_bytes(packet.len() as u64);
    }

    let timeout = common::udp_session_timeout(sniffed_proto, udp_timeout);
    let peer_idle_timeout = fullcone_socket_timeout.as_duration();
    let mut last_active = tokio::time::Instant::now();
    let sleep = tokio::time::sleep_until(last_active + timeout);
    tokio::pin!(sleep);

    const UDP_BURST_BATCH: usize = 32;
    let mut fullcone_peers = HashMap::<SocketAddr, Instant>::new();
    let mut rate_limiter = common::FullconeRateLimiter::new(fullcone_rate_limit);
    let mut dst_buffer = vec![0u8; 0x10000];

    loop {
        tokio::select! {
            maybe_packet = packet_rx.recv() => {
                let Some(first_pkt) = maybe_packet else { break };
                let mut batch_bytes = 0u64;
                let mut closed = false;
                let mut next_pkt = Some(first_pkt);
                for i in 0..UDP_BURST_BATCH {
                    let packet = if i == 0 {
                        next_pkt.take().unwrap()
                    } else {
                        match packet_rx.try_recv() {
                            Ok(p) => p,
                            Err(_) => break,
                        }
                    };
                    match target_socket.send_to(&packet, &send_target).await {
                        Ok(_) => {
                            batch_bytes += packet.len() as u64;
                            debug!("NE udp relay: {:?} -> {} ({} bytes)", source_sockaddr, &dst_addr, packet.len());
                        }
                        Err(e) => {
                            error!("NE failed to send udp packet to target: {}", e);
                            closed = true;
                            break;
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
            }
            val = target_socket.recv_from(&mut dst_buffer) => {
                match val {
                    Ok((range, _)) if range.is_empty() => break,
                    Ok((range, addr)) => {
                        let payload = &dst_buffer[range];
                        let size = payload.len();
                        let matches_sent_domain = match (&addr, &send_target) {
                            (
                                TargetAddr::Domain { name: rname, port: rport, .. },
                                TargetAddr::Domain { name: sname, port: sport, .. },
                            ) => rname == sname && rport == sport,
                            _ => false,
                        };

                        let reply_src = if matches_sent_domain {
                            target_sockaddr
                        } else if let Some(resp_ip) =
                            common::extract_udp_response_ip(&addr).map(common::unmap_ipv4_mapped)
                        {
                            let is_expected_target = common::canonical_ipv6(resp_ip.ip())
                                == common::canonical_ipv6(target_sockaddr.ip())
                                && resp_ip.port() == target_sockaddr.port();

                            if is_expected_target {
                                target_sockaddr
                            } else if is_proxy
                                && !udp_fullcone
                                && matches!(send_target, TargetAddr::Domain { .. })
                                && resp_ip.port() == target_sockaddr.port()
                            {
                                // SOCKS5 resolved the domain remotely to a different IP; map the
                                // reply back to the original destination socket address the client expects.
                                target_sockaddr
                            } else if udp_fullcone {
                                if resp_ip.is_ipv4() != source_sockaddr.is_ipv4() {
                                    continue;
                                }
                                if !allow_fullcone_peer(
                                    &mut fullcone_peers,
                                    &mut rate_limiter,
                                    resp_ip,
                                    fullcone_max_sockets,
                                    peer_idle_timeout,
                                ) {
                                    continue;
                                }
                                resp_ip
                            } else {
                                continue;
                            }
                        } else {
                            continue;
                        };

                        last_active = tokio::time::Instant::now();
                        UDP_STATS.add_bytes(size as u64);
                        match reply_tx.try_send((
                            payload.to_vec(),
                            reply_src,
                            source_sockaddr,
                        )) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                debug!(
                                    "NE UDP reply channel full for {source_sockaddr} <- {reply_src}, dropping datagram"
                                );
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => break,
                        }
                    }
                    Err(e) if common::is_udp_peer_closed(&e) => break,
                    Err(e) => {
                        error!("NE failed to receive udp packet from target: {}", e);
                        break;
                    }
                }
            }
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

const UDP_SESSION_CHANNEL_CAP: usize = 512;
const UDP_REPLY_CHANNEL_CAP: usize = 1024;
const MAX_RECENT_FLOWS_PER_APP: usize = 200;
const MAX_TRACKED_APPS: usize = 256;
const MAX_SNAPSHOT_RECENT_FLOWS: usize = 1000;
const MAX_IPC_LOG_BYTES: usize = 256 * 1024;
const MAX_IPC_TRAFFIC_BYTES: usize = 512 * 1024;
const MAX_LOG_FILE_BYTES: u64 = 10 * 1024 * 1024;
const MAX_LOG_TAIL_LINES: usize = 300;
const MAX_LOG_LINE_BYTES: usize = 4096;
const LOG_SEED_TAIL_BYTES: u64 = 128 * 1024;
const DEFAULT_ROOT_LOG_PATH: &str = "/Library/Logs/rfor/rfor-ne.log";

#[repr(transparent)]
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct TcpFlowHandle(pub u64);

#[repr(transparent)]
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct UdpFlowHandle(pub u64);

#[repr(i32)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum CloseMode {
    HalfClose = 0,
    Abort = 1,
}

#[repr(i32)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum PushResult {
    Ok = 0,
    Closed = -1,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppIdentity {
    pub app_key: String,
    pub display_name: String,
    pub signing_id: Option<String>,
    pub exe_path: Option<String>,
    pub bundle_path: Option<String>,
}

impl AppIdentity {
    pub fn from_raw(signing_id: Option<&str>, exe_path: Option<&str>) -> Self {
        let sig = signing_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let exe = exe_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        // Extract enclosing `.app` bundle path & display name if present.
        let mut bundle_path: Option<String> = None;
        let mut display_name = String::new();
        if let Some(ref exe_str) = exe {
            let mut prefix = String::new();
            for comp in exe_str.split('/') {
                if comp.is_empty() {
                    continue;
                }
                prefix.push('/');
                prefix.push_str(comp);
                if let Some(stem) = comp.strip_suffix(".app") {
                    bundle_path = Some(prefix.clone());
                    if !stem.is_empty() {
                        display_name = stem.to_string();
                    }
                    break;
                }
            }
            if display_name.is_empty() {
                if let Some(base) = Path::new(exe_str).file_name().and_then(|s| s.to_str()) {
                    display_name = base.to_string();
                }
            }
        }

        let app_key = if let Some(ref sig_str) = sig {
            sig_str.clone()
        } else if !display_name.is_empty() {
            display_name.clone()
        } else {
            "unknown".to_string()
        };

        if display_name.is_empty() {
            display_name = sig
                .as_deref()
                .and_then(|s| s.rsplit('.').next())
                .filter(|s| !s.is_empty())
                .unwrap_or(&app_key)
                .to_string();
        }

        Self {
            app_key,
            display_name,
            signing_id: sig,
            exe_path: exe,
            bundle_path,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FlowAction {
    Proxy,
    Direct,
    Drop,
    BypassApp,
    BypassCidr,
    BypassPort,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum FlowProtocol {
    Tcp,
    Udp,
}

fn serialize_optional_flow_action<S: Serializer>(
    action: &Option<FlowAction>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    match action {
        Some(a) => a.serialize(serializer),
        None => serializer.serialize_str(""),
    }
}

#[repr(C)]
pub struct UdpDatagramC {
    pub data: *const u8,
    pub len: usize,
    pub remote_ip: *const std::ffi::c_char,
    pub remote_port: u16,
}

pub type TcpWriteCallback = extern "C" fn(ctx: *mut std::ffi::c_void, data: *const u8, len: usize);
pub type TcpReadCallback = extern "C" fn(ctx: *mut std::ffi::c_void);
pub type TcpCloseCallback = extern "C" fn(ctx: *mut std::ffi::c_void, err_code: i32);
pub type UdpRecvCallback = extern "C" fn(
    ctx: *mut std::ffi::c_void,
    datagrams: *const UdpDatagramC,
    count: usize,
);
pub type UdpCloseCallback = extern "C" fn(ctx: *mut std::ffi::c_void, err_code: i32);

#[derive(Clone, Copy)]
struct SendCtx(*mut std::ffi::c_void);
unsafe impl Send for SendCtx {}
unsafe impl Sync for SendCtx {}
impl SendCtx {
    fn as_ptr(self) -> *mut std::ffi::c_void {
        self.0
    }
}

/// Built-in OS-level processes that must never be transparently intercepted by
/// `rfor`: other macOS System Extensions (VPN/firewall/EDR), core Apple network
/// control daemons, and `rfor` itself. Third-party apps (including corporate VPN
/// clients) are handled generically via `NEAppProxyFlow.isBound` bypass and
/// user-controlled `.app` bundle filtering.
fn is_builtin_protected_process(identity: &AppIdentity) -> bool {
    const PROTECTED_APPLE_SIGNING_IDS: &[&str] = &[
        "com.apple.configd",
        "com.apple.nesessionmanager",
        "com.apple.nehelper",
        "com.apple.networkserviceproxy",
        "com.apple.mdnsresponder",
        "com.apple.airport.airportd",
        "com.apple.symptomsd",
    ];

    let lower_path = identity.exe_path.as_deref().map(str::to_ascii_lowercase);
    let lower_sig = identity.signing_id.as_deref().map(str::to_ascii_lowercase);

    // Only trust SIP-protected `/Library/SystemExtensions/` paths for system extensions.
    if let Some(path) = lower_path.as_deref() {
        if path.starts_with("/library/systemextensions/") && path.contains(".systemextension/") {
            return true;
        }
    }

    if let (Some(sig), Some(path)) = (lower_sig.as_deref(), lower_path.as_deref()) {
        // Require SIP-protected Apple system path so ad-hoc signed user binaries cannot spoof Apple daemon IDs.
        let is_apple_sip_path = path.starts_with("/usr/libexec/")
            || path.starts_with("/usr/sbin/")
            || path.starts_with("/system/library/");
        if is_apple_sip_path && PROTECTED_APPLE_SIGNING_IDS.contains(&sig) {
            return true;
        }

        // Self-protection anchored to standard install / staged extension locations.
        let is_rfor_sig = sig == "yuguorui.rforapp" || sig.starts_with("yuguorui.rforapp.");
        let is_rfor_path = path.starts_with("/applications/rfor.app/")
            || path.starts_with("/library/systemextensions/");
        if is_rfor_sig && is_rfor_path {
            return true;
        }
    }

    false
}

#[derive(Debug, Clone, Default)]
pub struct AppFilter {
    mode: AppFilterMode,
}

impl AppFilter {
    pub fn from_mode(mode: AppFilterMode) -> Self {
        Self { mode }
    }

    fn list_matches(patterns: &[AppPattern], identity: &AppIdentity) -> bool {
        if patterns.is_empty() {
            return false;
        }
        let mut candidates: Vec<String> = Vec::with_capacity(4);
        if let Some(sig) = identity.signing_id.as_deref() {
            candidates.push(sig.to_ascii_lowercase());
        }
        if let Some(path) = identity.exe_path.as_deref() {
            let lower_path = path.to_ascii_lowercase();
            if let Some(base) = Path::new(&lower_path).file_name().and_then(|s| s.to_str()) {
                candidates.push(base.to_string());
            }
            let mut prefix = String::new();
            for comp in lower_path.split('/') {
                if comp.is_empty() {
                    continue;
                }
                prefix.push('/');
                prefix.push_str(comp);
                if let Some(stem) = comp.strip_suffix(".app") {
                    candidates.push(prefix.clone());
                    candidates.push(comp.to_string());
                    if !stem.is_empty() {
                        candidates.push(stem.to_string());
                    }
                }
            }
            candidates.push(lower_path);
        }

        patterns
            .iter()
            .any(|pat| candidates.iter().any(|cand| pat.matches(cand)))
    }

    /// Return `true` if traffic from `identity` should be intercepted.
    pub fn should_intercept(&self, identity: &AppIdentity) -> bool {
        match &self.mode {
            AppFilterMode::Blocklist(blocklist) => !Self::list_matches(blocklist, identity),
            AppFilterMode::Allowlist { allow, exclude } => {
                !Self::list_matches(exclude, identity) && Self::list_matches(allow, identity)
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AppTrafficEntry {
    pub app_key: String,
    pub display_name: String,
    pub signing_id: String,
    pub exe_path: String,
    pub app_bundle_path: String,
    pub proxied_flows: u64,
    pub direct_flows: u64,
    pub bypassed_flows: u64,
    pub dropped_flows: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub last_target: String,
    #[serde(serialize_with = "serialize_optional_flow_action")]
    pub last_action: Option<FlowAction>,
    pub last_outbound: String,
    pub last_seen: u64,
    #[serde(skip)]
    pub first_seen_seq: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecentFlowEntry {
    pub id: u64,
    pub timestamp: u64,
    pub app_key: String,
    pub display_name: String,
    pub signing_id: String,
    pub exe_path: String,
    pub protocol: FlowProtocol,
    pub target: String,
    pub action: FlowAction,
    pub outbound: String,
    pub bytes: u64,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppTrafficSnapshot {
    pub updated_at: u64,
    pub apps: Vec<AppTrafficEntry>,
    pub recent_flows: Vec<RecentFlowEntry>,
}

struct NeRuntimeState {
    bypass_filter: BypassFilter,
    port_filter: PortFilter,
    app_filter: AppFilter,
    udp_enabled: bool,
    udp_timeout: Duration,
    udp_max_sessions: SessionLimit,
    excluded_cidrs: Vec<String>,
}

/// Pull-driven single-slot inbound state for a TCP flow.
///
/// Rust requests the next `NEAppProxyTCPFlow.readData` via `TcpReadCallback` only when
/// `slot` is emptied by `NeTcpStream::poll_read`, yielding double-buffered pipelining
/// with at most one buffered chunk and direct kernel-to-kernel TCP backpressure.
struct TcpInboundState {
    slot: Option<Vec<u8>>,
    read_in_flight: bool,
    closed: bool,
    waker: Option<Waker>,
}

/// Completion-driven single-in-flight outbound state for a TCP flow.
///
/// Rust hands one write chunk at a time to `NEAppProxyTCPFlow.write` and waits for
/// `tcp_write_done` before issuing the next chunk, achieving natural double-buffering
/// with `copy_bidirectional`'s own buffer and zero hardcoded window constants.
struct TcpOutboundState {
    write_in_flight: bool,
    closed: bool,
    waker: Option<Waker>,
}

struct TcpFlowEntry {
    inbound: Arc<Mutex<TcpInboundState>>,
    outbound: Arc<Mutex<TcpOutboundState>>,
    abort_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

struct UdpWriteState {
    in_flight: bool,
    waker: Option<Waker>,
}

struct UdpFlowEntry {
    src_addr: SocketAddr,
    identity: AppIdentity,
    reply_tx: mpsc::Sender<UdpReplyMsg>,
    write_state: Arc<Mutex<UdpWriteState>>,
    sessions: Mutex<HashMap<SocketAddr, mpsc::Sender<Bytes>>>,
    cancel: tokio::sync::watch::Sender<bool>,
    close_error: Arc<AtomicI32>,
}

struct RotatingLogFile {
    dir_fd: OwnedFd,
    file_name: CString,
    backup_name: CString,
    owner_uid: u32,
    owner_gid: u32,
    file: std::fs::File,
    bytes_written: u64,
}

#[derive(Default)]
struct LogTailRing {
    lines: VecDeque<String>,
    partial: String,
}

fn truncate_utf8(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
}

impl LogTailRing {
    fn push_bytes(&mut self, buf: &[u8]) {
        // Replace interior NUL bytes so CString conversion in FFI never fails with NULL.
        let raw = String::from_utf8_lossy(buf);
        let text: std::borrow::Cow<'_, str> = if raw.contains('\0') {
            std::borrow::Cow::Owned(raw.replace('\0', " "))
        } else {
            raw
        };
        for chunk in text.split_inclusive('\n') {
            if let Some(stripped) = chunk.strip_suffix('\n') {
                let mut line = std::mem::take(&mut self.partial);
                line.push_str(stripped.trim_end_matches('\r'));
                truncate_utf8(&mut line, MAX_LOG_LINE_BYTES);
                if !line.is_empty() {
                    if self.lines.len() >= MAX_LOG_TAIL_LINES {
                        self.lines.pop_front();
                    }
                    self.lines.push_back(line);
                }
            } else {
                self.partial.push_str(chunk);
                truncate_utf8(&mut self.partial, MAX_LOG_LINE_BYTES);
            }
        }
    }

    fn clear(&mut self) {
        self.lines.clear();
        self.partial.clear();
    }

    fn snapshot(&self) -> String {
        self.snapshot_bounded(MAX_IPC_LOG_BYTES)
    }

    fn snapshot_bounded(&self, max_bytes: usize) -> String {
        if max_bytes == 0 {
            return String::new();
        }
        let mut selected: Vec<&str> = Vec::new();
        let mut total = 0usize;

        if !self.partial.is_empty() {
            if self.partial.len() <= max_bytes {
                total += self.partial.len();
                selected.push(self.partial.as_str());
            } else {
                let mut s = self.partial.clone();
                truncate_utf8(&mut s, max_bytes);
                return s;
            }
        }

        for line in self.lines.iter().rev() {
            let sep = usize::from(!selected.is_empty());
            let needed = line.len().saturating_add(sep);
            if total.saturating_add(needed) > max_bytes {
                if selected.is_empty() {
                    let mut s = line.clone();
                    truncate_utf8(&mut s, max_bytes);
                    return s;
                }
                break;
            }
            total += needed;
            selected.push(line.as_str());
        }

        selected.reverse();
        selected.join("\n")
    }
}

static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static LOG_INIT: Once = Once::new();
static LOG_FILE: OnceLock<Mutex<Option<RotatingLogFile>>> = OnceLock::new();
static LOG_TAIL_RING: OnceLock<Mutex<LogTailRing>> = OnceLock::new();
static ENGINE_STATE: OnceLock<RwLock<Option<Arc<NeRuntimeState>>>> = OnceLock::new();
static GEO_SEARCH_DIRS: OnceLock<RwLock<Vec<PathBuf>>> = OnceLock::new();
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);
static NEXT_FLOW_LOG_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_APP_ORDER: AtomicU64 = AtomicU64::new(1);
static NE_ACTIVE_UDP_SESSIONS: AtomicUsize = AtomicUsize::new(0);
static TCP_FLOWS: OnceLock<DashMap<TcpFlowHandle, TcpFlowEntry>> = OnceLock::new();
static UDP_FLOWS: OnceLock<DashMap<UdpFlowHandle, Arc<UdpFlowEntry>>> = OnceLock::new();
static APP_TRAFFIC: OnceLock<DashMap<String, AppTrafficEntry>> = OnceLock::new();
static APP_RECENT_FLOWS: OnceLock<DashMap<String, VecDeque<RecentFlowEntry>>> = OnceLock::new();

fn rt() -> &'static tokio::runtime::Runtime {
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("rfor-ne")
            .build()
            .expect("failed to build Tokio runtime for rfor macOS Network Extension")
    })
}

fn engine_state_lock() -> &'static RwLock<Option<Arc<NeRuntimeState>>> {
    ENGINE_STATE.get_or_init(|| RwLock::new(None))
}

fn tcp_flows() -> &'static DashMap<TcpFlowHandle, TcpFlowEntry> {
    TCP_FLOWS.get_or_init(DashMap::new)
}

fn udp_flows() -> &'static DashMap<UdpFlowHandle, Arc<UdpFlowEntry>> {
    UDP_FLOWS.get_or_init(DashMap::new)
}

fn app_traffic() -> &'static DashMap<String, AppTrafficEntry> {
    APP_TRAFFIC.get_or_init(DashMap::new)
}

fn app_recent_flows() -> &'static DashMap<String, VecDeque<RecentFlowEntry>> {
    APP_RECENT_FLOWS.get_or_init(DashMap::new)
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn evict_excess_tracked_apps(keep_key: &str) {
    let total = app_traffic().len();
    if total <= MAX_TRACKED_APPS {
        return;
    }
    let excess = total - MAX_TRACKED_APPS;
    let mut candidates: Vec<(u64, u64, String)> = app_traffic()
        .iter()
        .filter(|e| e.key().as_str() != keep_key)
        .map(|e| {
            (
                e.value().last_seen,
                e.value().first_seen_seq,
                e.key().clone(),
            )
        })
        .collect();
    candidates.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (_, _, key) in candidates.into_iter().take(excess) {
        app_traffic().remove(&key);
        app_recent_flows().remove(&key);
    }
}

fn record_flow_event(
    identity: &AppIdentity,
    protocol: FlowProtocol,
    target: String,
    action: FlowAction,
    outbound: &str,
    initial_bytes: u64,
) -> String {
    let ts = now_epoch_secs();
    let app_key = &identity.app_key;
    let sig = identity.signing_id.as_deref().unwrap_or("");
    let exe = identity.exe_path.as_deref().unwrap_or("");
    let bundle_path = identity.bundle_path.as_deref().unwrap_or("");

    let mut inserted_new_app = false;
    app_traffic()
        .entry(app_key.clone())
        .and_modify(|e| {
            if e.exe_path.is_empty() && !exe.is_empty() {
                e.exe_path = exe.to_string();
            }
            if e.app_bundle_path.is_empty() && !bundle_path.is_empty() {
                e.app_bundle_path = bundle_path.to_string();
            }
            match action {
                FlowAction::Proxy => e.proxied_flows += 1,
                FlowAction::Direct => e.direct_flows += 1,
                FlowAction::Drop => e.dropped_flows += 1,
                FlowAction::BypassApp | FlowAction::BypassCidr | FlowAction::BypassPort => {
                    e.bypassed_flows += 1
                }
            }
            e.tx_bytes += initial_bytes;
            e.last_target = target.clone();
            e.last_action = Some(action);
            e.last_outbound = outbound.to_string();
            e.last_seen = ts;
        })
        .or_insert_with(|| {
            inserted_new_app = true;
            AppTrafficEntry {
                app_key: app_key.clone(),
                display_name: identity.display_name.clone(),
                signing_id: sig.to_string(),
                exe_path: exe.to_string(),
                app_bundle_path: bundle_path.to_string(),
                proxied_flows: u64::from(action == FlowAction::Proxy),
                direct_flows: u64::from(action == FlowAction::Direct),
                bypassed_flows: u64::from(matches!(
                    action,
                    FlowAction::BypassApp | FlowAction::BypassCidr | FlowAction::BypassPort
                )),
                dropped_flows: u64::from(action == FlowAction::Drop),
                tx_bytes: initial_bytes,
                rx_bytes: 0,
                last_target: target.clone(),
                last_action: Some(action),
                last_outbound: outbound.to_string(),
                last_seen: ts,
                first_seen_seq: NEXT_APP_ORDER.fetch_add(1, Ordering::Relaxed),
            }
        });

    {
        let mut q = app_recent_flows()
            .entry(app_key.clone())
            .or_insert_with(|| VecDeque::with_capacity(MAX_RECENT_FLOWS_PER_APP));
        if let Some(existing) = q
            .iter_mut()
            .find(|f| f.protocol == protocol && f.target.eq_ignore_ascii_case(&target))
        {
            existing.timestamp = ts;
            existing.action = action;
            existing.outbound = outbound.to_string();
            existing.bytes = existing.bytes.saturating_add(initial_bytes);
            existing.count = existing.count.saturating_add(1);
            if existing.exe_path.is_empty() && !exe.is_empty() {
                existing.exe_path = exe.to_string();
            }
            if existing.signing_id.is_empty() && !sig.is_empty() {
                existing.signing_id = sig.to_string();
            }
        } else {
            let id = NEXT_FLOW_LOG_ID.fetch_add(1, Ordering::Relaxed);
            if q.len() >= MAX_RECENT_FLOWS_PER_APP {
                q.pop_front();
            }
            q.push_back(RecentFlowEntry {
                id,
                timestamp: ts,
                app_key: app_key.clone(),
                display_name: identity.display_name.clone(),
                signing_id: sig.to_string(),
                exe_path: exe.to_string(),
                protocol,
                target,
                action,
                outbound: outbound.to_string(),
                bytes: initial_bytes,
                count: 1,
            });
        }
    }

    if inserted_new_app {
        evict_excess_tracked_apps(app_key);
    }

    app_key.clone()
}

fn ensure_app_entry_exists(identity: &AppIdentity) -> String {
    let ts = now_epoch_secs();
    let app_key = &identity.app_key;
    let sig = identity.signing_id.as_deref().unwrap_or("");
    let exe = identity.exe_path.as_deref().unwrap_or("");
    let bundle_path = identity.bundle_path.as_deref().unwrap_or("");

    let mut inserted_new_app = false;
    app_traffic()
        .entry(app_key.clone())
        .and_modify(|e| {
            if e.exe_path.is_empty() && !exe.is_empty() {
                e.exe_path = exe.to_string();
            }
            if e.app_bundle_path.is_empty() && !bundle_path.is_empty() {
                e.app_bundle_path = bundle_path.to_string();
            }
        })
        .or_insert_with(|| {
            inserted_new_app = true;
            AppTrafficEntry {
                app_key: app_key.clone(),
                display_name: identity.display_name.clone(),
                signing_id: sig.to_string(),
                exe_path: exe.to_string(),
                app_bundle_path: bundle_path.to_string(),
                proxied_flows: 0,
                direct_flows: 0,
                bypassed_flows: 0,
                dropped_flows: 0,
                tx_bytes: 0,
                rx_bytes: 0,
                last_target: String::new(),
                last_action: None,
                last_outbound: String::new(),
                last_seen: ts,
                first_seen_seq: NEXT_APP_ORDER.fetch_add(1, Ordering::Relaxed),
            }
        });
    if inserted_new_app {
        evict_excess_tracked_apps(app_key);
    }
    app_key.clone()
}

fn add_app_bytes(app_key: &str, tx: u64, rx: u64) {
    if tx == 0 && rx == 0 {
        return;
    }
    if let Some(mut entry) = app_traffic().get_mut(app_key) {
        entry.tx_bytes += tx;
        entry.rx_bytes += rx;
        entry.last_seen = now_epoch_secs();
    }
}

pub fn build_traffic_snapshot() -> AppTrafficSnapshot {
    let mut apps: Vec<AppTrafficEntry> = app_traffic().iter().map(|e| e.value().clone()).collect();
    if apps.len() > MAX_TRACKED_APPS {
        // Keep the most recently active apps when the table grows beyond MAX_TRACKED_APPS.
        apps.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        apps.truncate(MAX_TRACKED_APPS);
    }
    // Keep app order strictly stable by first-seen sequence so rows never jump under the user's cursor.
    apps.sort_by(|a, b| {
        a.first_seen_seq
            .cmp(&b.first_seen_seq)
            .then_with(|| a.app_key.cmp(&b.app_key))
    });
    let mut recent: Vec<RecentFlowEntry> = Vec::new();
    for entry in app_recent_flows().iter() {
        recent.extend(entry.value().iter().cloned());
    }
    recent.sort_by(|a, b| b.id.cmp(&a.id));
    if recent.len() > MAX_SNAPSHOT_RECENT_FLOWS {
        recent.truncate(MAX_SNAPSHOT_RECENT_FLOWS);
    }
    AppTrafficSnapshot {
        updated_at: now_epoch_secs(),
        apps,
        recent_flows: recent,
    }
}

fn serialize_bounded_snapshot(mut snapshot: AppTrafficSnapshot, max_bytes: usize) -> String {
    const EMPTY_JSON: &str = "{\"updated_at\":0,\"apps\":[],\"recent_flows\":[]}";
    loop {
        let json = serde_json::to_string(&snapshot).unwrap_or_else(|_| EMPTY_JSON.to_string());
        if json.len() <= max_bytes {
            return json;
        }
        if !snapshot.recent_flows.is_empty() {
            let new_len = snapshot.recent_flows.len() / 2;
            snapshot.recent_flows.truncate(new_len);
        } else if !snapshot.apps.is_empty() {
            let new_len = snapshot.apps.len() / 2;
            snapshot.apps.truncate(new_len);
        } else {
            return EMPTY_JSON.to_string();
        }
    }
}

pub fn traffic_snapshot_json() -> String {
    serialize_bounded_snapshot(build_traffic_snapshot(), MAX_IPC_TRAFFIC_BYTES)
}

pub fn clear_traffic() {
    app_traffic().clear();
    app_recent_flows().clear();
}

fn log_tail_ring() -> &'static Mutex<LogTailRing> {
    LOG_TAIL_RING.get_or_init(|| Mutex::new(LogTailRing::default()))
}

/// Return the recent log tail (up to `MAX_LOG_TAIL_LINES` lines) for authenticated IPC delivery.
pub fn logs_tail() -> String {
    log_tail_ring()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .snapshot()
}

/// Clear both the in-memory log tail ring buffer and the private on-disk rotating log file.
pub fn clear_logs() {
    log_tail_ring()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    if let Some(lock) = LOG_FILE.get() {
        if let Ok(mut guard) = lock.lock() {
            if let Some(rotating) = guard.as_mut() {
                rotating.clear();
            }
        }
    }
}

/// Initialize (or re-bind) the log file at `log_path` and clear both disk and in-memory logs.
pub fn clear_logs_at(log_path: Option<&str>) {
    init_ne_logging(log_path, false);
    clear_logs();
}

/// Record a provider-level error into both the core `LogTailRing` and the on-disk log file
/// even when `startProxy` fails before or outside `apply_yaml_config`.
pub fn log_provider_error(log_path: Option<&str>, msg: &str) {
    init_ne_logging(log_path, false);
    let clean = msg.replace('\0', " ");
    error!("NETransparentProxyProvider: {clean}");
}

fn current_euid() -> u32 {
    unsafe { nix::libc::geteuid() }
}

fn current_egid() -> u32 {
    unsafe { nix::libc::getegid() }
}

fn is_exact_user_logs_path(path: &Path) -> Option<&str> {
    let comps: Vec<Component<'_>> = path.components().collect();
    // Exact 7 components: `/` `Users` `<username>` `Library` `Logs` `rfor` `<filename>`
    if comps.len() != 7 || comps[0] != Component::RootDir {
        return None;
    }
    let seg = |idx: usize| -> Option<&str> {
        match comps[idx] {
            Component::Normal(os) => os.to_str(),
            _ => None,
        }
    };
    if seg(1)? != "Users" {
        return None;
    }
    let user = seg(2)?;
    if user.is_empty() || user == "Shared" || user == "Guest" || user.contains('\0') {
        return None;
    }
    if seg(3)? != "Library" || seg(4)? != "Logs" || seg(5)? != "rfor" {
        return None;
    }
    let fname = seg(6)?;
    if fname.is_empty() || fname.contains('\0') {
        return None;
    }
    Some(user)
}

/// Validate that a log path is inside a controlled, non-world-writable directory:
/// - `/Users/<user>/Library/Logs/rfor/<file>` (FD-pinned per-user `0700`/`0600` log readable by GUI/CLI even when disconnected)
/// - `/Library/Logs/rfor/<file>` or `/var/root/Library/Group Containers/...` (root fallback)
fn validate_allowed_log_path(path: &Path) -> std::io::Result<()> {
    if !path.is_absolute() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "log path must be absolute",
        ));
    }
    let raw = path.to_string_lossy();
    if raw.ends_with('/') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "log path must not end with '/'",
        ));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir | Component::CurDir) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "log path must not contain '.' or '..'",
            ));
        }
    }
    let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "log path must include a file name",
        ));
    };
    if file_name.is_empty() || file_name == "." || file_name == ".." {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid log file name",
        ));
    }

    for forbidden in ["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/"] {
        if raw.starts_with(forbidden) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing to write extension logs under temporary directory",
            ));
        }
    }

    let is_root = current_euid() == 0;
    let allowed_root_bases = [
        Path::new("/Library/Logs/rfor"),
        Path::new("/var/root/Library/Group Containers"),
        Path::new("/private/var/root/Library/Group Containers"),
    ];
    let allowed_root_container = allowed_root_bases.iter().any(|base| {
        path.strip_prefix(base)
            .ok()
            .is_some_and(|rel| rel.components().count() >= 1)
    });
    let allowed_user_logs = is_exact_user_logs_path(path).is_some();
    let allowed_nonroot_group = !is_root
        && raw.starts_with("/Users/")
        && raw.contains("/Library/Group Containers/");

    if allowed_root_container || allowed_user_logs || allowed_nonroot_group {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "log path is outside allowed private log directories",
        ))
    }
}

fn fstat_fd(fd: i32) -> std::io::Result<nix::libc::stat> {
    let mut st: nix::libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { nix::libc::fstat(fd, &mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(st)
}

fn openat_dir_nofollow(parent_fd: i32, name: &str) -> std::io::Result<OwnedFd> {
    let c_name = CString::new(name).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL byte in directory name")
    })?;
    let raw = unsafe {
        nix::libc::openat(
            parent_fd,
            c_name.as_ptr(),
            nix::libc::O_RDONLY | nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn open_or_create_subdir_at(
    parent_fd: i32,
    name: &str,
    owner_uid: u32,
    owner_gid: u32,
    mode: nix::libc::mode_t,
) -> std::io::Result<OwnedFd> {
    let c_name = CString::new(name).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL byte in directory name")
    })?;
    let mut created = false;
    let dir_fd = match openat_dir_nofollow(parent_fd, name) {
        Ok(fd) => fd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if unsafe { nix::libc::mkdirat(parent_fd, c_name.as_ptr(), mode) } != 0 {
                let mk_err = std::io::Error::last_os_error();
                if mk_err.kind() != std::io::ErrorKind::AlreadyExists {
                    return Err(mk_err);
                }
            } else {
                created = true;
            }
            openat_dir_nofollow(parent_fd, name)?
        }
        Err(e) => return Err(e),
    };
    if created && current_euid() == 0 && owner_uid != 0 {
        if unsafe { nix::libc::fchown(dir_fd.as_raw_fd(), owner_uid, owner_gid) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    let st = fstat_fd(dir_fd.as_raw_fd())?;
    if (st.st_mode & nix::libc::S_IFMT) != nix::libc::S_IFDIR {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "path component is not a directory",
        ));
    }
    if st.st_uid != owner_uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "log directory component owner mismatch",
        ));
    }
    if (st.st_mode & 0o022) != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "log directory component must not be group/world-writable",
        ));
    }
    Ok(dir_fd)
}

/// Walk `/Users/<username>/Library/Logs/rfor` via `openat(..., O_DIRECTORY | O_NOFOLLOW)`
/// and return the pinned `rfor` directory FD along with `(owner_uid, owner_gid)`.
fn open_pinned_user_logs_dir(username: &str) -> std::io::Result<(OwnedFd, u32, u32)> {
    let users_file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open("/Users")?;
    let home_fd = openat_dir_nofollow(users_file.as_raw_fd(), username)?;
    let home_st = fstat_fd(home_fd.as_raw_fd())?;
    if (home_st.st_mode & nix::libc::S_IFMT) != nix::libc::S_IFDIR
        || home_st.st_uid == 0
        || (home_st.st_mode & 0o022) != 0
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "invalid user home directory ownership or permissions",
        ));
    }
    let euid = current_euid();
    if euid != 0 && home_st.st_uid != euid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "cannot open another user's log directory",
        ));
    }
    let owner_uid = home_st.st_uid;
    let owner_gid = home_st.st_gid;

    let lib_fd = openat_dir_nofollow(home_fd.as_raw_fd(), "Library")?;
    let lib_st = fstat_fd(lib_fd.as_raw_fd())?;
    if (lib_st.st_mode & nix::libc::S_IFMT) != nix::libc::S_IFDIR
        || lib_st.st_uid != owner_uid
        || (lib_st.st_mode & 0o022) != 0
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "invalid ~/Library ownership or permissions",
        ));
    }

    let logs_fd = open_or_create_subdir_at(lib_fd.as_raw_fd(), "Logs", owner_uid, owner_gid, 0o700)?;
    let rfor_fd = open_or_create_subdir_at(logs_fd.as_raw_fd(), "rfor", owner_uid, owner_gid, 0o700)?;
    if unsafe { nix::libc::fchmod(rfor_fd.as_raw_fd(), 0o700) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((rfor_fd, owner_uid, owner_gid))
}

/// Ensure the private log directory exists with mode `0700`, is opened with
/// `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, is owned by `euid`, and returns its pinned FD.
fn open_pinned_euid_dir(dir: &Path) -> std::io::Result<(OwnedFd, u32, u32)> {
    let euid = current_euid();
    let egid = current_egid();
    if !dir.exists() {
        let mut builder = DirBuilder::new();
        builder.mode(0o700);
        if let Some(parent) = dir.parent() {
            if !parent.exists() {
                builder.recursive(true).create(dir)?;
            } else {
                builder.create(dir)?;
            }
        } else {
            builder.create(dir)?;
        }
    }
    let dir_file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(dir)?;
    let meta = dir_file.metadata()?;
    if !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "log directory must be a real directory, not a symlink",
        ));
    }
    if meta.uid() != euid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "log directory owner does not match effective UID",
        ));
    }
    if unsafe { nix::libc::fchmod(dir_file.as_raw_fd(), 0o700) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((OwnedFd::from(dir_file), euid, egid))
}

/// Open or create a private `0600` regular log file inside `dir_fd` using `openat` + `O_NOFOLLOW`,
/// verifying `S_ISREG`, `st_nlink == 1`, and `st_uid == owner_uid` (preventing symlink,
/// parent-swap TOCTOU, and hardlink privilege escalation).
fn open_secure_log_file_at(
    dir_fd: i32,
    file_name: &CString,
    owner_uid: u32,
    owner_gid: u32,
    create_new_only: bool,
) -> std::io::Result<std::fs::File> {
    let create_flags = nix::libc::O_RDWR
        | nix::libc::O_CREAT
        | nix::libc::O_EXCL
        | nix::libc::O_APPEND
        | nix::libc::O_NOFOLLOW
        | nix::libc::O_CLOEXEC;
    let created_raw = unsafe { nix::libc::openat(dir_fd, file_name.as_ptr(), create_flags, 0o600) };
    if created_raw >= 0 {
        let file = unsafe { std::fs::File::from_raw_fd(created_raw) };
        if current_euid() == 0 && owner_uid != 0 {
            if unsafe { nix::libc::fchown(file.as_raw_fd(), owner_uid, owner_gid) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        if unsafe { nix::libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        return Ok(file);
    }

    let create_err = std::io::Error::last_os_error();
    if create_new_only || create_err.kind() != std::io::ErrorKind::AlreadyExists {
        return Err(create_err);
    }

    let open_flags =
        nix::libc::O_RDWR | nix::libc::O_APPEND | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC;
    let raw = unsafe { nix::libc::openat(dir_fd, file_name.as_ptr(), open_flags, 0) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let file = unsafe { std::fs::File::from_raw_fd(raw) };
    let st = fstat_fd(file.as_raw_fd())?;
    if (st.st_mode & nix::libc::S_IFMT) != nix::libc::S_IFREG {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "log target is not a regular file",
        ));
    }
    if st.st_uid != owner_uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "log file owner mismatch",
        ));
    }
    if st.st_nlink != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing to write to hardlinked log file",
        ));
    }
    if unsafe { nix::libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(file)
}

struct SharedFileWriter;

impl RotatingLogFile {
    fn open(path: PathBuf) -> std::io::Result<Self> {
        validate_allowed_log_path(&path)?;
        if let Some(username) = is_exact_user_logs_path(&path) {
            let (dir_fd, owner_uid, owner_gid) = open_pinned_user_logs_dir(username)?;
            return Self::open_with_pinned_dir(&path, dir_fd, owner_uid, owner_gid);
        }
        Self::open_unchecked_dir(path)
    }

    fn open_unchecked_dir(path: PathBuf) -> std::io::Result<Self> {
        let Some(parent) = path.parent() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "log path missing parent directory",
            ));
        };
        let (dir_fd, owner_uid, owner_gid) = open_pinned_euid_dir(parent)?;
        Self::open_with_pinned_dir(&path, dir_fd, owner_uid, owner_gid)
    }

    fn open_with_pinned_dir(
        path: &Path,
        dir_fd: OwnedFd,
        owner_uid: u32,
        owner_gid: u32,
    ) -> std::io::Result<Self> {
        let Some(fname_str) = path.file_name().and_then(|s| s.to_str()) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid log file name",
            ));
        };
        let file_name = CString::new(fname_str).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL byte in log file name")
        })?;
        let backup_name = CString::new(format!("{fname_str}.1")).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL byte in backup name")
        })?;

        let mut file =
            open_secure_log_file_at(dir_fd.as_raw_fd(), &file_name, owner_uid, owner_gid, false)?;
        let existing_len = file.metadata().map(|m| m.len()).unwrap_or(0);

        // Synchronize the in-memory tail ring with the verified on-disk log file so
        // disconnected `clearLogs()` truncations are respected and reconnects never duplicate lines.
        {
            let mut ring = log_tail_ring()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            ring.clear();
            if existing_len > 0 {
                let start = existing_len.saturating_sub(LOG_SEED_TAIL_BYTES);
                if file.seek(SeekFrom::Start(start)).is_ok() {
                    let mut buf = Vec::new();
                    if std::io::Read::by_ref(&mut file)
                        .take(LOG_SEED_TAIL_BYTES)
                        .read_to_end(&mut buf)
                        .is_ok()
                    {
                        let slice = if start > 0 {
                            buf.iter()
                                .position(|&b| b == b'\n')
                                .map(|pos| &buf[pos + 1..])
                                .unwrap_or(&[])
                        } else {
                            &buf[..]
                        };
                        ring.push_bytes(slice);
                    }
                }
                let _ = file.seek(SeekFrom::End(0));
            }
        }

        Ok(Self {
            dir_fd,
            file_name,
            backup_name,
            owner_uid,
            owner_gid,
            file,
            bytes_written: existing_len,
        })
    }

    fn unlink_backup_if_present(&self) {
        let mut st: nix::libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            nix::libc::fstatat(
                self.dir_fd.as_raw_fd(),
                self.backup_name.as_ptr(),
                &mut st,
                nix::libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            let is_dir = (st.st_mode & nix::libc::S_IFMT) == nix::libc::S_IFDIR;
            if !is_dir {
                let _ = unsafe {
                    nix::libc::unlinkat(self.dir_fd.as_raw_fd(), self.backup_name.as_ptr(), 0)
                };
            }
        }
    }

    fn clear(&mut self) {
        if self.file.set_len(0).is_ok() {
            let _ = self.file.seek(SeekFrom::Start(0));
            self.bytes_written = 0;
        }
        self.unlink_backup_if_present();
    }

    fn write_and_rotate(&mut self, buf: &[u8]) {
        if self.bytes_written.saturating_add(buf.len() as u64) > MAX_LOG_FILE_BYTES {
            self.unlink_backup_if_present();
            let renamed = unsafe {
                nix::libc::renameat(
                    self.dir_fd.as_raw_fd(),
                    self.file_name.as_ptr(),
                    self.dir_fd.as_raw_fd(),
                    self.backup_name.as_ptr(),
                )
            } == 0;
            let rotated = renamed
                && match open_secure_log_file_at(
                    self.dir_fd.as_raw_fd(),
                    &self.file_name,
                    self.owner_uid,
                    self.owner_gid,
                    true,
                ) {
                    Ok(fresh) => {
                        self.file = fresh;
                        self.bytes_written = 0;
                        true
                    }
                    Err(_) => false,
                };
            if !rotated {
                // Fallback: keep disk usage strictly bounded even if rotation fails.
                if self.file.set_len(0).is_ok() {
                    let _ = self.file.seek(SeekFrom::Start(0));
                    self.bytes_written = 0;
                }
            }
        }
        if self.file.write_all(buf).is_ok() {
            self.bytes_written = self.bytes_written.saturating_add(buf.len() as u64);
        }
    }
}

impl Write for SharedFileWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        log_tail_ring()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_bytes(buf);
        if let Some(lock) = LOG_FILE.get() {
            if let Ok(mut guard) = lock.lock() {
                if let Some(rotating) = guard.as_mut() {
                    rotating.write_and_rotate(buf);
                }
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn init_ne_logging(log_path: Option<&str>, debug_enabled: bool) {
    let file_lock = LOG_FILE.get_or_init(|| Mutex::new(None));
    let candidate = log_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_ROOT_LOG_PATH));

    if let Ok(rotating) = RotatingLogFile::open(candidate) {
        if let Ok(mut guard) = file_lock.lock() {
            *guard = Some(rotating);
        }
    }

    LOG_INIT.call_once(|| {
        let level = if debug_enabled {
            "rfor=debug"
        } else {
            "rfor=info"
        };
        let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| level.into());
        let _ = tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_ansi(false)
            .with_target(true)
            .with_writer(|| SharedFileWriter)
            .try_init();
    });
}

fn geo_search_dirs_lock() -> &'static RwLock<Vec<PathBuf>> {
    GEO_SEARCH_DIRS.get_or_init(|| RwLock::new(Vec::new()))
}

/// Set ordered search directories for relative `GEOIP` / `GEOSITE` files.
/// Priority: local user-updatable directory first, then app / extension bundle directories.
pub fn set_geo_search_dirs(dirs: Vec<PathBuf>) {
    *geo_search_dirs_lock()
        .write()
        .unwrap_or_else(|e| e.into_inner()) = dirs;
}

fn current_geo_search_dirs() -> Vec<PathBuf> {
    geo_search_dirs_lock()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

fn default_excluded_cidrs() -> Vec<String> {
    LOCAL_USERSPACE_BYPASS_V4
        .iter()
        .copied()
        .chain(LOCAL_USERSPACE_BYPASS_V6.iter().copied())
        .map(str::to_string)
        .collect()
}

fn apply_yaml_config(yaml: &str) -> Result<String> {
    let geo_dirs = current_geo_search_dirs();
    let settings = Settings::from_yaml_str_with_restricted_geo_dirs(yaml, &geo_dirs)
        .context("invalid rfor YAML configuration")?;
    let port_set = match &settings.intercept_mode {
        InterceptMode::NE { ports } => ports.clone(),
        InterceptMode::MANUAL => {
            return Err(anyhow!(
                "rfor.app requires traffic-intercept.mode: auto (or ne/tproxy); mode: manual (or missing traffic-intercept) is only supported by the standalone rfor CLI"
            ));
        }
        _ => {
            return Err(anyhow!(
                "rfor.app requires traffic-intercept.mode: auto (or ne/tproxy)"
            ));
        }
    };
    let port_filter = PortFilter::from_port_set(port_set);
    let bypass_filter = BypassFilter::for_local(&settings.bypass_cidrs);
    let app_filter = AppFilter::from_mode(settings.app_filter.clone());
    let udp_enabled = settings.udp_enable;
    let udp_timeout = settings.udp_timeout.as_duration();
    let udp_max_sessions = settings.udp_max_sessions;

    let mut excluded_cidrs = default_excluded_cidrs();
    for cidr in &settings.bypass_cidrs.v4 {
        excluded_cidrs.push(cidr.to_string());
    }
    for cidr in &settings.bypass_cidrs.v6 {
        excluded_cidrs.push(cidr.to_string());
    }

    let summary_yaml = settings.to_yaml();
    crate::rules::clear_socks5_udp_unsupported_cache();
    rt().block_on(crate::replace_settings(settings));

    let state = Arc::new(NeRuntimeState {
        bypass_filter,
        port_filter,
        app_filter,
        udp_enabled,
        udp_timeout,
        udp_max_sessions,
        excluded_cidrs,
    });
    *engine_state_lock()
        .write()
        .unwrap_or_else(|e| e.into_inner()) = Some(state);
    Ok(summary_yaml)
}

/// Start the embedded `rfor` engine from YAML configuration text.
pub fn start(yaml: &str, log_path: Option<&str>) -> Result<()> {
    let parsed_debug = yaml
        .lines()
        .find_map(|line| {
            let t = line.trim();
            t.strip_prefix("debug:")
                .map(|v| v.trim().eq_ignore_ascii_case("true"))
        })
        .unwrap_or(false);
    init_ne_logging(log_path, parsed_debug);
    let summary_yaml = match apply_yaml_config(yaml) {
        Ok(s) => s,
        Err(err) => {
            error!("rfor macOS NETransparentProxy failed to start: {err:#}");
            return Err(err);
        }
    };

    info!(
        "rfor macOS NETransparentProxy engine active (version {}):\n{}",
        env!("CARGO_PKG_VERSION"),
        summary_yaml
    );
    Ok(())
}

/// Hot-reload YAML rules and `AppFilter` in place without dropping existing connections.
pub fn reload_yaml(yaml: &str) -> Result<()> {
    let summary_yaml = match apply_yaml_config(yaml) {
        Ok(s) => s,
        Err(err) => {
            error!("rfor macOS NETransparentProxy hot-reload failed: {err:#}");
            return Err(err);
        }
    };
    info!("rfor macOS NETransparentProxy hot-reloaded:\n{}", summary_yaml);
    Ok(())
}

/// Stop active flows and release runtime state.
pub fn stop() {
    let tcp_keys: Vec<TcpFlowHandle> = tcp_flows().iter().map(|e| *e.key()).collect();
    for k in tcp_keys {
        tcp_close(k, CloseMode::Abort);
    }
    let udp_keys: Vec<UdpFlowHandle> = udp_flows().iter().map(|e| *e.key()).collect();
    for k in udp_keys {
        udp_close(k);
    }
    *engine_state_lock()
        .write()
        .unwrap_or_else(|e| e.into_inner()) = None;
    info!("rfor macOS NETransparentProxy engine stopped");
}

fn current_state() -> Option<Arc<NeRuntimeState>> {
    engine_state_lock()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Decide in `handleNewFlow:` whether a TCP destination and source app should be
/// intercepted by `rfor` (`true`) or passed straight back to macOS native routing (`false`).
pub fn should_intercept_tcp(dst_ip: IpAddr, dst_port: u16, identity: &AppIdentity) -> bool {
    let Some(state) = current_state() else {
        return false;
    };
    if dst_port == 0 {
        return false;
    }
    if is_builtin_protected_process(identity) {
        debug!(
            "NE TCP bypass by built-in system/VPN protection: signing_id={:?} exe={:?} dst={}:{}",
            identity.signing_id, identity.exe_path, dst_ip, dst_port
        );
        return false;
    }
    if !state.app_filter.should_intercept(identity) {
        debug!(
            "NE TCP bypass by app filter: signing_id={:?} exe={:?} dst={}:{}",
            identity.signing_id, identity.exe_path, dst_ip, dst_port
        );
        record_flow_event(
            identity,
            FlowProtocol::Tcp,
            format!("{dst_ip}:{dst_port}"),
            FlowAction::BypassApp,
            "-",
            0,
        );
        return false;
    }
    if state.bypass_filter.matches(dst_ip) {
        record_flow_event(
            identity,
            FlowProtocol::Tcp,
            format!("{dst_ip}:{dst_port}"),
            FlowAction::BypassCidr,
            "-",
            0,
        );
        return false;
    }
    if !state.port_filter.matches(dst_port) {
        record_flow_event(
            identity,
            FlowProtocol::Tcp,
            format!("{dst_ip}:{dst_port}"),
            FlowAction::BypassPort,
            "-",
            0,
        );
        return false;
    }
    true
}

/// Decide in `handleNewFlow:` whether a UDP flow from `identity`
/// should be intercepted (`true`) or bypassed natively (`false`).
pub fn should_intercept_udp_flow(identity: &AppIdentity) -> bool {
    let Some(state) = current_state() else {
        return false;
    };
    if !state.udp_enabled {
        return false;
    }
    if is_builtin_protected_process(identity) {
        debug!(
            "NE UDP bypass by built-in system/VPN protection: signing_id={:?} exe={:?}",
            identity.signing_id, identity.exe_path
        );
        return false;
    }
    if !state.app_filter.should_intercept(identity) {
        debug!(
            "NE UDP bypass by app filter: signing_id={:?} exe={:?}",
            identity.signing_id, identity.exe_path
        );
        record_flow_event(
            identity,
            FlowProtocol::Udp,
            "udp".to_string(),
            FlowAction::BypassApp,
            "-",
            0,
        );
        return false;
    }
    true
}

pub fn udp_enabled() -> bool {
    current_state().map(|s| s.udp_enabled).unwrap_or(false)
}

pub fn excluded_cidrs() -> Vec<String> {
    current_state()
        .map(|s| s.excluded_cidrs.clone())
        .unwrap_or_else(default_excluded_cidrs)
}

/// Direct `AsyncRead + AsyncWrite` bridge between `NEAppProxyTCPFlow` callbacks
/// and `rfor`'s TCP relay. Eliminates intermediate `tokio::io::duplex` copies
/// and pairs completion-driven single-in-flight downstream writes with
/// demand-driven single-slot upstream reads.
struct NeTcpStream {
    app_key: String,
    inbound: Arc<Mutex<TcpInboundState>>,
    outbound: Arc<Mutex<TcpOutboundState>>,
    read_buf: Vec<u8>,
    read_pos: usize,
    send_ctx: SendCtx,
    write_cb: TcpWriteCallback,
    read_cb: TcpReadCallback,
    write_closed: bool,
    count_tx_bytes: bool,
}

impl NeTcpStream {
    fn drain_read_buf(&mut self, dst: &mut ReadBuf<'_>) -> bool {
        if self.read_pos < self.read_buf.len() {
            let avail = &self.read_buf[self.read_pos..];
            let n = avail.len().min(dst.remaining());
            dst.put_slice(&avail[..n]);
            self.read_pos += n;
            if self.count_tx_bytes && n > 0 {
                add_app_bytes(&self.app_key, n as u64, 0);
            }
            if self.read_pos >= self.read_buf.len() {
                self.read_buf.clear();
                self.read_pos = 0;
            }
            true
        } else {
            false
        }
    }
}

impl AsyncRead for NeTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.drain_read_buf(buf) {
            return Poll::Ready(Ok(()));
        }

        loop {
            let (popped, should_request_read, is_closed) = {
                let mut state = self.inbound.lock().unwrap_or_else(|e| e.into_inner());
                let popped = state.slot.take();
                let should_request_read = if !state.closed && !state.read_in_flight {
                    state.read_in_flight = true;
                    true
                } else {
                    false
                };
                if popped.is_none() && !state.closed {
                    state.waker = Some(cx.waker().clone());
                }
                (popped, should_request_read, state.closed)
            };

            if should_request_read {
                (self.read_cb)(self.send_ctx.as_ptr());
            }

            if let Some(chunk) = popped {
                if chunk.is_empty() {
                    continue;
                }
                self.read_buf = chunk;
                self.read_pos = 0;
                self.drain_read_buf(buf);
                return Poll::Ready(Ok(()));
            }
            if is_closed {
                return Poll::Ready(Ok(()));
            }
            return Poll::Pending;
        }
    }
}

impl AsyncWrite for NeTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        {
            let mut state = self.outbound.lock().unwrap_or_else(|e| e.into_inner());
            if self.write_closed || state.closed {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "NE TCP flow closed",
                )));
            }
            if state.write_in_flight {
                state.waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            state.write_in_flight = true;
            state.waker = None;
        }
        add_app_bytes(&self.app_key, 0, buf.len() as u64);
        (self.write_cb)(self.send_ctx.as_ptr(), buf.as_ptr(), buf.len());
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.write_closed {
            return Poll::Ready(Ok(()));
        }
        let closed = {
            let mut state = self.outbound.lock().unwrap_or_else(|e| e.into_inner());
            if state.closed {
                true
            } else if state.write_in_flight {
                state.waker = Some(cx.waker().clone());
                return Poll::Pending;
            } else {
                false
            }
        };
        if closed {
            self.write_closed = true;
            return Poll::Ready(Ok(()));
        }
        self.write_closed = true;
        // Signal write-side half-close (EOF / FIN) to Swift so `NEAppProxyTCPFlow`
        // calls `closeWriteWithError(nil)` once the last in-flight write has completed.
        (self.write_cb)(self.send_ctx.as_ptr(), std::ptr::null(), 0);
        Poll::Ready(Ok(()))
    }
}

/// Open an embedded TCP relay flow bridged directly via `NeTcpStream`.
///
/// Lifetime guarantee: `close_cb(ctx, err_code)` is invoked **exactly once**
/// for every `Ok(handle)` returned, strictly after the final `write_cb` and
/// `read_cb`.
#[allow(clippy::too_many_arguments)]
pub fn tcp_open(
    src_addr: SocketAddr,
    dst_addr: SocketAddr,
    remote_hostname: Option<String>,
    identity: AppIdentity,
    ctx: *mut std::ffi::c_void,
    write_cb: TcpWriteCallback,
    read_cb: TcpReadCallback,
    close_cb: TcpCloseCallback,
) -> Result<TcpFlowHandle> {
    if current_state().is_none() {
        return Err(anyhow!("rfor NE engine not started"));
    }

    let handle = TcpFlowHandle(NEXT_HANDLE.fetch_add(1, Ordering::Relaxed));
    let inbound = Arc::new(Mutex::new(TcpInboundState {
        slot: None,
        read_in_flight: false,
        closed: false,
        waker: None,
    }));
    let outbound = Arc::new(Mutex::new(TcpOutboundState {
        write_in_flight: false,
        closed: false,
        waker: None,
    }));
    let (abort_tx, abort_rx) = tokio::sync::oneshot::channel::<()>();

    tcp_flows().insert(
        handle,
        TcpFlowEntry {
            inbound: inbound.clone(),
            outbound: outbound.clone(),
            abort_tx: Some(abort_tx),
        },
    );

    let send_ctx = SendCtx(ctx);
    let mut ne_stream = NeTcpStream {
        app_key: identity.app_key.clone(),
        inbound,
        outbound,
        read_buf: Vec::new(),
        read_pos: 0,
        send_ctx,
        write_cb,
        read_cb,
        write_closed: false,
        count_tx_bytes: false,
    };

    // Single task per TCP flow: sniff -> resolve outbound once -> relay -> close_cb (exactly once)
    rt().handle().spawn(async move {
        let abort_signal = async move {
            if abort_rx.await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        let relay_res = tokio::select! {
            _ = abort_signal => Ok(()),
            res = async {
                let Some(mut sniffed) = common::sniff_tcp_route(&mut ne_stream, src_addr, dst_addr).await? else {
                    return Ok(());
                };
                if matches!(sniffed.context.dst_addr, TargetAddr::Ip(_)) {
                    if let Some(domain) = remote_hostname
                        .as_deref()
                        .and_then(|h| DomainName::try_from(h).ok())
                    {
                        sniffed.context.dst_addr = TargetAddr::Domain {
                            name: domain,
                            port: dst_addr.port(),
                            resolved: Some(dst_addr),
                        };
                    }
                }

                let target_label = match &sniffed.context.dst_addr {
                    TargetAddr::Domain { name, port, .. } => format!("{name}:{port}"),
                    TargetAddr::Ip(ip) => ip.to_string(),
                };

                // Resolve route ONCE and drop SETTINGS read lock before any async I/O.
                let (outbound, debug_flag, disable_ipv6, route_dur) = {
                    let settings = crate::get_settings().read().await;
                    let (outbound, dur) = settings
                        .routetable
                        .resolve_tcp_outbound(&sniffed.context)?;
                    (outbound, settings.debug, settings.disable_ipv6, dur)
                };

                let action = match outbound.target() {
                    OutboundTarget::Direct => FlowAction::Direct,
                    OutboundTarget::Drop => FlowAction::Drop,
                    OutboundTarget::Socks5(_) => FlowAction::Proxy,
                };
                let initial_tx_bytes = sniffed.initial_data.len() as u64;
                record_flow_event(
                    &identity,
                    FlowProtocol::Tcp,
                    target_label,
                    action,
                    outbound.name(),
                    initial_tx_bytes,
                );
                ne_stream.count_tx_bytes = true;

                debug!(
                    "NE TCP flow #{}: {src_addr} -> {} (orig {dst_addr})",
                    handle.0, sniffed.context.dst_addr
                );
                transfer_stream_with_outbound(
                    &mut ne_stream,
                    sniffed.context,
                    sniffed.initial_data,
                    outbound,
                    debug_flag,
                    disable_ipv6,
                    route_dur,
                )
                .await
            } => res,
        };

        // Ensure stream is dropped strictly before close_cb so neither write_cb
        // nor read_resume_cb can ever fire after close_cb.
        drop(ne_stream);
        tcp_flows().remove(&handle);
        let code = match relay_res {
            Ok(()) => 0,
            Err(e) => {
                debug!("NE TCP flow #{} relay error: {e:#}", handle.0);
                -1
            }
        };
        close_cb(send_ctx.as_ptr(), code);
    });

    Ok(handle)
}

/// Non-blocking delivery of client-read bytes into a TCP flow's pull slot.
///
/// Returns `PushResult::Ok` on delivery, or `PushResult::Closed` if the flow is closed.
/// Caller must wait for `TcpReadCallback` before issuing the next `readData`.
/// Never blocks the calling GCD thread.
pub fn tcp_push(handle: TcpFlowHandle, data: &[u8]) -> PushResult {
    let Some(inbound) = tcp_flows().get(&handle).map(|entry| entry.inbound.clone()) else {
        return PushResult::Closed;
    };
    let waker = {
        let mut state = inbound.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed {
            return PushResult::Closed;
        }
        state.read_in_flight = false;
        match state.slot.as_mut() {
            Some(existing) => existing.extend_from_slice(data),
            None => state.slot = Some(data.to_vec()),
        }
        state.waker.take()
    };
    if let Some(w) = waker {
        w.wake();
    }
    PushResult::Ok
}

/// Signal completion of the single in-flight `NEAppProxyTCPFlow.write` call.
pub fn tcp_write_done(handle: TcpFlowHandle) {
    let Some(outbound) = tcp_flows().get(&handle).map(|entry| entry.outbound.clone()) else {
        return;
    };
    let waker = {
        let mut state = outbound.lock().unwrap_or_else(|e| e.into_inner());
        state.write_in_flight = false;
        state.waker.take()
    };
    if let Some(w) = waker {
        w.wake();
    }
}

pub fn tcp_close(handle: TcpFlowHandle, mode: CloseMode) {
    match mode {
        CloseMode::Abort => {
            if let Some((_, mut entry)) = tcp_flows().remove(&handle) {
                let in_waker = {
                    let mut state = entry.inbound.lock().unwrap_or_else(|e| e.into_inner());
                    state.closed = true;
                    state.read_in_flight = false;
                    state.slot = None;
                    state.waker.take()
                };
                if let Some(w) = in_waker {
                    w.wake();
                }
                let out_waker = {
                    let mut state = entry.outbound.lock().unwrap_or_else(|e| e.into_inner());
                    state.closed = true;
                    state.write_in_flight = false;
                    state.waker.take()
                };
                if let Some(w) = out_waker {
                    w.wake();
                }
                if let Some(tx) = entry.abort_tx.take() {
                    let _ = tx.send(());
                }
            }
        }
        CloseMode::HalfClose => {
            if let Some(entry) = tcp_flows().get(&handle) {
                // Half-close: client sent FIN on read side; keep `outbound` live
                // in `tcp_flows()` so `tcp_write_done` can continue draining the server response.
                let waker = {
                    let mut state = entry.inbound.lock().unwrap_or_else(|e| e.into_inner());
                    state.closed = true;
                    state.read_in_flight = false;
                    state.waker.take()
                };
                if let Some(w) = waker {
                    w.wake();
                }
            }
        }
    }
}

/// Open a per-`NEAppProxyUDPFlow` session container.
///
/// Lifetime guarantee: `close_cb(ctx)` is invoked **exactly once** after the
/// reply forwarder task terminates, strictly after the final `recv_cb`.
pub fn udp_open(
    src_addr: SocketAddr,
    identity: AppIdentity,
    ctx: *mut std::ffi::c_void,
    recv_cb: UdpRecvCallback,
    close_cb: UdpCloseCallback,
) -> Result<UdpFlowHandle> {
    if current_state().is_none() {
        return Err(anyhow!("rfor NE engine not started"));
    }

    let app_key = ensure_app_entry_exists(&identity);
    let handle = UdpFlowHandle(NEXT_HANDLE.fetch_add(1, Ordering::Relaxed));
    let (reply_tx, mut reply_rx) = mpsc::channel::<UdpReplyMsg>(UDP_REPLY_CHANNEL_CAP);
    let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
    let write_state = Arc::new(Mutex::new(UdpWriteState {
        in_flight: false,
        waker: None,
    }));

    let close_error = Arc::new(AtomicI32::new(0));
    let entry = Arc::new(UdpFlowEntry {
        src_addr,
        identity,
        reply_tx,
        write_state: write_state.clone(),
        sessions: Mutex::new(HashMap::new()),
        cancel: cancel_tx,
        close_error: close_error.clone(),
    });
    udp_flows().insert(handle, entry);

    let send_ctx = SendCtx(ctx);
    rt().handle().spawn(async move {
        let mut batch: Vec<UdpReplyMsg> = Vec::with_capacity(64);
        let mut ip_cache: HashMap<IpAddr, CString> = HashMap::new();
        loop {
            if *cancel_rx.borrow() {
                break;
            }
            let first = tokio::select! {
                _ = cancel_rx.changed() => {
                    if *cancel_rx.borrow() {
                        break;
                    }
                    continue;
                }
                maybe_msg = reply_rx.recv() => {
                    let Some(msg) = maybe_msg else {
                        break;
                    };
                    msg
                }
            };

            let sent_batch = {
                batch.clear();
                batch.push(first);
                while let Ok(msg) = reply_rx.try_recv() {
                    batch.push(msg);
                }

                // Bound IP string cache size in case of full-cone flows with many peers.
                if ip_cache.len() > 256 {
                    ip_cache.clear();
                }

                let mut total_rx_bytes = 0u64;
                for (payload, remote_src, _local_dst) in &batch {
                    total_rx_bytes = total_rx_bytes.saturating_add(payload.len() as u64);
                    let ip = remote_src.ip();
                    if !ip_cache.contains_key(&ip) {
                        let ip_c = CString::new(ip.to_string()).unwrap_or_default();
                        ip_cache.insert(ip, ip_c);
                    }
                }
                add_app_bytes(&app_key, 0, total_rx_bytes);

                let mut c_items: Vec<UdpDatagramC> = Vec::with_capacity(batch.len());
                for (payload, remote_src, _local_dst) in &batch {
                    if let Some(ip_c) = ip_cache.get(&remote_src.ip()) {
                        if !ip_c.as_bytes().is_empty() && !payload.is_empty() {
                            c_items.push(UdpDatagramC {
                                data: payload.as_ptr(),
                                len: payload.len(),
                                remote_ip: ip_c.as_ptr(),
                                remote_port: remote_src.port(),
                            });
                        }
                    }
                }

                if c_items.is_empty() {
                    false
                } else {
                    {
                        let mut st = write_state.lock().unwrap_or_else(|e| e.into_inner());
                        st.in_flight = true;
                        st.waker = None;
                    }
                    recv_cb(send_ctx.as_ptr(), c_items.as_ptr(), c_items.len());
                    true
                }
            };

            if !sent_batch {
                continue;
            }

            // Wait for Swift's `writeDatagrams` completion before delivering the next batch.
            let wait_done = std::future::poll_fn(|cx| {
                let mut st = write_state.lock().unwrap_or_else(|e| e.into_inner());
                if !st.in_flight {
                    Poll::Ready(())
                } else {
                    st.waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            });
            tokio::select! {
                _ = cancel_rx.changed() => {
                    if *cancel_rx.borrow() {
                        break;
                    }
                }
                _ = wait_done => {}
            }
        }
        // Always remove handle & tear down sessions on internal cancellation so
        // `UDP_FLOWS` never leaks even when Rust initiates close.
        if let Some((_, entry)) = udp_flows().remove(&handle) {
            let _ = entry.cancel.send(true);
            entry.sessions.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
        close_cb(send_ctx.as_ptr(), close_error.load(Ordering::Acquire));
    });

    Ok(handle)
}

/// Signal completion of the in-flight `NEAppProxyUDPFlow.writeDatagrams` batch.
pub fn udp_write_done(handle: UdpFlowHandle) {
    let Some(write_state) = udp_flows()
        .get(&handle)
        .map(|entry| entry.write_state.clone())
    else {
        return;
    };
    let waker = {
        let mut st = write_state.lock().unwrap_or_else(|e| e.into_inner());
        st.in_flight = false;
        st.waker.take()
    };
    if let Some(w) = waker {
        w.wake();
    }
}

struct NeUdpSessionLease;

impl NeUdpSessionLease {
    fn try_acquire(max_sessions: SessionLimit) -> Option<Self> {
        let mut current = NE_ACTIVE_UDP_SESSIONS.load(Ordering::Relaxed);
        loop {
            if max_sessions.is_reached(current) {
                return None;
            }
            match NE_ACTIVE_UDP_SESSIONS.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(Self),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for NeUdpSessionLease {
    fn drop(&mut self) {
        NE_ACTIVE_UDP_SESSIONS.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn relay_direct_udp_bypass(
    mut packet_rx: mpsc::Receiver<Bytes>,
    reply_tx: mpsc::Sender<UdpReplyMsg>,
    src_addr: SocketAddr,
    dst_addr: SocketAddr,
    timeout: Duration,
    mut cancel_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    if *cancel_rx.borrow() {
        return Ok(());
    }
    let bind_addr = if dst_addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    crate::utils::tune_udp_socket_buffers(
        &socket2::SockRef::from(&sock),
        crate::utils::UDP_SESSION_SOCKBUF_BYTES,
    );
    sock.connect(dst_addr).await?;
    const UDP_BURST_BATCH: usize = 32;
    let mut buf = vec![0u8; 0x10000];
    let mut last_active = tokio::time::Instant::now();
    let sleep = tokio::time::sleep_until(last_active + timeout);
    tokio::pin!(sleep);

    loop {
        if *cancel_rx.borrow() {
            break;
        }
        tokio::select! {
            _ = cancel_rx.changed() => {
                if *cancel_rx.borrow() {
                    break;
                }
            }
            maybe_pkt = packet_rx.recv() => {
                let Some(first_pkt) = maybe_pkt else { break };
                let mut next_pkt = Some(first_pkt);
                for i in 0..UDP_BURST_BATCH {
                    let pkt = if i == 0 {
                        next_pkt.take().unwrap()
                    } else {
                        match packet_rx.try_recv() {
                            Ok(p) => p,
                            Err(_) => break,
                        }
                    };
                    crate::rules::fast_udp_send(&sock, &pkt).await?;
                }
                last_active = tokio::time::Instant::now();
            }
            res = common::recv_udp_connected(&sock, &mut buf) => {
                match res {
                    Ok(0) => break,
                    Ok(n) => {
                        last_active = tokio::time::Instant::now();
                        match reply_tx.try_send((buf[..n].to_vec(), dst_addr, src_addr)) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                debug!("NE UDP bypass reply channel full for {src_addr} <- {dst_addr}, dropping datagram");
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => break,
                        }
                    }
                    Err(e) if common::is_udp_peer_closed(&e) => break,
                    Err(e) => return Err(e.into()),
                }
            }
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

pub fn udp_send(handle: UdpFlowHandle, dst_addr: SocketAddr, data: &[u8]) -> Result<()> {
    let state = current_state().ok_or_else(|| anyhow!("rfor NE engine not started"))?;
    let entry = udp_flows()
        .get(&handle)
        .map(|e| e.value().clone())
        .ok_or_else(|| anyhow!("unknown UDP flow handle {}", handle.0))?;

    let payload = Bytes::copy_from_slice(data);
    let tx_opt = {
        let mut map = entry.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = map.get(&dst_addr) {
            if !existing.is_closed() {
                Some(existing.clone())
            } else {
                map.remove(&dst_addr);
                spawn_udp_session(&entry, &state, dst_addr, &mut map)
            }
        } else {
            spawn_udp_session(&entry, &state, dst_addr, &mut map)
        }
    };
    let Some(tx) = tx_opt else {
        warn!(
            "NE UDP flow #{} -> {dst_addr}: reached udp_max_sessions limit ({})",
            handle.0, state.udp_max_sessions
        );
        return Ok(());
    };
    add_app_bytes(&entry.identity.app_key, data.len() as u64, 0);

    if tx.try_send(payload).is_err() {
        warn!(
            "NE UDP flow #{} -> {dst_addr}: session channel full or closed",
            handle.0
        );
    }
    Ok(())
}

fn spawn_udp_session(
    entry: &Arc<UdpFlowEntry>,
    state: &Arc<NeRuntimeState>,
    dst_addr: SocketAddr,
    map: &mut HashMap<SocketAddr, mpsc::Sender<Bytes>>,
) -> Option<mpsc::Sender<Bytes>> {
    let Some(lease) = NeUdpSessionLease::try_acquire(state.udp_max_sessions) else {
        return None;
    };
    let (tx, rx) = mpsc::channel::<Bytes>(UDP_SESSION_CHANNEL_CAP);
    map.insert(dst_addr, tx.clone());

    let reply_tx = entry.reply_tx.clone();
    let src_addr = entry.src_addr;
    let entry_weak = Arc::downgrade(entry);
    let mut cancel_rx = entry.cancel.subscribe();
    let bypass_cidr = state.bypass_filter.matches(dst_addr.ip());
    let bypass_port = !state.port_filter.matches(dst_addr.port());
    let bypassed = bypass_cidr || bypass_port;

    let identity = entry.identity.clone();
    let udp_timeout = state.udp_timeout;

    if bypassed {
        record_flow_event(
            &identity,
            FlowProtocol::Udp,
            dst_addr.to_string(),
            if bypass_cidr {
                FlowAction::BypassCidr
            } else {
                FlowAction::BypassPort
            },
            "-",
            0,
        );
    }

    rt().handle().spawn(async move {
        let _session_lease = lease;
        let res = if *cancel_rx.borrow() {
            Ok(())
        } else if bypassed {
            relay_direct_udp_bypass(rx, reply_tx, src_addr, dst_addr, udp_timeout, cancel_rx).await
        } else {
            tokio::select! {
                _ = cancel_rx.changed() => Ok(()),
                r = relay_udp_packet(rx, reply_tx, src_addr, dst_addr, identity) => r,
            }
        };
        if let Err(e) = res {
            let is_udp_unsupported = e.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .map(|ioe| ioe.kind() == std::io::ErrorKind::Unsupported)
                    .unwrap_or(false)
            });
            debug!("NE UDP session {src_addr} -> {dst_addr} ended: {e:#}");
            if is_udp_unsupported {
                if let Some(parent) = entry_weak.upgrade() {
                    let should_fast_fail_flow = {
                        let m = parent.sessions.lock().unwrap_or_else(|e| e.into_inner());
                        dst_addr.port() == 443 || m.len() <= 1
                    };
                    if should_fast_fail_flow {
                        parent
                            .close_error
                            .store(nix::errno::Errno::ECONNREFUSED as i32, Ordering::Release);
                        let _ = parent.cancel.send(true);
                    }
                }
            }
        }
        if let Some(parent) = entry_weak.upgrade() {
            let mut m = parent.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cur) = m.get(&dst_addr) {
                if cur.is_closed() {
                    m.remove(&dst_addr);
                }
            }
        }
    });

    Some(tx)
}

pub fn udp_close(handle: UdpFlowHandle) {
    if let Some((_, entry)) = udp_flows().remove(&handle) {
        let _ = entry.cancel.send(true);
        let mut map = entry.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc as std_mpsc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    struct TestCtx {
        tx: std_mpsc::Sender<Vec<u8>>,
        write_eof: std_mpsc::Sender<()>,
        closed: std_mpsc::Sender<i32>,
        resumed: AtomicU64,
    }

    extern "C" fn test_write_cb(ctx: *mut std::ffi::c_void, data: *const u8, len: usize) {
        let state = unsafe { &*(ctx as *const TestCtx) };
        if data.is_null() || len == 0 {
            let _ = state.write_eof.send(());
            return;
        }
        let slice = unsafe { std::slice::from_raw_parts(data, len) };
        let _ = state.tx.send(slice.to_vec());
    }

    extern "C" fn test_read_resume_cb(ctx: *mut std::ffi::c_void) {
        let state = unsafe { &*(ctx as *const TestCtx) };
        state.resumed.fetch_add(1, Ordering::Relaxed);
    }

    extern "C" fn test_close_cb(ctx: *mut std::ffi::c_void, code: i32) {
        let state = unsafe { Box::from_raw(ctx as *mut TestCtx) };
        let _ = state.closed.send(code);
    }

    static NE_ENGINE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn ne_engine_filters_bypass_and_ports_and_relays_tcp() {
        let _engine_guard = NE_ENGINE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_addr = listener.local_addr().unwrap();
        let server_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                listener.set_nonblocking(true).unwrap();
                let tl = TcpListener::from_std(listener).unwrap();
                let (mut sock, _) = tl.accept().await.unwrap();
                let mut buf = [0u8; 256];
                let n = sock.read(&mut buf).await.unwrap();
                sock.write_all(&buf[..n]).await.unwrap();
                let _ = sock.shutdown().await;
            });
        });

        let yaml = format!(
            r#"debug: true
udp-enabled: true
traffic-intercept:
  mode: auto
  ports: [80, 443, {}]
  bypass-cidrs:
    - "30.0.0.0/8"
  app-blocklist:
    - "com.alibaba.AliLang"
outbounds:
  - name: DIRECT
rules:
  - DEFAULT,,DIRECT
"#,
            echo_addr.port()
        );
        start(&yaml, None).unwrap();
        clear_traffic();

        let curl_id = AppIdentity::from_raw(Some("com.apple.curl"), Some("/usr/bin/curl"));
        let alilang_id = AppIdentity::from_raw(Some("com.alibaba.AliLang"), None);

        // Private/bypass CIDRs return false so macOS routes them natively (e.g. corporate VPN utun).
        assert!(!should_intercept_tcp(
            "10.15.33.208".parse().unwrap(),
            443,
            &curl_id
        ));
        assert!(!should_intercept_tcp(
            "30.170.118.8".parse().unwrap(),
            443,
            &curl_id
        ));
        assert!(!should_intercept_tcp(
            "203.119.204.221".parse().unwrap(),
            443,
            &alilang_id
        ));
        assert!(should_intercept_tcp(
            "203.119.204.221".parse().unwrap(),
            443,
            &curl_id
        ));
        assert!(!should_intercept_tcp(
            "203.119.204.221".parse().unwrap(),
            22,
            &curl_id
        ));

        let (tx, rx) = std_mpsc::channel();
        let (eof_tx, _eof_rx) = std_mpsc::channel();
        let (closed_tx, closed_rx) = std_mpsc::channel();
        let ctx = Box::into_raw(Box::new(TestCtx {
            tx,
            write_eof: eof_tx,
            closed: closed_tx,
            resumed: AtomicU64::new(0),
        })) as *mut std::ffi::c_void;

        let handle = tcp_open(
            "127.0.0.1:45000".parse().unwrap(),
            echo_addr,
            None,
            curl_id.clone(),
            ctx,
            test_write_cb,
            test_read_resume_cb,
            test_close_cb,
        )
        .unwrap();

        let req = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";
        assert_eq!(tcp_push(handle, req), PushResult::Ok);
        tcp_close(handle, CloseMode::HalfClose);

        let mut received = Vec::new();
        while received.len() < req.len() {
            let chunk = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            tcp_write_done(handle);
            received.extend_from_slice(&chunk);
        }
        assert_eq!(received, req);
        assert_eq!(closed_rx.recv_timeout(Duration::from_secs(5)).unwrap(), 0);
        server_thread.join().unwrap();

        // Verify completion-driven single-in-flight downstream backpressure across >1 MiB half-closed download:
        // server sends 1.5 MiB while client only acknowledges each chunk via `tcp_write_done`.
        let total_bytes = 1536 * 1024usize;
        let bulk_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let bulk_addr = bulk_listener.local_addr().unwrap();
        let bulk_server = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                bulk_listener.set_nonblocking(true).unwrap();
                let tl = TcpListener::from_std(bulk_listener).unwrap();
                let (mut sock, _) = tl.accept().await.unwrap();
                let mut req_buf = [0u8; 256];
                let _ = sock.read(&mut req_buf).await.unwrap();
                let payload = vec![0x5Au8; total_bytes];
                sock.write_all(&payload).await.unwrap();
                let _ = sock.shutdown().await;
            });
        });

        let (btx, brx) = std_mpsc::channel();
        let (beof_tx, _beof_rx) = std_mpsc::channel();
        let (bclosed_tx, bclosed_rx) = std_mpsc::channel();
        let bctx = Box::into_raw(Box::new(TestCtx {
            tx: btx,
            write_eof: beof_tx,
            closed: bclosed_tx,
            resumed: AtomicU64::new(0),
        })) as *mut std::ffi::c_void;
        let bhandle = tcp_open(
            "127.0.0.1:45001".parse().unwrap(),
            bulk_addr,
            None,
            curl_id.clone(),
            bctx,
            test_write_cb,
            test_read_resume_cb,
            test_close_cb,
        )
        .unwrap();
        assert_eq!(tcp_push(bhandle, req), PushResult::Ok);
        tcp_close(bhandle, CloseMode::HalfClose);

        // Without calling `tcp_write_done`, Rust must hold at most ONE in-flight chunk
        // and MUST pause before emitting a second chunk.
        let first_chunk = brx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(!first_chunk.is_empty());
        assert!(brx.recv_timeout(Duration::from_millis(80)).is_err());

        // Ack the first chunk and drain the rest smoothly one completion at a time.
        tcp_write_done(bhandle);
        let mut total_rx = first_chunk.len();
        while total_rx < total_bytes {
            let chunk = brx.recv_timeout(Duration::from_secs(5)).unwrap();
            total_rx += chunk.len();
            tcp_write_done(bhandle);
        }
        assert_eq!(total_rx, total_bytes);
        assert_eq!(bclosed_rx.recv_timeout(Duration::from_secs(5)).unwrap(), 0);
        bulk_server.join().unwrap();

        // Verify server-initiated immediate FIN (0 payload bytes) propagates write EOF
        // to the client BEFORE the client closes its write side (prevents CLOSE_WAIT hangs).
        let fin_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let fin_addr = fin_listener.local_addr().unwrap();
        let fin_server = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                fin_listener.set_nonblocking(true).unwrap();
                let tl = TcpListener::from_std(fin_listener).unwrap();
                let (mut sock, _) = tl.accept().await.unwrap();
                let mut req_buf = [0u8; 256];
                let _ = sock.read(&mut req_buf).await.unwrap();
                // Server closes immediately with FIN (0 bytes sent)
                let _ = sock.shutdown().await;
            });
        });

        let (ftx, _frx) = std_mpsc::channel();
        let (feof_tx, feof_rx) = std_mpsc::channel();
        let (fclosed_tx, fclosed_rx) = std_mpsc::channel();
        let fctx = Box::into_raw(Box::new(TestCtx {
            tx: ftx,
            write_eof: feof_tx,
            closed: fclosed_tx,
            resumed: AtomicU64::new(0),
        })) as *mut std::ffi::c_void;
        let fhandle = tcp_open(
            "127.0.0.1:45002".parse().unwrap(),
            fin_addr,
            None,
            curl_id.clone(),
            fctx,
            test_write_cb,
            test_read_resume_cb,
            test_close_cb,
        )
        .unwrap();
        assert_eq!(tcp_push(fhandle, req), PushResult::Ok);
        // Do NOT call tcp_close yet — write_eof MUST still arrive promptly!
        feof_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("server-initiated FIN was swallowed instead of signalling write EOF");
        // Now simulate client closing after seeing EOF.
        tcp_close(fhandle, CloseMode::HalfClose);
        assert_eq!(fclosed_rx.recv_timeout(Duration::from_secs(2)).unwrap(), 0);
        fin_server.join().unwrap();

        let snap = build_traffic_snapshot();
        let curl_entry = snap
            .apps
            .iter()
            .find(|a| a.app_key == "com.apple.curl")
            .expect("curl telemetry entry missing");
        assert_eq!(curl_entry.direct_flows, 3);
        // All 3 flows (including the very first chunk of a brand-new app) must be counted exactly.
        assert_eq!(curl_entry.tx_bytes, (req.len() * 3) as u64);
        assert!(curl_entry.rx_bytes >= req.len() as u64);
        let alilang = snap
            .apps
            .iter()
            .find(|a| a.app_key == "com.alibaba.AliLang")
            .expect("bypassed AliLang telemetry entry missing");
        assert_eq!(alilang.last_action, Some(FlowAction::BypassApp));
        assert_eq!(alilang.bypassed_flows, 1);

        // Verify per-app 200-flow retention (chatty app B must NOT evict quiet app A)
        // and stable first-seen app ordering (new traffic on B must NOT reorder A and B).
        clear_traffic();
        let quiet_id = AppIdentity::from_raw(Some("com.test.quiet"), None);
        let chatty_id = AppIdentity::from_raw(Some("com.test.chatty"), None);
        let third_id = AppIdentity::from_raw(Some("com.test.third"), None);
        record_flow_event(
            &quiet_id,
            FlowProtocol::Tcp,
            "quiet.test:443".into(),
            FlowAction::Direct,
            "DIRECT",
            0,
        );
        for i in 0..250 {
            record_flow_event(
                &chatty_id,
                FlowProtocol::Tcp,
                format!("chatty-{i}.test:443"),
                FlowAction::Proxy,
                "PROXY",
                0,
            );
        }
        record_flow_event(
            &third_id,
            FlowProtocol::Tcp,
            "third.test:443".into(),
            FlowAction::Direct,
            "DIRECT",
            0,
        );
        // Trigger fresh bytes on the 3rd app; order must remain [quiet, chatty, third].
        add_app_bytes("com.test.third", 1024, 2048);

        let snap2 = build_traffic_snapshot();
        let keys: Vec<&str> = snap2.apps.iter().map(|a| a.app_key.as_str()).collect();
        assert_eq!(keys, vec!["com.test.quiet", "com.test.chatty", "com.test.third"]);
        let quiet_flows: Vec<_> = snap2
            .recent_flows
            .iter()
            .filter(|f| f.app_key == "com.test.quiet")
            .collect();
        assert_eq!(quiet_flows.len(), 1);
        assert_eq!(quiet_flows[0].target, "quiet.test:443");
        assert_eq!(quiet_flows[0].count, 1);

        // Repeat connections to an existing `(protocol, target)` must update in-place
        // (incrementing `count`, updating `action`/`outbound`, keeping stable `id` & row count),
        // while a different protocol (`UDP` vs `TCP`) stays a separate row.
        let prev_quiet_id = quiet_flows[0].id;
        record_flow_event(
            &quiet_id,
            FlowProtocol::Tcp,
            "quiet.test:443".into(),
            FlowAction::Proxy,
            "PROXY",
            128,
        );
        record_flow_event(
            &quiet_id,
            FlowProtocol::Tcp,
            "QUIET.TEST:443".into(),
            FlowAction::Drop,
            "DROP",
            64,
        );
        record_flow_event(
            &quiet_id,
            FlowProtocol::Udp,
            "quiet.test:443".into(),
            FlowAction::Proxy,
            "PROXY",
            256,
        );
        let snap_dedup = build_traffic_snapshot();
        let quiet_dedup: Vec<_> = snap_dedup
            .recent_flows
            .iter()
            .filter(|f| f.app_key == "com.test.quiet")
            .collect();
        assert_eq!(quiet_dedup.len(), 2);
        let quiet_tcp = quiet_dedup
            .iter()
            .find(|f| f.protocol == FlowProtocol::Tcp)
            .unwrap();
        assert_eq!(quiet_tcp.id, prev_quiet_id);
        assert_eq!(quiet_tcp.count, 3);
        assert_eq!(quiet_tcp.action, FlowAction::Drop);
        assert_eq!(quiet_tcp.bytes, 192);
        let quiet_udp = quiet_dedup
            .iter()
            .find(|f| f.protocol == FlowProtocol::Udp)
            .unwrap();
        assert_eq!(quiet_udp.count, 1);

        // Verify serialized JSON keeps uppercase string wire format for Swift DTOs.
        let json = traffic_snapshot_json();
        assert!(json.contains("\"protocol\":\"TCP\""));
        assert!(json.contains("\"protocol\":\"UDP\""));
        assert!(json.contains("\"action\":\"DROP\""));
        assert!(json.contains("\"action\":\"PROXY\""));

        let chatty_flows: Vec<_> = snap2
            .recent_flows
            .iter()
            .filter(|f| f.app_key == "com.test.chatty")
            .collect();
        assert_eq!(chatty_flows.len(), MAX_RECENT_FLOWS_PER_APP);
        assert_eq!(chatty_flows.first().unwrap().target, "chatty-249.test:443");
        assert_eq!(chatty_flows.last().unwrap().target, "chatty-50.test:443");

        // Verify non-NE modes (`mode: manual` or missing `traffic-intercept`) are rejected
        // instead of silently widening `PortFilter` to all ports.
        let manual_yaml = r#"socks5-listen: "127.0.0.1:1080"
traffic-intercept:
  mode: manual
outbounds:
  - name: DIRECT
rules:
  - DEFAULT,,DIRECT
"#;
        assert!(reload_yaml(manual_yaml).is_err());

        let omitted_intercept_yaml = r#"socks5-listen: "127.0.0.1:1080"
outbounds:
  - name: DIRECT
rules:
  - DEFAULT,,DIRECT
"#;
        assert!(reload_yaml(omitted_intercept_yaml).is_err());

        stop();
        clear_logs();
        assert!(start(manual_yaml, None).is_err());
        assert!(
            logs_tail().contains("failed to start"),
            "startup error must be recorded in core log ring"
        );
        log_provider_error(None, "setTunnelNetworkSettings failed: mock error");
        assert!(
            logs_tail().contains("setTunnelNetworkSettings failed: mock error"),
            "provider startup error must be recorded in core log ring"
        );
        assert!(start(omitted_intercept_yaml, None).is_err());
    }

    #[test]
    fn app_filter_supports_allowlist_blocklist_wildcards_and_bundles() {
        let pat = |s: &str| AppPattern::parse(s).unwrap();
        let id = |sig: Option<&str>, exe: Option<&str>| AppIdentity::from_raw(sig, exe);

        let block_only = AppFilter::from_mode(AppFilterMode::Blocklist(vec![
            pat("com.alibaba.*"),
            pat("Safari.app"),
            pat("curl"),
        ]));
        assert!(!block_only.should_intercept(&id(Some("com.alibaba.AliLang"), None)));
        assert!(!block_only.should_intercept(&id(
            Some("com.apple.Safari"),
            Some("/Applications/Safari.app/Contents/MacOS/Safari")
        )));
        assert!(!block_only.should_intercept(&id(None, Some("/usr/bin/curl"))));
        assert!(block_only.should_intercept(&id(
            Some("com.google.Chrome"),
            Some("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        )));

        let allow_and_block = AppFilter::from_mode(AppFilterMode::Allowlist {
            allow: vec![pat("Google Chrome"), pat("com.apple.*")],
            exclude: vec![pat("com.apple.Safari")],
        });
        assert!(allow_and_block.should_intercept(&id(
            Some("com.google.Chrome"),
            Some("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        )));
        assert!(allow_and_block
            .should_intercept(&id(Some("com.apple.curl"), Some("/usr/bin/curl"))));
        assert!(!allow_and_block.should_intercept(&id(Some("com.apple.Safari"), None)));
        assert!(!allow_and_block.should_intercept(&id(Some("org.mozilla.firefox"), None)));

        // Explicit empty Allowlist Only mode bypasses all apps (no policy inversion).
        let empty_allowlist = AppFilter::from_mode(AppFilterMode::Allowlist {
            allow: vec![],
            exclude: vec![],
        });
        assert!(!empty_allowlist.should_intercept(&id(Some("com.google.Chrome"), None)));

        // Outermost `.app` bundle name or full bundle path matches every nested helper/daemon.
        let bundle_block = AppFilter::from_mode(AppFilterMode::Blocklist(vec![
            pat("AliLang.app"),
            pat("/Applications/Brave Browser.app"),
        ]));
        assert!(!bundle_block.should_intercept(&id(
            Some("com.alibaba.AliLang.ALiLangVPN"),
            Some("/Applications/AliLang.app/Contents/Resources/AliLangClient.app/Contents/Resources/ALiLangVPN.app/Contents/MacOS/ALiLangVPN")
        )));
        assert!(!bundle_block.should_intercept(&id(
            Some("com.brave.Browser.helper"),
            Some("/Applications/Brave Browser.app/Contents/Frameworks/Brave Browser Framework.framework/Versions/1/Helpers/Brave Browser Helper.app/Contents/MacOS/Brave Browser Helper")
        )));
        assert!(bundle_block.should_intercept(&id(
            Some("com.microsoft.VSCode"),
            Some("/Applications/Visual Studio Code.app/Contents/MacOS/Code")
        )));

        // End-to-end YAML: explicit `app-filter-mode: blocklist` with non-empty `app-allowlist`
        // MUST remain blocklist mode (never overridden to allowlist-only).
        let yaml = r#"traffic-intercept:
  mode: auto
  app-filter-mode: blocklist
  app-allowlist:
    - "com.google.Chrome"
  app-blocklist:
    - "com.alibaba.*"
outbounds:
  - name: DIRECT
rules:
  - DEFAULT,,DIRECT
"#;
        let parsed_settings = Settings::from_yaml_str(yaml).unwrap();
        let filter = AppFilter::from_mode(parsed_settings.app_filter);
        assert!(filter.should_intercept(&id(Some("org.mozilla.firefox"), None)));
        assert!(!filter.should_intercept(&id(Some("com.alibaba.AliLang"), None)));
    }

    #[test]
    fn builtin_protected_processes_bypass_system_daemons_and_extensions() {
        let id = |sig: Option<&str>, exe: Option<&str>| AppIdentity::from_raw(sig, exe);
        assert!(is_builtin_protected_process(&id(
            Some("com.apple.nehelper"),
            Some("/usr/libexec/nehelper")
        )));
        assert!(is_builtin_protected_process(&id(
            Some("com.apple.mDNSResponder"),
            Some("/usr/sbin/mDNSResponder")
        )));
        assert!(is_builtin_protected_process(&id(
            Some("com.apple.configd"),
            Some("/usr/libexec/configd")
        )));
        assert!(is_builtin_protected_process(&id(
            Some("io.tailscale.ipn.macsys.network-extension"),
            Some("/Library/SystemExtensions/UUID/io.tailscale.ipn.macsys.network-extension.systemextension/Contents/MacOS/io.tailscale.ipn.macsys.network-extension")
        )));
        assert!(is_builtin_protected_process(&id(
            Some("yuguorui.RforApp"),
            Some("/Applications/rfor.app/Contents/MacOS/rfor")
        )));
        // Spoofed Apple signing ID or user-controlled `.systemextension/` path MUST NOT bypass!
        assert!(!is_builtin_protected_process(&id(
            Some("com.apple.configd"),
            Some("/tmp/fake-configd")
        )));
        assert!(!is_builtin_protected_process(&id(
            Some("com.evil.app"),
            Some("/tmp/fake.systemextension/evil")
        )));
        // Normal user apps & widgets must remain interceptable (no vendor hardcoding).
        assert!(!is_builtin_protected_process(&id(
            Some("com.brave.Browser.helper"),
            Some("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser")
        )));
        assert!(!is_builtin_protected_process(&id(
            Some("com.apple.weather.widget"),
            Some("/System/Applications/Weather.app/Contents/PlugIns/WeatherWidget.appex/Contents/MacOS/WeatherWidget")
        )));
        assert!(!is_builtin_protected_process(&id(
            Some("com.apple.curl"),
            Some("/usr/bin/curl")
        )));
    }

    #[test]
    fn port_filter_parses_empty_singles_ranges_and_rejects_invalid() {
        let all = PortFilter::parse("").unwrap();
        assert!(all.matches(22));
        assert!(all.matches(443));
        assert!(!all.matches(0));

        let filtered = PortFilter::parse("53, 80, 443, 8080-8082").unwrap();
        assert!(filtered.matches(53));
        assert!(filtered.matches(80));
        assert!(filtered.matches(443));
        assert!(filtered.matches(8080));
        assert!(filtered.matches(8082));
        assert!(!filtered.matches(22));
        assert!(!filtered.matches(8083));

        // Colon ranges are also accepted by the unified PortSet parser.
        let colon = PortFilter::parse("80, 8080:8082").unwrap();
        assert!(colon.matches(8081));

        assert!(PortFilter::parse("not-a-port").is_err());
        assert!(PortFilter::parse("0").is_err());
        assert!(PortFilter::parse("8082-8080").is_err());
        assert!(PortFilter::parse("80:abc").is_err());
    }

    #[test]
    fn log_path_validation_and_private_file_security() {
        // World-writable /tmp, relative paths, and traversal must always be rejected.
        assert!(validate_allowed_log_path(Path::new("/tmp/rfor-ne.log")).is_err());
        assert!(validate_allowed_log_path(Path::new("/private/tmp/rfor-ne.log")).is_err());
        assert!(validate_allowed_log_path(Path::new("/var/tmp/rfor-ne.log")).is_err());
        assert!(validate_allowed_log_path(Path::new("rfor-ne.log")).is_err());
        assert!(validate_allowed_log_path(Path::new("/Library/Logs/rfor/../evil.log")).is_err());
        assert!(validate_allowed_log_path(Path::new("/Library/Logs/rfor/")).is_err());
        assert!(validate_allowed_log_path(Path::new("/Library/Logs/rfor/.")).is_err());
        assert!(validate_allowed_log_path(Path::new("/etc/passwd")).is_err());
        assert!(validate_allowed_log_path(Path::new("/Library/Logs/rfor/rfor-ne.log")).is_ok());
        assert!(validate_allowed_log_path(Path::new(
            "/Users/alice/Library/Logs/rfor/rfor-ne.log"
        ))
        .is_ok());
        assert!(validate_allowed_log_path(Path::new(
            "/Users/Shared/Library/Logs/rfor/rfor-ne.log"
        ))
        .is_err());
        assert!(validate_allowed_log_path(Path::new(
            "/Users/alice/Library/Logs/evil.log"
        ))
        .is_err());
        assert!(validate_allowed_log_path(Path::new(
            "/Users/alice/Library/Logs/rfor/sub/rfor-ne.log"
        ))
        .is_err());
        assert!(validate_allowed_log_path(Path::new(
            "/private/var/root/Library/Group Containers/A5N6H2WBUU.yuguorui.RforApp/Logs/rfor-ne.log"
        ))
        .is_ok());

        // Exercise private 0700 dir, 0600 file, O_NOFOLLOW symlink rejection, hardlink rejection, and clear().
        let base = std::env::temp_dir().join(format!("rfor-log-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let priv_dir = base.join("logs");
        let log_file = priv_dir.join("rfor-ne.log");

        // Regular open creates 0700 dir + 0600 file.
        let mut rot = RotatingLogFile::open_unchecked_dir(log_file.clone()).unwrap();
        assert_eq!(std::fs::symlink_metadata(&priv_dir).unwrap().mode() & 0o777, 0o700);
        assert_eq!(std::fs::symlink_metadata(&log_file).unwrap().mode() & 0o777, 0o600);
        rot.write_and_rotate(b"line one\nline two\n");
        assert!(std::fs::read_to_string(&log_file).unwrap().contains("line one"));
        rot.clear();
        assert_eq!(std::fs::metadata(&log_file).unwrap().len(), 0);
        drop(rot);

        // Pre-planted symlink must be refused via O_NOFOLLOW.
        let victim = base.join("victim.txt");
        std::fs::write(&victim, b"untouched").unwrap();
        let sym_log = priv_dir.join("sym.log");
        std::os::unix::fs::symlink(&victim, &sym_log).unwrap();
        assert!(RotatingLogFile::open_unchecked_dir(sym_log).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");

        // Pre-planted hardlink (nlink > 1) must be refused.
        let hard_log = priv_dir.join("hard.log");
        std::fs::hard_link(&victim, &hard_log).unwrap();
        assert!(RotatingLogFile::open_unchecked_dir(hard_log).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");

        // Symlink parent directory must be refused.
        let sym_dir = base.join("symdir");
        std::os::unix::fs::symlink(&priv_dir, &sym_dir).unwrap();
        assert!(RotatingLogFile::open_unchecked_dir(sym_dir.join("x.log")).is_err());

        // Tail ring buffer tracks lines, handles multi-byte UTF-8 truncation + NUL bytes, and clears cleanly.
        let mut ring = LogTailRing::default();
        ring.push_bytes(b"first\0clean\nsecond\n");
        assert_eq!(ring.snapshot(), "first clean\nsecond");
        let long_cjk = "中".repeat(2000); // 6000 bytes > 4096 boundary inside 3-byte UTF-8 char
        ring.push_bytes(format!("{long_cjk}\n").as_bytes());
        assert!(ring.snapshot().len() <= MAX_LOG_LINE_BYTES + 32);
        ring.clear();
        assert_eq!(ring.snapshot(), "");

        let _ = std::fs::remove_dir_all(&base);
    }

    struct UdpTestCtx {
        rx: std_mpsc::Sender<Vec<(Vec<u8>, String, u16)>>,
        closed: std_mpsc::Sender<i32>,
    }

    extern "C" fn test_udp_recv_cb(
        ctx: *mut std::ffi::c_void,
        datagrams: *const UdpDatagramC,
        count: usize,
    ) {
        let state = unsafe { &*(ctx as *const UdpTestCtx) };
        let items = unsafe { std::slice::from_raw_parts(datagrams, count) };
        let mut batch = Vec::with_capacity(items.len());
        for item in items {
            let payload = unsafe { std::slice::from_raw_parts(item.data, item.len) }.to_vec();
            let ip = unsafe { std::ffi::CStr::from_ptr(item.remote_ip) }
                .to_string_lossy()
                .into_owned();
            batch.push((payload, ip, item.remote_port));
        }
        let _ = state.rx.send(batch);
    }

    extern "C" fn test_udp_close_cb(ctx: *mut std::ffi::c_void, code: i32) {
        let state = unsafe { Box::from_raw(ctx as *mut UdpTestCtx) };
        let _ = state.closed.send(code);
    }

    fn build_test_dns_query(qname: &str, qid: u16) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(64);
        pkt.extend_from_slice(&qid.to_be_bytes());
        pkt.extend_from_slice(&0x0100u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        for label in qname.trim_end_matches('.').split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt
    }

    fn build_test_dns_a_reply(query: &[u8], ipv4: [u8; 4]) -> Vec<u8> {
        let mut resp = Vec::with_capacity(query.len() + 16);
        resp.extend_from_slice(&query[0..2]); // TXID
        resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, NOERROR
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&query[12..]); // question section
        resp.extend_from_slice(&0xc00cu16.to_be_bytes()); // pointer to qname
        resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
        resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        resp.extend_from_slice(&ipv4);
        resp
    }

    fn encode_test_quic_varint(x: u64) -> Vec<u8> {
        if x < 64 {
            vec![x as u8]
        } else if x < 16384 {
            ((x as u16) | 0x4000).to_be_bytes().to_vec()
        } else {
            ((x as u32) | 0x8000_0000).to_be_bytes().to_vec()
        }
    }

    fn build_test_quic_initial(sni_host: &str, v2: bool) -> Vec<u8> {
        use rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256;

        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        let server_name = rustls::pki_types::ServerName::try_from(sni_host.to_string()).unwrap();
        let mut client = rustls::ClientConnection::new(Arc::new(config), server_name).unwrap();
        let mut record = Vec::new();
        client.write_tls(&mut record).unwrap();
        let record_len = u16::from_be_bytes([record[3], record[4]]) as usize;
        let hello = &record[5..5 + record_len];

        let (wire_version, rustls_version, first_byte) = if v2 {
            (0x6b33_43cfu32, rustls::quic::Version::V2, 0xd3u8)
        } else {
            (0x0000_0001u32, rustls::quic::Version::V1, 0xc3u8)
        };
        let dcid = b"\x83\x94\xc8\xf0\x3e\x51\x57\x08";
        let scid = b"\x01\x02\x03\x04";

        let mut payload = vec![0x06u8]; // CRYPTO frame
        payload.extend_from_slice(&encode_test_quic_varint(0));
        payload.extend_from_slice(&encode_test_quic_varint(hello.len() as u64));
        payload.extend_from_slice(hello);

        let keys = TLS13_AES_128_GCM_SHA256
            .tls13()
            .unwrap()
            .quic_suite()
            .unwrap()
            .keys(dcid, rustls::Side::Client, rustls_version);

        let packet_number = 0u64;
        let pn = (packet_number as u32).to_be_bytes();
        let mut header = vec![first_byte];
        header.extend_from_slice(&wire_version.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(dcid);
        header.push(scid.len() as u8);
        header.extend_from_slice(scid);
        header.extend_from_slice(&encode_test_quic_varint(0));
        let hdr_len = header.len() + 2;

        let min_payload = 1200usize.saturating_sub(hdr_len + pn.len() + 16);
        if payload.len() < min_payload {
            payload.resize(min_payload, 0x00);
        }
        header.extend_from_slice(&encode_test_quic_varint((pn.len() + payload.len() + 16) as u64));

        let mut ciphertext = payload;
        let aad = [header.as_slice(), pn.as_slice()].concat();
        let tag = keys
            .local
            .packet
            .encrypt_in_place(packet_number, &aad, &mut ciphertext)
            .unwrap();
        ciphertext.extend_from_slice(tag.as_ref());

        let mut packet = header;
        packet.extend_from_slice(&pn);
        packet.extend_from_slice(&ciphertext);

        let sample_start = hdr_len + 4;
        let sample = packet[sample_start..sample_start + 16].to_vec();
        let mut protected_first = packet[0];
        let mut protected_pn = packet[hdr_len..hdr_len + 4].to_vec();
        keys.local
            .header
            .encrypt_in_place(&sample, &mut protected_first, &mut protected_pn)
            .unwrap();
        packet[0] = protected_first;
        packet[hdr_len..hdr_len + 4].copy_from_slice(&protected_pn);
        packet
    }

    #[test]
    fn ne_engine_udp_53_and_443_relay_and_quic_sni() {
        let _engine_guard = NE_ENGINE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // 1. Local UDP echo socket for testing direct `BYPASS_CIDR` / `BYPASS_PORT` UDP relay.
        let bypass_echo_std = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let bypass_echo_addr = bypass_echo_std.local_addr().unwrap();

        // 2. Minimal RFC 1928 SOCKS5 `UDP ASSOCIATE` server answering virtual public destinations:
        //    - `198.18.0.1:53` (IPv4) -> synthesizes a DNS `A 198.51.100.77` response
        //    - `quic-proxy.test:443` (Domain ATYP=3) -> echoes `QUIC-PONG:<len>`
        let socks_tcp_std = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let socks_addr = socks_tcp_std.local_addr().unwrap();
        let socks_relayed = Arc::new(Mutex::new(Vec::<(String, usize)>::new()));
        let socks_relayed_srv = socks_relayed.clone();
        let (stop_srv_tx, mut stop_srv_rx) = tokio::sync::oneshot::channel::<()>();

        let server_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                bypass_echo_std.set_nonblocking(true).unwrap();
                let bypass_echo = UdpSocket::from_std(bypass_echo_std).unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    while let Ok((n, peer)) = bypass_echo.recv_from(&mut buf).await {
                        let mut out = b"BYPASS:".to_vec();
                        out.extend_from_slice(&buf[..n]);
                        let _ = bypass_echo.send_to(&out, peer).await;
                    }
                });

                socks_tcp_std.set_nonblocking(true).unwrap();
                let socks_listener = TcpListener::from_std(socks_tcp_std).unwrap();
                loop {
                    tokio::select! {
                        _ = &mut stop_srv_rx => break,
                        acc = socks_listener.accept() => {
                            let Ok((mut tcp, _)) = acc else { break };
                            let relayed_log = socks_relayed_srv.clone();
                            tokio::spawn(async move {
                                let mut hdr = [0u8; 2];
                                if tcp.read_exact(&mut hdr).await.is_err() { return; }
                                let mut methods = vec![0u8; hdr[1] as usize];
                                if tcp.read_exact(&mut methods).await.is_err() { return; }
                                if tcp.write_all(&[0x05, 0x00]).await.is_err() { return; }

                                let mut req = [0u8; 4];
                                if tcp.read_exact(&mut req).await.is_err() || req[1] != 0x03 { return; }
                                let skip = match req[3] {
                                    1 => 4 + 2,
                                    4 => 16 + 2,
                                    3 => {
                                        let mut l = [0u8; 1];
                                        if tcp.read_exact(&mut l).await.is_err() { return; }
                                        l[0] as usize + 2
                                    }
                                    _ => return,
                                };
                                let mut addr_ignore = vec![0u8; skip];
                                if tcp.read_exact(&mut addr_ignore).await.is_err() { return; }

                                let udp_relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                                let relay_addr = udp_relay.local_addr().unwrap();
                                let IpAddr::V4(v4) = relay_addr.ip() else { unreachable!() };
                                let mut reply = vec![0x05, 0x00, 0x00, 0x01];
                                reply.extend_from_slice(&v4.octets());
                                reply.extend_from_slice(&relay_addr.port().to_be_bytes());
                                if tcp.write_all(&reply).await.is_err() { return; }

                                let mut dgram = [0u8; 4096];
                                let mut tcp_eof = [0u8; 16];
                                loop {
                                    tokio::select! {
                                        r = tcp.read(&mut tcp_eof) => {
                                            if matches!(r, Ok(0) | Err(_)) { break; }
                                        }
                                        res = udp_relay.recv_from(&mut dgram) => {
                                            let Ok((n, client_udp)) = res else { break };
                                            if n < 7 || dgram[2] != 0x00 { continue; }
                                            enum Dst {
                                                V4(std::net::Ipv4Addr, u16),
                                                Domain(String, u16),
                                            }
                                            let (dst, hdr_end) = match dgram[3] {
                                                0x01 if n >= 10 => {
                                                    let ip = std::net::Ipv4Addr::new(dgram[4], dgram[5], dgram[6], dgram[7]);
                                                    let port = u16::from_be_bytes([dgram[8], dgram[9]]);
                                                    (Dst::V4(ip, port), 10usize)
                                                }
                                                0x03 => {
                                                    let dlen = dgram[4] as usize;
                                                    if n < 5 + dlen + 2 { continue; }
                                                    let dom = String::from_utf8_lossy(&dgram[5..5 + dlen]).into_owned();
                                                    let port = u16::from_be_bytes([dgram[5 + dlen], dgram[6 + dlen]]);
                                                    (Dst::Domain(dom, port), 5 + dlen + 2)
                                                }
                                                _ => continue,
                                            };
                                            let body = &dgram[hdr_end..n];
                                            let (dst_label, dst_port, resp_hdr) = match dst {
                                                Dst::V4(ip, port) => {
                                                    let mut out = vec![0x00, 0x00, 0x00, 0x01];
                                                    out.extend_from_slice(&ip.octets());
                                                    out.extend_from_slice(&port.to_be_bytes());
                                                    (format!("{ip}:{port}"), port, out)
                                                }
                                                Dst::Domain(dom, port) => {
                                                    let mut out = vec![0x00, 0x00, 0x00, 0x03, dom.len() as u8];
                                                    out.extend_from_slice(dom.as_bytes());
                                                    out.extend_from_slice(&port.to_be_bytes());
                                                    (format!("domain:{dom}:{port}"), port, out)
                                                }
                                            };
                                            relayed_log.lock().unwrap().push((dst_label, body.len()));

                                            let resp_payload = if dst_port == 53 {
                                                build_test_dns_a_reply(body, [198, 51, 100, 77])
                                            } else {
                                                format!("QUIC-PONG:{}", body.len()).into_bytes()
                                            };

                                            let mut out = resp_hdr;
                                            out.extend_from_slice(&resp_payload);
                                            let _ = udp_relay.send_to(&out, client_udp).await;
                                        }
                                    }
                                }
                            });
                        }
                    }
                }
            });
        });

        let yaml = format!(
            r#"debug: true
udp-enabled: true
udp-timeout: 15
drop-reply:
  dns: nxdomain
traffic-intercept:
  mode: auto
  ports: [53, 80, 443]
outbounds:
  - name: PROXY
    url: socks5://127.0.0.1:{}
  - name: DIRECT
  - name: DROP
    url: drop://0.0.0.0
rules:
  - DEFAULT,,DIRECT
  - DOMAIN,ads.test,DROP
  - DOMAIN,proxy-dns.test,PROXY
  - DOMAIN,quic-proxy.test,PROXY
  - DOMAIN,quic-drop.test,DROP
"#,
            socks_addr.port()
        );
        start(&yaml, None).unwrap();
        clear_traffic();

        let (rx_tx, rx_rx) = std_mpsc::channel();
        let (closed_tx, closed_rx) = std_mpsc::channel();
        let uctx = Box::into_raw(Box::new(UdpTestCtx {
            rx: rx_tx,
            closed: closed_tx,
        })) as *mut std::ffi::c_void;

        let uhandle = udp_open(
            "127.0.0.1:53000".parse().unwrap(),
            AppIdentity::from_raw(Some("com.apple.curl"), Some("/usr/bin/curl")),
            uctx,
            test_udp_recv_cb,
            test_udp_close_cb,
        )
        .unwrap();

        let recv_one = |rx_rx: &std_mpsc::Receiver<Vec<(Vec<u8>, String, u16)>>,
                        uhandle: UdpFlowHandle|
         -> (Vec<u8>, String, u16) {
            let mut batch = rx_rx.recv_timeout(Duration::from_secs(3)).unwrap();
            udp_write_done(uhandle);
            assert_eq!(batch.len(), 1);
            batch.remove(0)
        };

        // A. UDP 53 DNS `DROP` -> immediate `NXDOMAIN` (rcode = 3)
        let drop_dns = build_test_dns_query("ads.test", 0x1111);
        udp_send(uhandle, "198.18.0.1:53".parse().unwrap(), &drop_dns).unwrap();
        let (nx_pkt, nx_ip, nx_port) = recv_one(&rx_rx, uhandle);
        assert_eq!(nx_ip, "198.18.0.1");
        assert_eq!(nx_port, 53);
        assert_eq!(&nx_pkt[0..2], &0x1111u16.to_be_bytes());
        assert_eq!(nx_pkt[3] & 0x0f, 3, "expected NXDOMAIN rcode=3");

        // B. UDP 53 DNS sniffed domain -> SOCKS5 `UDP ASSOCIATE` (`PROXY`) relay to DNS server IP
        let proxy_dns = build_test_dns_query("proxy-dns.test", 0x2222);
        udp_send(uhandle, "198.18.0.1:53".parse().unwrap(), &proxy_dns).unwrap();
        let (dns_pkt, dns_ip, dns_port) = recv_one(&rx_rx, uhandle);
        assert_eq!(dns_ip, "198.18.0.1");
        assert_eq!(dns_port, 53);
        assert_eq!(&dns_pkt[0..2], &0x2222u16.to_be_bytes());
        assert_eq!(dns_pkt[3] & 0x0f, 0, "expected NOERROR rcode=0");
        assert_eq!(&dns_pkt[dns_pkt.len() - 4..], &[198, 51, 100, 77]);

        // C. UDP 443 QUIC v1 Initial SNI -> SOCKS5 `UDP ASSOCIATE` (`PROXY`) receives ATYP=DOMAIN
        let quic_v1 = build_test_quic_initial("quic-proxy.test", false);
        assert_eq!(quic_v1.len(), 1200);
        udp_send(uhandle, "198.18.0.2:443".parse().unwrap(), &quic_v1).unwrap();
        let (quic_resp, quic_ip, quic_port) = recv_one(&rx_rx, uhandle);
        assert_eq!(quic_ip, "198.18.0.2");
        assert_eq!(quic_port, 443);
        assert_eq!(quic_resp, b"QUIC-PONG:1200");

        // D. UDP 443 QUIC v2 Initial SNI -> `DROP` (must NOT reach SOCKS5 server)
        let quic_v2_drop = build_test_quic_initial("quic-drop.test", true);
        udp_send(uhandle, "198.18.0.3:443".parse().unwrap(), &quic_v2_drop).unwrap();
        assert!(
            rx_rx.recv_timeout(Duration::from_millis(250)).is_err(),
            "dropped QUIC v2 packet unexpectedly produced a reply"
        );

        // E. Bypassed UDP flow -> direct relay via `relay_direct_udp_bypass` + verify completion-driven batching:
        // Hold off `udp_write_done` after the first reply, send 2 more datagrams, and confirm Rust
        // waits for `udp_write_done` before delivering them in the next batch.
        udp_send(uhandle, bypass_echo_addr, b"hello-udp").unwrap();
        let mut first_batch = rx_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(first_batch.len(), 1);
        let (byp_resp, byp_ip, byp_port) = first_batch.remove(0);
        assert_eq!(byp_ip, "127.0.0.1");
        assert_eq!(byp_port, bypass_echo_addr.port());
        assert_eq!(byp_resp, b"BYPASS:hello-udp");

        udp_send(uhandle, bypass_echo_addr, b"queued-1").unwrap();
        udp_send(uhandle, bypass_echo_addr, b"queued-2").unwrap();
        assert!(
            rx_rx.recv_timeout(Duration::from_millis(80)).is_err(),
            "UDP reply batch must wait for udp_write_done before delivering next batch"
        );
        udp_write_done(uhandle);
        let mut queued_payloads = Vec::new();
        while queued_payloads.len() < 2 {
            let batch = rx_rx.recv_timeout(Duration::from_secs(3)).unwrap();
            udp_write_done(uhandle);
            for (pkt, _, _) in batch {
                queued_payloads.push(pkt);
            }
        }
        assert!(queued_payloads.contains(&b"BYPASS:queued-1".to_vec()));
        assert!(queued_payloads.contains(&b"BYPASS:queued-2".to_vec()));

        // Verify SOCKS5 server saw DNS addressed to DNS server IP and QUIC v1 addressed by domain name!
        {
            let seen = socks_relayed.lock().unwrap();
            assert!(
                seen.iter().any(|(a, _)| a == "198.18.0.1:53"),
                "expected DNS query sent to 198.18.0.1:53, got {:?}",
                *seen
            );
            assert!(
                seen.contains(&("domain:quic-proxy.test:443".to_string(), 1200)),
                "expected QUIC v1 sent via ATYP=DOMAIN to SOCKS5, got {:?}",
                *seen
            );
            assert!(!seen.iter().any(|(a, _)| a.contains("198.18.0.3") || a.contains("quic-drop")));
        }

        // Verify telemetry recorded exact sniffed domains/actions for UDP 53 & UDP 443.
        let snap = build_traffic_snapshot();
        let curl = snap
            .apps
            .iter()
            .find(|a| a.app_key == "com.apple.curl")
            .expect("UDP curl app entry missing");
        assert_eq!(curl.proxied_flows, 2);
        assert_eq!(curl.dropped_flows, 2);
        assert_eq!(curl.bypassed_flows, 1);
        assert!(curl.tx_bytes >= (drop_dns.len() + proxy_dns.len() + quic_v1.len() + quic_v2_drop.len() + 9) as u64);
        assert!(curl.rx_bytes >= (nx_pkt.len() + dns_pkt.len() + quic_resp.len() + byp_resp.len()) as u64);

        assert!(snap.recent_flows.iter().any(|f| f.protocol == FlowProtocol::Udp && f.target == "ads.test:53" && f.action == FlowAction::Drop));
        assert!(snap.recent_flows.iter().any(|f| f.protocol == FlowProtocol::Udp && f.target == "proxy-dns.test:53" && f.action == FlowAction::Proxy));
        assert!(snap.recent_flows.iter().any(|f| f.protocol == FlowProtocol::Udp && f.target == "quic-proxy.test:443" && f.action == FlowAction::Proxy));
        assert!(snap.recent_flows.iter().any(|f| f.protocol == FlowProtocol::Udp && f.target == "quic-drop.test:443" && f.action == FlowAction::Drop));

        // F. Close UDP flow and verify clean teardown with zero leaked handles/sessions.
        udp_close(uhandle);
        assert_eq!(closed_rx.recv_timeout(Duration::from_secs(3)).unwrap(), 0);
        for _ in 0..40 {
            if NE_ACTIVE_UDP_SESSIONS.load(Ordering::Acquire) == 0 && udp_flows().is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(NE_ACTIVE_UDP_SESSIONS.load(Ordering::Acquire), 0);
        assert!(udp_flows().is_empty());

        stop();
        let _ = stop_srv_tx.send(());
        server_thread.join().unwrap();
    }

    #[test]
    fn tcp_pull_requests_next_chunk_only_when_consumed() {
        let _engine_guard = NE_ENGINE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_addr = listener.local_addr().unwrap();
        let server_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                listener.set_nonblocking(true).unwrap();
                let tl = TcpListener::from_std(listener).unwrap();
                let (mut sock, _) = tl.accept().await.unwrap();
                let mut all = Vec::new();
                sock.read_to_end(&mut all).await.unwrap();
                sock.write_all(&all).await.unwrap();
                let _ = sock.shutdown().await;
            });
        });

        let yaml = format!(
            r#"traffic-intercept:
  mode: auto
  ports: [{}]
outbounds:
  - name: DIRECT
rules:
  - DEFAULT,,DIRECT
"#,
            echo_addr.port()
        );
        start(&yaml, None).unwrap();

        struct PullCtx {
            tx: std_mpsc::Sender<Vec<u8>>,
            read_reqs: std_mpsc::Sender<()>,
            closed: std_mpsc::Sender<i32>,
        }
        extern "C" fn pull_write_cb(ctx: *mut std::ffi::c_void, data: *const u8, len: usize) {
            let st = unsafe { &*(ctx as *const PullCtx) };
            if !data.is_null() && len > 0 {
                let slice = unsafe { std::slice::from_raw_parts(data, len) };
                let _ = st.tx.send(slice.to_vec());
            }
        }
        extern "C" fn pull_read_cb(ctx: *mut std::ffi::c_void) {
            let st = unsafe { &*(ctx as *const PullCtx) };
            let _ = st.read_reqs.send(());
        }
        extern "C" fn pull_close_cb(ctx: *mut std::ffi::c_void, code: i32) {
            let st = unsafe { Box::from_raw(ctx as *mut PullCtx) };
            let _ = st.closed.send(code);
        }

        let (tx, rx) = std_mpsc::channel();
        let (req_tx, req_rx) = std_mpsc::channel();
        let (closed_tx, closed_rx) = std_mpsc::channel();
        let ctx = Box::into_raw(Box::new(PullCtx {
            tx,
            read_reqs: req_tx,
            closed: closed_tx,
        })) as *mut std::ffi::c_void;

        let handle = tcp_open(
            "127.0.0.1:45100".parse().unwrap(),
            echo_addr,
            None,
            AppIdentity::from_raw(Some("com.apple.curl"), Some("/usr/bin/curl")),
            ctx,
            pull_write_cb,
            pull_read_cb,
            pull_close_cb,
        )
        .unwrap();

        // Rust must pull chunk 1 via read_cb before we push anything, and must NOT spam duplicate pulls.
        req_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("expected initial pull request");
        assert!(req_rx.recv_timeout(Duration::from_millis(50)).is_err());

        let chunk1 = b"POST /upload HTTP/1.1\r\nHost: pull.test\r\n\r\n";
        let chunk2 = b"second-pull-chunk-payload";
        assert_eq!(tcp_push(handle, chunk1), PushResult::Ok);

        // Once chunk 1 is popped by poll_read, Rust pulls chunk 2.
        req_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("expected second pull request");
        assert_eq!(tcp_push(handle, chunk2), PushResult::Ok);

        // Next pull request receives client EOF.
        req_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("expected third pull request");
        tcp_close(handle, CloseMode::HalfClose);

        let expected = [chunk1.as_slice(), chunk2.as_slice()].concat();
        let mut received = Vec::new();
        while received.len() < expected.len() {
            let part = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            tcp_write_done(handle);
            received.extend_from_slice(&part);
        }
        assert_eq!(received, expected);
        assert_eq!(closed_rx.recv_timeout(Duration::from_secs(5)).unwrap(), 0);
        assert_eq!(tcp_push(handle, b"late"), PushResult::Closed);
        server_thread.join().unwrap();
        stop();
    }

    #[test]
    fn app_traffic_evicts_oldest_apps_and_excluded_cidrs_has_builtin_defaults() {
        let _engine_guard = NE_ENGINE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        stop();
        clear_traffic();

        // Even when the engine is stopped, `excluded_cidrs()` provides built-in private ranges
        // as the single source of truth for Swift.
        let defaults = excluded_cidrs();
        assert!(defaults.contains(&"10.0.0.0/8".to_string()));
        assert!(defaults.contains(&"192.168.0.0/16".to_string()));
        assert!(defaults.contains(&"::1/128".to_string()));

        // Insert more than MAX_TRACKED_APPS distinct apps; underlying DashMaps must stay bounded.
        for i in 0..(MAX_TRACKED_APPS + 25) {
            let id = AppIdentity::from_raw(Some(&format!("com.evict.app{i:04}")), None);
            record_flow_event(
                &id,
                FlowProtocol::Tcp,
                format!("host-{i}.test:443"),
                FlowAction::Direct,
                "DIRECT",
                64,
            );
        }
        assert_eq!(app_traffic().len(), MAX_TRACKED_APPS);
        assert_eq!(app_recent_flows().len(), MAX_TRACKED_APPS);
        // Earliest apps must have been evicted; newest app must remain present.
        assert!(!app_traffic().contains_key("com.evict.app0000"));
        assert!(!app_recent_flows().contains_key("com.evict.app0000"));
        let newest = format!("com.evict.app{:04}", MAX_TRACKED_APPS + 24);
        assert!(app_traffic().contains_key(&newest));
        assert!(app_recent_flows().contains_key(&newest));

        clear_traffic();
    }

    #[test]
    fn ipc_log_tail_and_traffic_snapshot_enforce_hard_byte_limits() {
        let mut ring = LogTailRing::default();
        for i in 0..300 {
            ring.push_bytes(format!("line-{i:03} {}\n", "x".repeat(3000)).as_bytes());
        }
        let bounded_logs = ring.snapshot();
        assert!(
            bounded_logs.len() <= MAX_IPC_LOG_BYTES,
            "logs snapshot exceeded MAX_IPC_LOG_BYTES: {}",
            bounded_logs.len()
        );
        // Newest line must be preserved when older lines are dropped.
        assert!(bounded_logs.contains("line-299"));

        let huge_flows: Vec<RecentFlowEntry> = (0..2000)
            .map(|i| RecentFlowEntry {
                id: i,
                timestamp: 1_700_000_000,
                app_key: format!("com.example.app{i}"),
                display_name: "Example".to_string(),
                signing_id: format!("com.example.app{i}"),
                exe_path: "/Applications/Example.app/Contents/MacOS/Example".to_string(),
                protocol: FlowProtocol::Tcp,
                target: format!("very-long-subdomain-{i}.example.com:443"),
                action: FlowAction::Proxy,
                outbound: "PROXY".to_string(),
                bytes: 12345,
                count: 1,
            })
            .collect();
        let snap = AppTrafficSnapshot {
            updated_at: 1_700_000_000,
            apps: vec![],
            recent_flows: huge_flows,
        };
        let bounded_json = serialize_bounded_snapshot(snap, 16 * 1024);
        assert!(bounded_json.len() <= 16 * 1024);
        let parsed: serde_json::Value = serde_json::from_str(&bounded_json).unwrap();
        assert!(parsed.get("recent_flows").unwrap().is_array());
    }

    #[test]
    fn domain_name_rejects_ip_literals_and_invalid_hosts() {
        assert!(DomainName::try_from("1.2.3.4").is_err());
        assert!(DomainName::try_from("::1").is_err());
        assert!(DomainName::try_from("[2001:db8::1]").is_err());
        assert!(DomainName::try_from("not a domain").is_err());
        assert!(DomainName::try_from("localhost").is_err());
        assert_eq!(
            DomainName::try_from("Example.COM.").unwrap().as_str(),
            "example.com"
        );
    }
}
