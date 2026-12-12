use fqdn::FQDN;
use fqdn_trie::FqdnTrieMap;
use ipnet::Ipv6Net;
use iprange::IpRange;
#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd"))]
use socket2::SockRef;
use tokio::net::UdpSocket;
use tokio::time::Instant;

use std::fmt::Display;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::os::fd::AsRawFd;
use std::time::Duration;
use config::ConfigError;
use tokio::{
    net::{TcpSocket, TcpStream},
    time::timeout,
};
use url::Url;

use tracing::{info, warn};

use crate::get_settings;
#[cfg_attr(
    not(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd")),
    allow(unused_imports)
)]
use crate::utils::ToV6Net;
use crate::utils::{to_io_err, ToV6SockAddr};

use fast_socks5::client as socks_client;

pub const TIMEOUT: u64 = 3000;
const SOCKS5_UDP_UNSUPPORTED_TTL: Duration = Duration::from_secs(60);

static SOCKS5_UDP_UNSUPPORTED: std::sync::OnceLock<
    dashmap::DashMap<String, std::time::Instant>,
> = std::sync::OnceLock::new();

fn socks5_udp_unsupported_cache() -> &'static dashmap::DashMap<String, std::time::Instant> {
    SOCKS5_UDP_UNSUPPORTED.get_or_init(dashmap::DashMap::new)
}

/// Clear cached SOCKS5 `UDP ASSOCIATE` capability rejections (e.g. on config reload).
pub fn clear_socks5_udp_unsupported_cache() {
    socks5_udp_unsupported_cache().clear();
}

fn is_socks5_udp_marked_unsupported(proxy_url: &str) -> bool {
    let cache = socks5_udp_unsupported_cache();
    if let Some(ts) = cache.get(proxy_url) {
        if ts.elapsed() < SOCKS5_UDP_UNSUPPORTED_TTL {
            return true;
        }
        drop(ts);
        cache.remove(proxy_url);
    }
    false
}

fn map_socks5_udp_error(proxy_url: &str, err: fast_socks5::SocksError) -> std::io::Error {
    if matches!(
        err,
        fast_socks5::SocksError::ReplyError(fast_socks5::ReplyError::CommandNotSupported)
    ) {
        let already = is_socks5_udp_marked_unsupported(proxy_url);
        socks5_udp_unsupported_cache().insert(proxy_url.to_string(), std::time::Instant::now());
        if !already {
            warn!(
                "SOCKS5 upstream '{}' does not support UDP ASSOCIATE (Command not supported); fast-failing UDP flows for {}s so QUIC falls back to TCP",
                proxy_url,
                SOCKS5_UDP_UNSUPPORTED_TTL.as_secs()
            );
        }
        return std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "SOCKS5 upstream does not support UDP ASSOCIATE",
        );
    }
    to_io_err(err)
}
#[cfg(target_os = "freebsd")]
const RFOR_SOCKET_COOKIE: u32 = 0x5246_4f52;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DomainName(String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainError {
    Empty,
    IpLiteral,
    Invalid,
}

impl Display for DomainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DomainError::Empty => write!(f, "domain name is empty"),
            DomainError::IpLiteral => write!(f, "IP literal is not a domain name"),
            DomainError::Invalid => write!(f, "invalid domain name"),
        }
    }
}

impl std::error::Error for DomainError {}

impl DomainName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for DomainName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Display for DomainName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<&str> for DomainName {
    type Error = DomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        let trimmed = value.trim().trim_end_matches('.');
        if trimmed.is_empty() {
            return Err(DomainError::Empty);
        }
        let unbracketed = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed);
        if unbracketed.parse::<IpAddr>().is_ok() {
            return Err(DomainError::IpLiteral);
        }
        if !crate::utils::is_valid_domain(trimmed) {
            return Err(DomainError::Invalid);
        }
        Ok(Self(trimmed.to_ascii_lowercase()))
    }
}

impl TryFrom<String> for DomainName {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_from(value.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Url(Url);

impl Socks5Url {
    pub fn as_url(&self) -> &Url {
        &self.0
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<Url> for Socks5Url {
    type Error = ConfigError;

    fn try_from(url: Url) -> Result<Self, Self::Error> {
        match url.scheme() {
            "socks" | "socks5"
                if url.host_str().is_some() && url.port_or_known_default().is_some() =>
            {
                Ok(Self(url))
            }
            _ => Err(ConfigError::Message(format!("invalid SOCKS5 URL: {url}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundTarget {
    Direct,
    Drop,
    Socks5(Socks5Url),
}

impl TryFrom<Url> for OutboundTarget {
    type Error = ConfigError;

    fn try_from(url: Url) -> Result<Self, Self::Error> {
        match url.scheme() {
            "drop" => Ok(Self::Drop),
            "socks" | "socks5" => Ok(Self::Socks5(Socks5Url::try_from(url)?)),
            scheme => Err(ConfigError::Message(format!(
                "unsupported outbound URL scheme '{}': {}",
                scheme, url
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OutboundId(NonZeroUsize);

impl OutboundId {
    fn from_index(index: usize) -> Option<Self> {
        index.checked_add(1).and_then(NonZeroUsize::new).map(Self)
    }

    pub fn index(self) -> usize {
        self.0.get() - 1
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OutboundName(String);

impl OutboundName {
    pub fn new(raw: impl Into<String>) -> Result<Self, ConfigError> {
        let s = raw.into();
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(ConfigError::Message(
                "outbound name must not be empty".to_string(),
            ));
        }
        Ok(Self(trimmed.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Display for OutboundName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for OutboundName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl PartialEq<str> for OutboundName {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for OutboundName {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

/// Lightweight cloneable outbound specification detached from `RouteTable` rules,
/// allowing callers to drop the global `SETTINGS` lock before async connect/handshake.
#[derive(Debug, Clone)]
pub struct ResolvedOutbound {
    pub name: OutboundName,
    pub target: OutboundTarget,
    pub bind_range: Option<IpRange<Ipv6Net>>,
}

impl ResolvedOutbound {
    pub fn target(&self) -> &OutboundTarget {
        &self.target
    }

    pub fn name(&self) -> &str {
        self.name.as_str()
    }
}

#[derive(Debug)]
pub struct Outbound {
    pub name: OutboundName,
    pub target: OutboundTarget,
    pub bind_range: Option<IpRange<Ipv6Net>>,
    pub rules: Condition,
}

impl Outbound {
    pub fn target(&self) -> &OutboundTarget {
        &self.target
    }

    pub fn resolved(&self) -> ResolvedOutbound {
        ResolvedOutbound {
            name: self.name.clone(),
            target: self.target.clone(),
            bind_range: self.bind_range.clone(),
        }
    }
}

pub struct Condition {
    pub maxmind_regions: Vec<String>,
    pub dst_ip_table: treebitmap::IpLookupTable<Ipv6Addr, u8>,
    /// Trie for domain suffix matching (DOMAIN-SUFFIX and RootDomain rules)
    /// Maps domain suffix -> match score (based on domain length)
    pub domain_suffix_trie: FqdnTrieMap<FQDN, u8>,
    /// Aho-Corasick for keyword/plain domain matching (Plain type in GEOSITE)
    pub domain_keywords: Option<aho_corasick::AhoCorasick>,
    /// Exact domain matches (DOMAIN and Full type in GEOSITE)
    pub exact_domains: std::collections::HashSet<String>,
}

impl std::fmt::Debug for Condition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Condition")
            .field("maxmind_regions", &self.maxmind_regions)
            .field("dst_ip_table", &"IpLookupTable")
            .field("domain_suffix_trie", &"FqdnTrieMap")
            .field("domain_keywords", &self.domain_keywords)
            .field("exact_domains", &self.exact_domains)
            .finish()
    }
}

impl Condition {
    pub fn default() -> Self {
        Self {
            maxmind_regions: Vec::new(),
            dst_ip_table: treebitmap::IpLookupTable::new(),
            // Initialize with root domain "." mapping to 0 (no match)
            domain_suffix_trie: FqdnTrieMap::<FQDN, u8>::new(0),
            domain_keywords: None,
            exact_domains: std::collections::HashSet::new(),
        }
    }

    pub fn match_domain(&self, name: &str) -> Option<usize> {
        let mut max_match_len: usize = 0;
        let name_lower = name.to_lowercase();

        // 1. Check exact domain match first (highest priority)
        if self.exact_domains.contains(&name_lower) {
            // Exact match gets full domain length as score
            return Some(name.len() + 100); // Add bonus for exact match
        }

        // 2. Check domain suffix match using Trie
        // fqdn-trie's lookup() returns the longest matching suffix
        // Note: fqdn crate is case-insensitive by default
        if let Ok(fqdn) = name_lower.parse::<FQDN>() {
            let score = *self.domain_suffix_trie.lookup(&fqdn);
            if score > 0 {
                max_match_len = max_match_len.max(score as usize);
            }
        }

        // 3. Check keyword match using Aho-Corasick
        if let Some(ref ac) = self.domain_keywords {
            if let Some(m) = ac.find(&name_lower) {
                max_match_len = max_match_len.max(m.end() - m.start());
            }
        }

        if max_match_len > 0 {
            Some(max_match_len)
        } else {
            None
        }
    }

    pub fn match_sockaddr(
        &self,
        dst_sock: &SocketAddr,
        ip_db: Option<&maxminddb::Reader<Vec<u8>>>,
    ) -> Option<u8> {
        let dst_ip = dst_sock.ip();

        let ipv6_addr = match dst_ip {
             std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped(),
             std::net::IpAddr::V6(v6) => v6,
        };

        if let Some((_, _, score)) = self.dst_ip_table.longest_match(ipv6_addr) {
            return Some(*score);
        }

        /* Check the maxmind */
        let reader = ip_db?;

        let region: maxminddb::geoip2::Country = reader.lookup(dst_ip).ok()?;
        let isocode = region.country.and_then(|c| c.iso_code)?;

        if self.maxmind_regions.contains(&isocode.to_string().to_lowercase()) {
             return Some(0);
        }

        None
    }
}

pub struct RouteTable {
    default_outbound: Option<OutboundId>,
    outbounds: Vec<Outbound>,
    pub ip_db: Option<maxminddb::Reader<Vec<u8>>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    /// Connect to an IP address.
    Ip(SocketAddr),
    /// Connect to a validated domain name (never an IP literal).
    ///
    /// The domain name will be passed along to the proxy server and DNS lookup
    /// will happen there.
    Domain {
        name: DomainName,
        port: u16,
        resolved: Option<SocketAddr>,
    },
}

impl TargetAddr {
    pub fn try_from_socks5(
        addr: fast_socks5::util::target_addr::TargetAddr,
    ) -> std::io::Result<Self> {
        match addr {
            fast_socks5::util::target_addr::TargetAddr::Ip(sock) => Ok(Self::Ip(sock)),
            fast_socks5::util::target_addr::TargetAddr::Domain(host, port) => {
                if let Some(ip) = parse_ip_literal(&host) {
                    return Ok(Self::Ip(SocketAddr::new(ip, port)));
                }
                let name = DomainName::try_from(host.as_str()).map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid SOCKS5 target domain '{}': {}", host, e),
                    )
                })?;
                Ok(Self::Domain {
                    name,
                    port,
                    resolved: None,
                })
            }
        }
    }
}

impl Display for TargetAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TargetAddr::Ip(ip) => write!(f, "{}", ip),
            TargetAddr::Domain {
                name,
                port,
                resolved,
            } => match resolved {
                // Show the original destination in parentheses: the domain is
                // only used for routing, the traffic goes to this address.
                Some(sock) => write!(f, "{}:{} ({})", name, port, sock),
                None => write!(f, "{}:{}", name, port),
            },
        }
    }
}

#[derive(Debug, Clone)]
pub enum InboundProtocol {
    SOCKS5,
    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "macos"
    ))]
    TPROXY,
    REDIRECT,
    UNKNOWN,
}

#[derive(Debug, Clone)]
pub enum SocketType {
    STREAM,
    DGRAM,
}

#[derive(Debug, Clone)]
pub struct RouteContext {
    pub src_addr: SocketAddr,
    pub dst_addr: TargetAddr,
    pub inbound_proto: Option<InboundProtocol>,
    pub socket_type: SocketType,
    /// Application protocol identified by payload sniffing, shown in logs
    pub sniffed_proto: Option<crate::sniffer::SniffedProtocol>,
}

impl Display for RouteContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:?}:{}:{:?} -> {}",
            self.inbound_proto
                .as_ref()
                .unwrap_or(&InboundProtocol::UNKNOWN),
            self.src_addr,
            self.socket_type,
            self.dst_addr
        )?;
        if let Some(proto) = self.sniffed_proto {
            write!(f, " [{}]", proto)?;
        }
        Ok(())
    }
}

impl RouteTable {
    pub fn new() -> Self {
        Self {
            default_outbound: None,
            outbounds: Vec::new(),
            ip_db: None,
        }
    }

    pub fn outbounds(&self) -> &[Outbound] {
        &self.outbounds
    }

    pub fn outbounds_mut(&mut self) -> &mut [Outbound] {
        &mut self.outbounds
    }

    pub fn get(&self, id: OutboundId) -> tokio::io::Result<&Outbound> {
        self.outbounds.get(id.index()).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("outbound id {} out of bounds", id.index()),
            )
        })
    }

    pub fn get_mut(&mut self, id: OutboundId) -> Option<&mut Outbound> {
        self.outbounds.get_mut(id.index())
    }

    pub fn set_default_route(&mut self, id: OutboundId) {
        self.default_outbound = Some(id);
    }

    pub fn get_outbound_by_name(&self, name: &str) -> Option<&Outbound> {
        self.outbounds.iter().find(|outbound| outbound.name == name)
    }

    pub fn get_outbound_index_by_name(&self, name: &str) -> Option<OutboundId> {
        self.outbounds
            .iter()
            .position(|outbound| outbound.name == name)
            .and_then(OutboundId::from_index)
    }

    pub fn add_outbound(
        &mut self,
        name: OutboundName,
        target: OutboundTarget,
        bind_range: Option<IpRange<Ipv6Net>>,
    ) -> OutboundId {
        let index = self.outbounds.len();
        self.outbounds.push(Outbound {
            name,
            target,
            bind_range,
            rules: Condition::default(),
        });
        OutboundId::from_index(index).expect("outbound count overflow")
    }

    fn match_route(&self, context: &RouteContext) -> tokio::io::Result<OutboundId> {
        let mut best_domain_match: Option<(OutboundId, usize)> = None;
        let mut best_ip_match: Option<(OutboundId, u8)> = None;

        for (index, outbound) in self.outbounds.iter().enumerate() {
            let Some(id) = OutboundId::from_index(index) else {
                continue;
            };
            let cond = &outbound.rules;

            // Check Domain matches
            if let TargetAddr::Domain { name, .. } = &context.dst_addr {
                if let Some(score) = cond.match_domain(name.as_str()) {
                    if best_domain_match.map_or(true, |(_, best_score)| score > best_score) {
                        best_domain_match = Some((id, score));
                    }
                    continue;
                }
            }

            // Check IP matches (only if no domain match in this rule, or target is IP)
            // Note: If TargetAddr::Domain, we also check resolved IP.
            let dst_sock = match &context.dst_addr {
                TargetAddr::Ip(sock) => Some(sock),
                TargetAddr::Domain { resolved, .. } => resolved.as_ref(),
            };

            if let Some(sock) = dst_sock {
                if let Some(score) = cond.match_sockaddr(sock, self.ip_db.as_ref()) {
                    if best_ip_match.map_or(true, |(_, best_score)| score > best_score) {
                        best_ip_match = Some((id, score));
                    }
                }
            }
        }

        if let Some((id, _)) = best_domain_match {
            return Ok(id);
        }

        if let Some((id, _)) = best_ip_match {
            return Ok(id);
        }

        self.default_outbound.ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "no default route configured")
        })
    }

    /// Synchronously match `context` and extract the winning `ResolvedOutbound` so callers
    /// can drop the `SETTINGS` read lock before performing async DNS/connect/handshake.
    pub fn resolve_tcp_outbound(
        &self,
        context: &RouteContext,
    ) -> tokio::io::Result<(ResolvedOutbound, Duration)> {
        let start = Instant::now();
        let outbound_id = self.match_route(context)?;
        let outbound = self.get(outbound_id)?.resolved();
        Ok((outbound, start.elapsed()))
    }

    /// Connect to a previously resolved outbound without holding `SETTINGS` locks.
    pub async fn connect_tcp_outbound(
        outbound: ResolvedOutbound,
        context: &RouteContext,
        debug_timing: bool,
        disable_ipv6: bool,
        route_duration: Duration,
    ) -> tokio::io::Result<TcpStream> {
        info!(
            "{} -> Outbound({}){}",
            context,
            outbound.name,
            if debug_timing {
                format!(", time: {}us", route_duration.as_micros())
            } else {
                "".to_owned()
            },
        );

        match outbound.target() {
            OutboundTarget::Direct => {
                let sock_addr =
                    resolve_target_addr_with_v6(&context.dst_addr, disable_ipv6).await?;
                let use_ipv4 = if cfg!(any(
                    target_os = "freebsd",
                    target_os = "openbsd",
                    target_os = "macos"
                )) {
                    sock_addr.is_ipv4()
                } else {
                    disable_ipv6
                };
                let sock = if use_ipv4 {
                    TcpSocket::new_v4()?
                } else {
                    TcpSocket::new_v6()?
                };

                let inbound_proto = context.inbound_proto.as_ref().ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "inbound_proto is None")
                })?;

                #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd"))]
                if let InboundProtocol::TPROXY = inbound_proto {
                    if let Some(bind_src) = tcp_bind_range_src(
                        outbound.bind_range.as_ref(),
                        context.src_addr,
                        sock_addr,
                    ) {
                        // Only set SO_REUSEADDR on Linux (where IP_BIND_ADDRESS_NO_PORT defers
                        // port selection to connect) or when binding an explicit non-zero port.
                        // On FreeBSD/OpenBSD, setting SO_REUSEADDR before bind(ip:0) disables
                        // INPLOOKUP_WILDCARD in in_pcbbind, allowing an already-connected
                        // ephemeral port to be chosen and fail at connect() with EADDRINUSE.
                        if cfg!(target_os = "linux") || bind_src.port() != 0 {
                            sock.set_reuseaddr(true)?;
                        }
                        crate::tproxy::tproxy_bind_src(SockRef::from(&sock), bind_src)?;
                    }
                }

                #[cfg(any(
                    target_os = "linux",
                    target_os = "freebsd",
                    target_os = "openbsd",
                    target_os = "macos"
                ))]
                {
                    let _ = inbound_proto;
                    prepare_socket_bypass_mangle_for_addr(sock.as_raw_fd(), Some(sock_addr.ip()))
                        .await?;
                }

                #[cfg(not(any(
                    target_os = "linux",
                    target_os = "freebsd",
                    target_os = "openbsd",
                    target_os = "macos"
                )))]
                let _ = inbound_proto; // Suppress unused variable warning

                let stream = timeout(Duration::from_millis(TIMEOUT), sock.connect(sock_addr)).await??;
                let _ = stream.set_nodelay(true);
                Ok(stream)
            }
            OutboundTarget::Drop => Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Connection dropped",
            )),
            OutboundTarget::Socks5(socks5_url) => {
                let proxy_url = socks5_url.as_url();
                let socks_target = proxy_target_addr(proxy_url)?;

                // TPROXY hands us IPv4-mapped IPv6 addresses
                // (::ffff:1.2.3.4). Normalize them back to plain IPv4 so
                // the SOCKS5 request uses ATYP=1; sending "::ffff:1.2.3.4"
                // as a domain name makes servers drop the connection.
                let target = match &context.dst_addr {
                    TargetAddr::Ip(dst_sock) => {
                        let ip = match dst_sock.ip() {
                            std::net::IpAddr::V6(v6) => v6
                                .to_ipv4_mapped()
                                .map(std::net::IpAddr::V4)
                                .unwrap_or(std::net::IpAddr::V6(v6)),
                            ip => ip,
                        };
                        fast_socks5::util::target_addr::TargetAddr::Ip(
                            std::net::SocketAddr::new(ip, dst_sock.port()),
                        )
                    }
                    TargetAddr::Domain { name, port, .. } => {
                        fast_socks5::util::target_addr::TargetAddr::Domain(
                            name.as_str().to_owned(),
                            *port,
                        )
                    }
                };

                let auth = if proxy_url.username().is_empty() {
                    None
                } else {
                    Some(fast_socks5::AuthenticationMethod::Password {
                        username: proxy_url.username().to_string(),
                        password: proxy_url.password().unwrap_or("").to_string(),
                    })
                };

                // Build the TCP socket to the SOCKS5 server ourselves so we
                // can set SO_MARK before connect(). Otherwise the SYN to the
                // proxy server can be caught by our own REDIRECT/TPROXY rules
                // in the OUTPUT chain and loop back into rfor.
                let connect_and_handshake = async {
                    let socks_sock_addr =
                        resolve_proxy_target_addr(socks_target, disable_ipv6).await?;
                    let use_ipv4 = if cfg!(any(
                        target_os = "freebsd",
                        target_os = "openbsd",
                        target_os = "macos"
                    )) {
                        socks_sock_addr.is_ipv4()
                    } else {
                        disable_ipv6
                    };
                    let sock = if use_ipv4 {
                        TcpSocket::new_v4()?
                    } else {
                        TcpSocket::new_v6()?
                    };
                    #[cfg(any(
                        target_os = "linux",
                        target_os = "freebsd",
                        target_os = "openbsd",
                        target_os = "macos"
                    ))]
                    prepare_socket_bypass_mangle_for_addr(
                        sock.as_raw_fd(),
                        Some(socks_sock_addr.ip()),
                    )
                    .await?;
                    let stream = sock.connect(socks_sock_addr).await?;
                    let _ = stream.set_nodelay(true);

                    let mut socks = socks_client::Socks5Stream::use_stream(
                        stream,
                        auth,
                        socks_client::Config::default(),
                    )
                    .await
                    .map_err(to_io_err)?;
                    socks
                        .request(fast_socks5::Socks5Command::TCPConnect, target)
                        .await
                        .map_err(to_io_err)?;
                    Ok::<_, std::io::Error>(socks)
                };
                let socks = timeout(Duration::from_millis(TIMEOUT), connect_and_handshake).await??;
                let stream = socks.get_socket();
                let _ = stream.set_nodelay(true);
                Ok(stream)
            }
        }
    }

    pub async fn get_tcp_sock(&self, context: &RouteContext) -> tokio::io::Result<TcpStream> {
        let (outbound, duration) = self.resolve_tcp_outbound(context)?;
        let (debug, disable_ipv6) = {
            let s = get_settings().read().await;
            (s.debug, s.disable_ipv6)
        };
        Self::connect_tcp_outbound(outbound, context, debug, disable_ipv6, duration).await
    }

    /// Synchronously match `context` and extract the winning UDP `ResolvedOutbound` so callers
    /// can drop the `SETTINGS` read lock before performing async DNS/connect/handshake.
    pub fn resolve_dgram_outbound(
        &self,
        context: &RouteContext,
    ) -> tokio::io::Result<(ResolvedOutbound, Duration)> {
        let start = Instant::now();
        let outbound_id = self.match_route(context)?;
        let outbound = self.get(outbound_id)?.resolved();
        Ok((outbound, start.elapsed()))
    }

    /// Connect a previously resolved UDP outbound without holding an outer `SETTINGS` read lock.
    ///
    /// When `allow_connect` is `true` (non-fullcone single-destination TPROXY/NE sessions),
    /// a `DIRECT` UDP socket with a resolved target address is `connect(2)`ed once at setup
    /// time so the kernel caches the route instead of performing a route lookup on every packet.
    pub async fn connect_dgram_outbound(
        outbound: ResolvedOutbound,
        context: &RouteContext,
        debug_timing: bool,
        disable_ipv6: bool,
        allow_connect: bool,
        route_duration: Duration,
    ) -> tokio::io::Result<ProxyDgram> {
        info!(
            "{} -> Outbound({}){}",
            context,
            outbound.name,
            if debug_timing {
                format!(", time: {}us", route_duration.as_micros())
            } else {
                "".to_owned()
            },
        );

        match outbound.target() {
            OutboundTarget::Direct => {
                let use_ipv4 = target_uses_ipv4(&context.dst_addr, disable_ipv6);
                let raw_sock = socket2::Socket::new(
                    if use_ipv4 {
                        socket2::Domain::IPV4
                    } else {
                        socket2::Domain::IPV6
                    },
                    socket2::Type::DGRAM,
                    None,
                )?;

                raw_sock.set_nonblocking(true)?;

                let inbound_proto = context.inbound_proto.as_ref().ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "inbound_proto is None")
                })?;

                let target_sockaddr = match &context.dst_addr {
                    TargetAddr::Ip(addr) => Some(*addr),
                    TargetAddr::Domain {
                        resolved: Some(addr),
                        ..
                    } => Some(*addr),
                    TargetAddr::Domain { resolved: None, .. } => None,
                };
                let target_ip = target_sockaddr.map(|addr| addr.ip());
                let mut connected_peer: Option<SocketAddr> = None;

                #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd"))]
                if let InboundProtocol::TPROXY = inbound_proto {
                    if let Some(bind_src) = udp_bind_range_src(
                        outbound.bind_range.as_ref(),
                        context.src_addr,
                        target_ip,
                        use_ipv4,
                    ) {
                        // Always bind port 0 for UDP source preservation so a single client
                        // socket sending to multiple destinations never collides on EADDRINUSE
                        // (and on OpenBSD PF divert-to doesn't collide with divert-reply 5-tuple).
                        // Omit SO_REUSEADDR on BSD when port == 0 so in_pcbbind keeps
                        // INPLOOKUP_WILDCARD active.
                        if cfg!(target_os = "linux") || bind_src.port() != 0 {
                            raw_sock.set_reuse_address(true)?;
                        }
                        crate::tproxy::tproxy_bind_src(SockRef::from(&raw_sock), bind_src)?;

                        // OpenBSD's divert-reply delivery only reaches a connected UDP socket.
                        // Keep the upstream socket connected for the lifetime of this
                        // (source, target) session when source preservation is on.
                        #[cfg(target_os = "openbsd")]
                        if let Some(addr) = target_sockaddr {
                            let native = crate::tproxy::native_sockaddr(addr);
                            raw_sock.connect(&socket2::SockAddr::from(native))?;
                            connected_peer = Some(native);
                        }
                    }
                }

                #[cfg(any(
                    target_os = "linux",
                    target_os = "freebsd",
                    target_os = "openbsd",
                    target_os = "macos"
                ))]
                {
                    let _ = inbound_proto;
                    prepare_socket_bypass_mangle_for_addr(raw_sock.as_raw_fd(), target_ip).await?;
                }

                #[cfg(not(any(
                    target_os = "linux",
                    target_os = "freebsd",
                    target_os = "openbsd",
                    target_os = "macos"
                )))]
                {
                    let _ = (inbound_proto, target_ip); // Suppress unused variable warning
                }

                // Connect single-target non-fullcone direct UDP sockets AFTER setting
                // SO_MARK / SO_USER_COOKIE so the kernel caches the outbound route and
                // skips per-packet route lookups (~2x lower kernel TX CPU).
                if allow_connect && connected_peer.is_none() {
                    if let Some(raw_dst) = target_sockaddr {
                        let wire_dst = if use_ipv4 {
                            native_socket_addr(raw_dst)
                        } else if cfg!(any(
                            target_os = "freebsd",
                            target_os = "openbsd",
                            target_os = "macos"
                        )) {
                            native_socket_addr(raw_dst)
                        } else {
                            raw_dst.to_ipv6_sockaddr()
                        };
                        if wire_dst.is_ipv4() == use_ipv4
                            && raw_sock.connect(&socket2::SockAddr::from(wire_dst)).is_ok()
                        {
                            connected_peer = Some(wire_dst);
                        }
                    }
                }

                let std_sock: std::net::UdpSocket = raw_sock.into();
                crate::utils::tune_udp_socket_buffers(
                    &socket2::SockRef::from(&std_sock),
                    crate::utils::UDP_SESSION_SOCKBUF_BYTES,
                );
                let sock = UdpSocket::from_std(std_sock)?;
                Ok(ProxyDgram::Direct(DirectUdpDgram {
                    sock,
                    disable_ipv6,
                    connected_peer,
                    disconnected: std::sync::atomic::AtomicBool::new(false),
                }))
            }
            OutboundTarget::Drop => Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Connection dropped",
            )),
            OutboundTarget::Socks5(socks5_url) => {
                let proxy_url = socks5_url.as_url();
                if is_socks5_udp_marked_unsupported(proxy_url.as_str()) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "SOCKS5 upstream does not support UDP ASSOCIATE",
                    ));
                }
                let socks_addr = native_socket_addr(
                    resolve_proxy_target_addr(proxy_target_addr(proxy_url)?, disable_ipv6).await?,
                );
                let (tcp_sock, socks_udp_bind) = if socks_addr.is_ipv4() {
                    (TcpSocket::new_v4()?, "0.0.0.0:0")
                } else {
                    (TcpSocket::new_v6()?, "[::]:0")
                };
                #[cfg(any(
                    target_os = "linux",
                    target_os = "freebsd",
                    target_os = "openbsd",
                    target_os = "macos"
                ))]
                prepare_socket_bypass_mangle_for_addr(
                    tcp_sock.as_raw_fd(),
                    Some(socks_addr.ip()),
                )
                .await?;
                let backing_socket = timeout(
                    Duration::from_millis(TIMEOUT),
                    tcp_sock.connect(socks_addr),
                )
                .await??;

                let out_udp = UdpSocket::bind(socks_udp_bind).await?;
                crate::utils::tune_udp_socket_buffers(
                    &socket2::SockRef::from(&out_udp),
                    crate::utils::UDP_SESSION_SOCKBUF_BYTES,
                );
                #[cfg(any(
                    target_os = "linux",
                    target_os = "freebsd",
                    target_os = "openbsd",
                    target_os = "macos"
                ))]
                prepare_socket_bypass_mangle_for_addr(
                    out_udp.as_raw_fd(),
                    Some(socks_addr.ip()),
                )
                .await?;

                let sock = if proxy_url.username().is_empty() {
                    let fut = socks_client::Socks5Datagram::use_socket(backing_socket, out_udp);
                    timeout(Duration::from_millis(TIMEOUT), fut)
                        .await?
                        .map_err(|e| map_socks5_udp_error(proxy_url.as_str(), e))?
                } else {
                    let fut = socks_client::Socks5Datagram::use_socket_with_password(
                        backing_socket,
                        out_udp,
                        proxy_url.username(),
                        proxy_url.password().unwrap_or(""),
                    );
                    timeout(Duration::from_millis(TIMEOUT), fut)
                        .await?
                        .map_err(|e| map_socks5_udp_error(proxy_url.as_str(), e))?
                };
                Ok(ProxyDgram::Socks5(Socks5UdpDgram { inner: sock }))
            }
        }
    }
}

fn parse_ip_literal(host: &str) -> Option<std::net::IpAddr> {
    let stripped = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    stripped.parse::<std::net::IpAddr>().ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProxyTargetAddr {
    Ip(SocketAddr),
    Host(String, u16),
}

fn proxy_target_addr(proxy_url: &Url) -> tokio::io::Result<ProxyTargetAddr> {
    let port = proxy_url.port_or_known_default().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing proxy port")
    })?;
    match proxy_url.host() {
        Some(url::Host::Ipv4(v4)) => Ok(ProxyTargetAddr::Ip(SocketAddr::new(
            std::net::IpAddr::V4(v4),
            port,
        ))),
        Some(url::Host::Ipv6(v6)) => Ok(ProxyTargetAddr::Ip(SocketAddr::new(
            std::net::IpAddr::V6(v6),
            port,
        ))),
        Some(url::Host::Domain(domain)) => match parse_ip_literal(domain) {
            Some(ip) => Ok(ProxyTargetAddr::Ip(SocketAddr::new(ip, port))),
            None => Ok(ProxyTargetAddr::Host(domain.to_owned(), port)),
        },
        None => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "missing proxy host",
        )),
    }
}

async fn resolve_proxy_target_addr(
    target: ProxyTargetAddr,
    disable_ipv6: bool,
) -> tokio::io::Result<SocketAddr> {
    let raw = match target {
        ProxyTargetAddr::Ip(addr) => addr,
        ProxyTargetAddr::Host(host, port) => resolve_host_port(&host, port, disable_ipv6).await?,
    };
    if cfg!(any(
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "macos"
    )) || disable_ipv6
    {
        Ok(native_socket_addr(raw))
    } else {
        Ok(raw.to_ipv6_sockaddr())
    }
}

async fn resolve_host_port(
    host: &str,
    port: u16,
    disable_ipv6: bool,
) -> tokio::io::Result<SocketAddr> {
    if let Some(ip) = parse_ip_literal(host) {
        return Ok(SocketAddr::new(ip, port));
    }
    tokio::net::lookup_host((host, port))
        .await?
        .find(|addr| !disable_ipv6 || addr.is_ipv4())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("DNS lookup returned no matching results for {}:{}", host, port),
            )
        })
}

async fn resolve_target_addr_with_v6(
    target: &TargetAddr,
    disable_ipv6: bool,
) -> tokio::io::Result<SocketAddr> {
    let raw = match target {
        TargetAddr::Ip(addr) => *addr,
        TargetAddr::Domain {
            name,
            port,
            resolved,
        } => match resolved {
            Some(sock) => *sock,
            None => resolve_host_port(name.as_str(), *port, disable_ipv6).await?,
        },
    };

    if cfg!(any(
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "macos"
    )) || disable_ipv6
    {
        Ok(native_socket_addr(raw))
    } else {
        Ok(raw.to_ipv6_sockaddr())
    }
}

#[cfg_attr(
    not(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd")),
    allow(dead_code)
)]
fn udp_bind_range_src(
    bind_range: Option<&IpRange<Ipv6Net>>,
    src_addr: std::net::SocketAddr,
    target_ip: Option<std::net::IpAddr>,
    use_ipv4: bool,
) -> Option<std::net::SocketAddr> {
    let bind_range = bind_range?;
    let src_is_v4 = sockaddr_is_ipv4(&src_addr);
    // Socket family compatibility: AF_INET sockets only bind IPv4 sources, and
    // BSD IPv6-only sockets (IPV6_V6ONLY=1) cannot bind IPv4-mapped sources.
    if use_ipv4 && !src_is_v4 {
        return None;
    }
    if cfg!(any(target_os = "freebsd", target_os = "openbsd")) && !use_ipv4 && src_is_v4 {
        return None;
    }
    if let Some(dst_ip) = target_ip {
        let dst_is_v4 = match dst_ip {
            std::net::IpAddr::V4(_) => true,
            std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some(),
        };
        if src_is_v4 != dst_is_v4 {
            return None;
        }
    }
    let ipv6_net = src_addr.ip().to_ipv6_net().ok()?;
    if !bind_range.contains(&ipv6_net) {
        return None;
    }
    let zero_port = std::net::SocketAddr::new(src_addr.ip(), 0);
    if use_ipv4 {
        Some(native_socket_addr(zero_port))
    } else {
        Some(zero_port.to_ipv6_sockaddr())
    }
}

#[cfg_attr(
    not(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd")),
    allow(dead_code)
)]
fn tcp_bind_range_src(
    bind_range: Option<&IpRange<Ipv6Net>>,
    src_addr: std::net::SocketAddr,
    dst_sock_addr: std::net::SocketAddr,
) -> Option<std::net::SocketAddr> {
    let bind_range = bind_range?;
    // Source preservation is only valid when client and resolved target share
    // the same IP family (accounting for IPv4-mapped IPv6).
    if sockaddr_is_ipv4(&src_addr) != sockaddr_is_ipv4(&dst_sock_addr) {
        return None;
    }
    let ipv6_net = src_addr.ip().to_ipv6_net().ok()?;
    if !bind_range.contains(&ipv6_net) {
        return None;
    }
    // Preserve only the client's source IP and let the kernel pick a fresh
    // ephemeral source port (0). Reusing the client's original TCP source port
    // collides with the inbound TPROXY / PF divert-to 5-tuple state and TIME_WAIT.
    let zero_port = std::net::SocketAddr::new(src_addr.ip(), 0);
    if dst_sock_addr.is_ipv4() {
        Some(native_socket_addr(zero_port))
    } else {
        Some(zero_port.to_ipv6_sockaddr())
    }
}

fn native_socket_addr(address: std::net::SocketAddr) -> std::net::SocketAddr {
    if let std::net::SocketAddr::V6(v6) = address {
        if let Some(v4) = v6.ip().to_ipv4_mapped() {
            return std::net::SocketAddr::V4(std::net::SocketAddrV4::new(v4, v6.port()));
        }
    }
    address
}

fn sockaddr_is_ipv4(address: &std::net::SocketAddr) -> bool {
    match address {
        std::net::SocketAddr::V4(_) => true,
        std::net::SocketAddr::V6(v6) => v6.ip().to_ipv4_mapped().is_some(),
    }
}

fn target_uses_ipv4(target: &TargetAddr, disable_ipv6: bool) -> bool {
    if cfg!(any(target_os = "freebsd", target_os = "openbsd", target_os = "macos")) {
        match target {
            TargetAddr::Ip(address) => sockaddr_is_ipv4(address),
            TargetAddr::Domain {
                resolved: Some(address),
                ..
            } => sockaddr_is_ipv4(address),
            TargetAddr::Domain { resolved: None, .. } => disable_ipv6,
        }
    } else {
        disable_ipv6
    }
}

#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd"))]
pub async fn prepare_socket_bypass_mangle(sockfd: i32) -> tokio::io::Result<()> {
    prepare_socket_bypass_mangle_for_addr(sockfd, None).await
}

pub async fn prepare_socket_bypass_mangle_for_addr(
    sockfd: i32,
    dst_ip: Option<std::net::IpAddr>,
) -> tokio::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = dst_ip;
        use std::os::fd::BorrowedFd;
        match &get_settings().read().await.intercept_mode {
            crate::settings::InterceptMode::TPROXY { direct_mark, .. }
            | crate::settings::InterceptMode::REDIRECT { direct_mark, .. } => {
                // Avoid local traffic looping
                // SAFETY: sockfd is a valid file descriptor for the duration of this call
                let fd = unsafe { BorrowedFd::borrow_raw(sockfd) };
                nix::sys::socket::setsockopt(&fd, nix::sys::socket::sockopt::Mark, &direct_mark)?;
            }
            crate::settings::InterceptMode::IPFW { .. }
            | crate::settings::InterceptMode::PF { .. }
            | crate::settings::InterceptMode::NE { .. }
            | crate::settings::InterceptMode::MANUAL => {}
        }
    }

    #[cfg(target_os = "freebsd")]
    {
        let _ = dst_ip;
        match &get_settings().read().await.intercept_mode {
            crate::settings::InterceptMode::TPROXY { .. }
            | crate::settings::InterceptMode::REDIRECT { .. }
            | crate::settings::InterceptMode::IPFW { .. }
            | crate::settings::InterceptMode::PF { .. }
            | crate::settings::InterceptMode::NE { .. } => {
                // The FreeBSD ``not sockarg`` output rule keeps rfor's own
                // connections out of the local-traffic interception path.
                let cookie = RFOR_SOCKET_COOKIE;
                let ret = unsafe {
                    nix::libc::setsockopt(
                        sockfd,
                        nix::libc::SOL_SOCKET,
                        nix::libc::SO_USER_COOKIE,
                        &cookie as *const _ as *const nix::libc::c_void,
                        std::mem::size_of_val(&cookie) as nix::libc::socklen_t,
                    )
                };
                if ret != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            crate::settings::InterceptMode::MANUAL => {}
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    {
        let _ = (sockfd, dst_ip); // Suppress unused variable warning
    }

    Ok(())
}

/// Maximum RFC 1928 Section 7 SOCKS5 UDP header size:
/// RSV(2) + FRAG(1) + ATYP(1) + LEN(1) + DOMAIN(255) + PORT(2).
pub(crate) const MAX_SOCKS5_UDP_HEADER_LEN: usize = 4 + 1 + 255 + 2;

/// Encode a borrowed RFC 1928 Section 7 SOCKS5 UDP header into a stack buffer with zero heap allocation.
pub(crate) fn encode_socks5_udp_header_ref(
    target: TargetAddrRef<'_>,
    out: &mut [u8; MAX_SOCKS5_UDP_HEADER_LEN],
) -> std::io::Result<usize> {
    out[0] = 0; // RSV
    out[1] = 0; // RSV
    out[2] = 0; // FRAG
    match target {
        TargetAddrRef::Ip(addr) => match native_socket_addr(addr) {
            SocketAddr::V4(v4) => {
                out[3] = 0x01; // ATYP = IPv4
                out[4..8].copy_from_slice(&v4.ip().octets());
                out[8..10].copy_from_slice(&v4.port().to_be_bytes());
                Ok(10)
            }
            SocketAddr::V6(v6) => {
                out[3] = 0x04; // ATYP = IPv6
                out[4..20].copy_from_slice(&v6.ip().octets());
                out[20..22].copy_from_slice(&v6.port().to_be_bytes());
                Ok(22)
            }
        },
        TargetAddrRef::Domain { name, port } => {
            let bytes = name.as_bytes();
            if bytes.is_empty() || bytes.len() > u8::MAX as usize {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid SOCKS5 UDP domain length: {}", bytes.len()),
                ));
            }
            out[3] = 0x03; // ATYP = DOMAINNAME
            out[4] = bytes.len() as u8;
            let end = 5 + bytes.len();
            out[5..end].copy_from_slice(bytes);
            out[end..end + 2].copy_from_slice(&port.to_be_bytes());
            Ok(end + 2)
        }
    }
}

/// Encode an RFC 1928 Section 7 SOCKS5 UDP header into a stack buffer with zero heap allocation.
pub(crate) fn encode_socks5_udp_header(
    target: &TargetAddr,
    out: &mut [u8; MAX_SOCKS5_UDP_HEADER_LEN],
) -> std::io::Result<usize> {
    let target_ref = match target {
        TargetAddr::Ip(addr) => TargetAddrRef::Ip(*addr),
        TargetAddr::Domain { name, port, .. } => TargetAddrRef::Domain {
            name: name.as_str(),
            port: *port,
        },
    };
    encode_socks5_udp_header_ref(target_ref, out)
}

/// Synchronously parse an RFC 1928 Section 7 SOCKS5 UDP datagram header in-place.
/// Returns `(frag, target_addr, header_len)` so the payload is `&packet[header_len..]`.
pub(crate) fn parse_socks5_udp_packet(
    packet: &[u8],
) -> std::io::Result<(u8, TargetAddr, usize)> {
    let (frag, target_ref, hdr_len, _) = parse_socks5_udp_packet_ref(packet)?;
    let target = match target_ref {
        TargetAddrRef::Ip(addr) => TargetAddr::Ip(addr),
        TargetAddrRef::Domain { name, port } => {
            let domain = DomainName::try_from(name).map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid SOCKS5 target domain '{name}': {e}"),
                )
            })?;
            TargetAddr::Domain {
                name: domain,
                port,
                resolved: None,
            }
        }
    };
    Ok((frag, target, hdr_len))
}

/// Borrowed view of a parsed SOCKS5 UDP target address (zero heap allocation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TargetAddrRef<'a> {
    Ip(SocketAddr),
    Domain { name: &'a str, port: u16 },
}

/// Synchronously parse an RFC 1928 Section 7 SOCKS5 UDP datagram header without
/// heap-allocating domain strings. Returns `(frag, target_ref, header_len, is_v4_mapped_v6)`.
pub(crate) fn parse_socks5_udp_packet_ref(
    packet: &[u8],
) -> std::io::Result<(u8, TargetAddrRef<'_>, usize, bool)> {
    if packet.len() < 4 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "truncated SOCKS5 UDP header",
        ));
    }
    if packet[0] != 0 || packet[1] != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "non-zero SOCKS5 UDP RSV field",
        ));
    }
    let frag = packet[2];
    let atyp = packet[3];
    match atyp {
        0x01 => {
            if packet.len() < 10 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "truncated SOCKS5 IPv4 UDP header",
                ));
            }
            let ip = std::net::Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]);
            let port = u16::from_be_bytes([packet[8], packet[9]]);
            Ok((
                frag,
                TargetAddrRef::Ip(SocketAddr::V4(std::net::SocketAddrV4::new(ip, port))),
                10,
                false,
            ))
        }
        0x04 => {
            if packet.len() < 22 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "truncated SOCKS5 IPv6 UDP header",
                ));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[4..20]);
            let v6 = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([packet[20], packet[21]]);
            let is_v4_mapped = v6.to_ipv4_mapped().is_some();
            Ok((
                frag,
                TargetAddrRef::Ip(SocketAddr::V6(std::net::SocketAddrV6::new(v6, port, 0, 0))),
                22,
                is_v4_mapped,
            ))
        }
        0x03 => {
            if packet.len() < 5 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "truncated SOCKS5 domain UDP header",
                ));
            }
            let dlen = packet[4] as usize;
            let hdr_len = 5 + dlen + 2;
            if packet.len() < hdr_len {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "truncated SOCKS5 domain UDP header",
                ));
            }
            let host = std::str::from_utf8(&packet[5..5 + dlen]).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid UTF-8 in SOCKS5 UDP domain",
                )
            })?;
            let port = u16::from_be_bytes([packet[5 + dlen], packet[6 + dlen]]);
            if let Some(ip) = parse_ip_literal(host) {
                Ok((frag, TargetAddrRef::Ip(SocketAddr::new(ip, port)), hdr_len, false))
            } else {
                if !crate::utils::is_valid_domain(host) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid SOCKS5 target domain '{host}'"),
                    ));
                }
                Ok((
                    frag,
                    TargetAddrRef::Domain { name: host, port },
                    hdr_len,
                    false,
                ))
            }
        }
        other => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unsupported SOCKS5 UDP ATYP {other:#x}"),
        )),
    }
}

/// Send a slice on a connected `UdpSocket`, using the non-blocking `try_send` fast path
/// first to avoid unnecessary Tokio coop budget consumption before falling back to `.await`.
#[inline]
pub(crate) async fn fast_udp_send(sock: &UdpSocket, data: &[u8]) -> tokio::io::Result<usize> {
    match sock.try_send(data) {
        Ok(n) => Ok(n),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => sock.send(data).await,
        Err(e) => Err(e),
    }
}

/// Send `[header, payload]` as a single contiguous datagram on a connected `UdpSocket`
/// via `send(2)`. Uses an uninitialized stack buffer for standard & jumbo UDP/QUIC
/// payloads (<= 9216 bytes, matching macOS `net.inet.udp.maxdgram` and 9000B jumbo MTU)
/// to avoid both heap allocation and `sendmsg(2)` scatter-gather overhead.
pub(crate) async fn send_udp_with_header(
    sock: &UdpSocket,
    header: &[u8],
    payload: &[u8],
) -> tokio::io::Result<usize> {
    const STACK_PAYLOAD_MAX: usize = 9216;
    const STACK_BUF_LEN: usize = MAX_SOCKS5_UDP_HEADER_LEN + STACK_PAYLOAD_MAX;

    let total_len = header.len() + payload.len();
    if total_len <= STACK_BUF_LEN {
        // SAFETY: We initialize `buf[..total_len]` via `copy_nonoverlapping` before
        // forming the `&[u8]` slice passed to `sock.send`.
        let mut buf = std::mem::MaybeUninit::<[u8; STACK_BUF_LEN]>::uninit();
        let slice = unsafe {
            let ptr = buf.as_mut_ptr() as *mut u8;
            std::ptr::copy_nonoverlapping(header.as_ptr(), ptr, header.len());
            std::ptr::copy_nonoverlapping(payload.as_ptr(), ptr.add(header.len()), payload.len());
            std::slice::from_raw_parts(ptr, total_len)
        };
        let sent = fast_udp_send(sock, slice).await?;
        Ok(sent.saturating_sub(header.len()))
    } else {
        let mut buf = Vec::with_capacity(total_len);
        buf.extend_from_slice(header);
        buf.extend_from_slice(payload);
        let sent = fast_udp_send(sock, &buf).await?;
        Ok(sent.saturating_sub(header.len()))
    }
}

/// Statically-dispatched outbound UDP datagram transport (no `async_trait` future boxing).
pub enum ProxyDgram {
    Direct(DirectUdpDgram),
    Socks5(Socks5UdpDgram),
}

impl ProxyDgram {
    #[inline]
    pub(crate) fn is_socks5(&self) -> bool {
        matches!(self, ProxyDgram::Socks5(_))
    }

    /// Receive a datagram into `buf`, returning the payload byte range inside `buf`
    /// (empty range indicates EOF) and its remote `TargetAddr`.
    pub async fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> tokio::io::Result<(std::ops::Range<usize>, TargetAddr)> {
        match self {
            ProxyDgram::Direct(d) => d.recv_from(buf).await,
            ProxyDgram::Socks5(s) => s.recv_from(buf).await,
        }
    }

    pub async fn send_to(&self, buf: &[u8], target: &TargetAddr) -> tokio::io::Result<usize> {
        match self {
            ProxyDgram::Direct(d) => d.send_to(buf, target).await,
            ProxyDgram::Socks5(s) => s.send_to(buf, target).await,
        }
    }

    /// Send using a borrowed `TargetAddrRef` (zero heap allocation for `ATYP=DOMAIN`).
    pub(crate) async fn send_to_ref(
        &self,
        buf: &[u8],
        target: TargetAddrRef<'_>,
    ) -> tokio::io::Result<usize> {
        match self {
            ProxyDgram::Direct(d) => d.send_to_ref(buf, target).await,
            ProxyDgram::Socks5(s) => s.send_to_ref(buf, target).await,
        }
    }

    /// Forward an already-framed, validated RFC 1928 SOCKS5 UDP packet directly
    /// to an upstream SOCKS5 relay with zero re-encoding and zero payload copy.
    pub(crate) async fn send_raw_socks5(&self, raw_packet: &[u8]) -> tokio::io::Result<usize> {
        match self {
            ProxyDgram::Socks5(s) => fast_udp_send(s.inner.get_ref(), raw_packet).await,
            ProxyDgram::Direct(_) => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "send_raw_socks5 called on DirectUdpDgram",
            )),
        }
    }
}

/// Direct UDP outbound wrapper capturing `disable_ipv6` at creation time so
/// the per-packet `send_to` hot path never acquires the global `SETTINGS` lock.
pub struct DirectUdpDgram {
    sock: UdpSocket,
    disable_ipv6: bool,
    connected_peer: Option<SocketAddr>,
    disconnected: std::sync::atomic::AtomicBool,
}

impl DirectUdpDgram {
    #[inline]
    fn resolve_sync(&self, target: &TargetAddr) -> Option<SocketAddr> {
        let raw = match target {
            TargetAddr::Ip(addr) => *addr,
            TargetAddr::Domain {
                resolved: Some(sock),
                ..
            } => *sock,
            TargetAddr::Domain { resolved: None, .. } => return None,
        };
        if cfg!(any(
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "macos"
        )) || self.disable_ipv6
        {
            Some(native_socket_addr(raw))
        } else {
            Some(raw.to_ipv6_sockaddr())
        }
    }

    /// Dissolve a `connect(2)`ed UDP socket association once if a multi-target
    /// SOCKS5 UDP associate sends to a second destination address.
    fn dissolve_connection(&self) {
        use std::sync::atomic::Ordering;
        if !self.disconnected.swap(true, Ordering::AcqRel) {
            #[cfg(unix)]
            unsafe {
                let mut sa: nix::libc::sockaddr = std::mem::zeroed();
                sa.sa_family = nix::libc::AF_UNSPEC as _;
                // BSD/macOS may return EAFNOSUPPORT after dissolving the association.
                let _ = nix::libc::connect(
                    self.sock.as_raw_fd(),
                    &sa as *const nix::libc::sockaddr,
                    std::mem::size_of::<nix::libc::sockaddr>() as nix::libc::socklen_t,
                );
            }
        }
    }

    #[inline]
    async fn send_to_sockaddr(&self, buf: &[u8], sock: SocketAddr) -> tokio::io::Result<usize> {
        use std::sync::atomic::Ordering;
        if let Some(peer) = self.connected_peer {
            if !self.disconnected.load(Ordering::Relaxed) {
                if peer == sock {
                    return fast_udp_send(&self.sock, buf).await;
                }
                self.dissolve_connection();
            }
        }
        match self.sock.try_send_to(buf, sock) {
            Ok(size) => Ok(size),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                match self.sock.send_to(buf, sock).await {
                    Ok(size) => Ok(size),
                    Err(err) if err.raw_os_error() == Some(nix::libc::EISCONN) => {
                        fast_udp_send(&self.sock, buf).await
                    }
                    Err(err) => Err(err),
                }
            }
            // OpenBSD rejects sendto(2) on a connected UDP socket. This path is
            // used when bind_range connects the upstream socket for
            // divert-reply source preservation.
            Err(err) if err.raw_os_error() == Some(nix::libc::EISCONN) => {
                fast_udp_send(&self.sock, buf).await
            }
            Err(err) => Err(err),
        }
    }

    async fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> tokio::io::Result<(std::ops::Range<usize>, TargetAddr)> {
        #[cfg(any(
            target_os = "linux",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "macos"
        ))]
        {
            use crate::tproxy::common::{recv_udp_msg, UdpRecvOutcome};
            use std::os::unix::io::AsRawFd;
            use std::sync::atomic::Ordering;
            use tokio::io::Interest;

            let eof_addr = || TargetAddr::Ip(SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0)));
            loop {
                let ready = self.sock.ready(Interest::READABLE | Interest::ERROR).await?;
                let try_interest = if ready.is_readable() || ready.is_read_closed() {
                    Interest::READABLE
                } else {
                    Interest::ERROR
                };
                match self
                    .sock
                    .try_io(try_interest, || recv_udp_msg(self.sock.as_raw_fd(), buf))
                {
                    Ok(UdpRecvOutcome::Data(size, peer)) => {
                        let connected = if !self.disconnected.load(Ordering::Relaxed) {
                            self.connected_peer
                        } else {
                            None
                        };
                        let addr = connected
                            .or(peer)
                            .or_else(|| self.sock.peer_addr().ok())
                            .unwrap_or_else(|| {
                                SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0))
                            });
                        return Ok((0..size, TargetAddr::Ip(addr)));
                    }
                    Ok(UdpRecvOutcome::ZeroAddressed) => continue,
                    Ok(UdpRecvOutcome::Eof) => return Ok((0..0, eof_addr())),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if ready.is_read_closed() {
                            return Ok((0..0, eof_addr()));
                        }
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "macos"
        )))]
        {
            let (size, addr) = self.sock.recv_from(buf).await?;
            Ok((0..size, TargetAddr::Ip(addr)))
        }
    }

    async fn send_to(&self, buf: &[u8], target: &TargetAddr) -> tokio::io::Result<usize> {
        let sock = match self.resolve_sync(target) {
            Some(s) => s,
            None => resolve_target_addr_with_v6(target, self.disable_ipv6).await?,
        };
        self.send_to_sockaddr(buf, sock).await
    }

    async fn send_to_ref(
        &self,
        buf: &[u8],
        target: TargetAddrRef<'_>,
    ) -> tokio::io::Result<usize> {
        let raw = match target {
            TargetAddrRef::Ip(addr) => addr,
            TargetAddrRef::Domain { name, port } => {
                resolve_host_port(name, port, self.disable_ipv6).await?
            }
        };
        let sock = if cfg!(any(
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "macos"
        )) || self.disable_ipv6
        {
            native_socket_addr(raw)
        } else {
            raw.to_ipv6_sockaddr()
        };
        self.send_to_sockaddr(buf, sock).await
    }
}

/// Zero-allocation SOCKS5 UDP outbound wrapper.
/// Keeps `fast_socks5::client::Socks5Datagram` alive for the TCP control association
/// while performing direct in-place `recv` and flat stack-buffer `send` on the
/// underlying connected `UdpSocket`.
pub struct Socks5UdpDgram {
    inner: fast_socks5::client::Socks5Datagram<tokio::net::TcpStream>,
}

impl Socks5UdpDgram {
    async fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> tokio::io::Result<(std::ops::Range<usize>, TargetAddr)> {
        let eof_addr = || TargetAddr::Ip(SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0)));
        let sock = self.inner.get_ref();
        loop {
            let size = sock.recv(buf).await?;
            if size == 0 {
                return Ok((0..0, eof_addr()));
            }
            let (frag, addr, hdr_len) = parse_socks5_udp_packet(&buf[..size])?;
            if frag != 0 {
                // RFC 1928 Section 7: drop fragmented datagrams without tearing down association.
                continue;
            }
            if hdr_len >= size {
                // Empty UDP payload inside valid SOCKS5 envelope; skip rather than signaling EOF.
                continue;
            }
            return Ok((hdr_len..size, addr));
        }
    }

    async fn send_to(&self, buf: &[u8], target: &TargetAddr) -> tokio::io::Result<usize> {
        let mut hdr = [0u8; MAX_SOCKS5_UDP_HEADER_LEN];
        let hdr_len = encode_socks5_udp_header(target, &mut hdr)?;
        send_udp_with_header(self.inner.get_ref(), &hdr[..hdr_len], buf).await
    }

    async fn send_to_ref(
        &self,
        buf: &[u8],
        target: TargetAddrRef<'_>,
    ) -> tokio::io::Result<usize> {
        let mut hdr = [0u8; MAX_SOCKS5_UDP_HEADER_LEN];
        let hdr_len = encode_socks5_udp_header_ref(target, &mut hdr)?;
        send_udp_with_header(self.inner.get_ref(), &hdr[..hdr_len], buf).await
    }
}

#[cfg(test)]
mod resolution_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn proxy_target_addr_avoids_domain_variant_for_ip_literals() {
        let v4_url: Url = "socks5://127.0.0.1:1080".parse().unwrap();
        match proxy_target_addr(&v4_url).unwrap() {
            ProxyTargetAddr::Ip(addr) => {
                assert_eq!(addr, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1080))
            }
            other => panic!("expected ProxyTargetAddr::Ip, got {:?}", other),
        }

        let v6_url: Url = "socks5://[::1]:1080".parse().unwrap();
        match proxy_target_addr(&v6_url).unwrap() {
            ProxyTargetAddr::Ip(addr) => {
                assert_eq!(addr, SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 1080))
            }
            other => panic!("expected ProxyTargetAddr::Ip, got {:?}", other),
        }

        let domain_url: Url = "socks5://proxy.example.com:1080".parse().unwrap();
        match proxy_target_addr(&domain_url).unwrap() {
            ProxyTargetAddr::Host(host, port) => {
                assert_eq!(host, "proxy.example.com");
                assert_eq!(port, 1080);
            }
            other => panic!("expected ProxyTargetAddr::Host, got {:?}", other),
        }

        assert_eq!(parse_ip_literal("::1"), Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert_eq!(parse_ip_literal("[::1]"), Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert_eq!(parse_ip_literal("proxy.example.com"), None);
    }

    #[test]
    fn tcp_bind_range_src_clears_client_port_and_normalizes_family() {
        let mut range = IpRange::<Ipv6Net>::new();
        range.add("::ffff:10.55.0.0/120".parse().unwrap());
        range.add("fd00:55::/64".parse().unwrap());

        // IPv4-mapped client -> native IPv4 destination socket (BSD / disable-ipv6)
        let mapped_src: SocketAddr = "[::ffff:10.55.0.2]:54321".parse().unwrap();
        let v4_dst: SocketAddr = "198.51.100.10:443".parse().unwrap();
        assert_eq!(
            tcp_bind_range_src(Some(&range), mapped_src, v4_dst),
            Some("10.55.0.2:0".parse().unwrap())
        );

        // Native IPv4 client -> IPv4-mapped IPv6 destination socket (Linux dual-stack)
        let v4_src: SocketAddr = "10.55.0.2:54321".parse().unwrap();
        let mapped_dst: SocketAddr = "[::ffff:198.51.100.10]:443".parse().unwrap();
        assert_eq!(
            tcp_bind_range_src(Some(&range), v4_src, mapped_dst),
            Some("[::ffff:10.55.0.2]:0".parse().unwrap())
        );

        // Native IPv6 client -> native IPv6 destination socket
        let v6_src: SocketAddr = "[fd00:55::2]:54321".parse().unwrap();
        let v6_dst: SocketAddr = "[2001:db8:50::1]:443".parse().unwrap();
        assert_eq!(
            tcp_bind_range_src(Some(&range), v6_src, v6_dst),
            Some("[fd00:55::2]:0".parse().unwrap())
        );

        // Cross-family mismatch (e.g. IPv4 client with AAAA-resolved domain) skips bind
        assert_eq!(tcp_bind_range_src(Some(&range), mapped_src, v6_dst), None);
        assert_eq!(tcp_bind_range_src(Some(&range), v6_src, v4_dst), None);

        // Out-of-range source IP skips bind
        let outside_src: SocketAddr = "10.99.0.2:54321".parse().unwrap();
        assert_eq!(tcp_bind_range_src(Some(&range), outside_src, v4_dst), None);

        // UDP bind_range enforces same-family check and always uses ephemeral port 0
        assert_eq!(
            udp_bind_range_src(Some(&range), mapped_src, Some(v4_dst.ip()), true),
            Some("10.55.0.2:0".parse().unwrap())
        );
        assert_eq!(
            udp_bind_range_src(Some(&range), v6_src, Some(v4_dst.ip()), true),
            None
        );
        assert_eq!(
            udp_bind_range_src(Some(&range), mapped_src, Some(v6_dst.ip()), false),
            None
        );
        assert_eq!(
            udp_bind_range_src(Some(&range), v6_src, Some(v6_dst.ip()), false),
            Some("[fd00:55::2]:0".parse().unwrap())
        );
    }
}

#[cfg(all(
    test,
    any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "macos"
    )
))]
mod udp_dgram_tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[tokio::test]
    async fn udp_proxy_dgram_returns_eof_after_shutdown_read() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(peer.local_addr().unwrap()).await.unwrap();

        let ret = unsafe { nix::libc::shutdown(sock.as_raw_fd(), nix::libc::SHUT_RD) };
        assert_eq!(
            ret,
            0,
            "shutdown(SHUT_RD) failed: {}",
            std::io::Error::last_os_error()
        );

        let dgram = ProxyDgram::Direct(DirectUdpDgram {
            sock,
            disable_ipv6: false,
            connected_peer: None,
            disconnected: std::sync::atomic::AtomicBool::new(false),
        });
        let mut buf = [0u8; 64];
        let (range, _) = tokio::time::timeout(Duration::from_millis(500), dgram.recv_from(&mut buf))
            .await
            .expect("ProxyDgram::recv_from hung after SHUT_RD")
            .expect("ProxyDgram::recv_from errored after SHUT_RD");
        assert!(range.is_empty());
    }

    #[tokio::test]
    async fn udp_proxy_dgram_skips_consecutive_empty_datagrams_and_delivers_next() {
        let recv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let recv_addr = recv_sock.local_addr().unwrap();
        let send_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // Queue three back-to-back 0-byte datagrams before the real payload; none may be treated as EOF.
        for _ in 0..3 {
            send_sock.send_to(b"", recv_addr).await.unwrap();
        }
        let follow_up = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            send_sock.send_to(b"ok", recv_addr).await.unwrap();
        });

        let dgram = ProxyDgram::Direct(DirectUdpDgram {
            sock: recv_sock,
            disable_ipv6: false,
            connected_peer: None,
            disconnected: std::sync::atomic::AtomicBool::new(false),
        });
        let mut buf = [0u8; 64];
        let (range, _) = tokio::time::timeout(Duration::from_millis(500), dgram.recv_from(&mut buf))
            .await
            .expect("ProxyDgram::recv_from timed out waiting for follow-up datagram")
            .expect("ProxyDgram::recv_from failed");
        follow_up.await.unwrap();
        assert_eq!(&buf[range], b"ok");
    }

    #[tokio::test]
    async fn connected_direct_dgram_dissolves_cleanly_for_second_destination() {
        let peer1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let p1_addr = peer1.local_addr().unwrap();
        let p2_addr = peer2.local_addr().unwrap();

        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(p1_addr).await.unwrap();

        let dgram = ProxyDgram::Direct(DirectUdpDgram {
            sock,
            disable_ipv6: true,
            connected_peer: Some(p1_addr),
            disconnected: std::sync::atomic::AtomicBool::new(false),
        });

        // First packet uses connected fast path to peer1
        dgram.send_to(b"one", &TargetAddr::Ip(p1_addr)).await.unwrap();
        let mut rx1 = [0u8; 32];
        let (n1, src1) = peer1.recv_from(&mut rx1).await.unwrap();
        assert_eq!(&rx1[..n1], b"one");
        peer1.send_to(b"r1", src1).await.unwrap();
        let mut buf = [0u8; 64];
        let (range1, from1) = dgram.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[range1], b"r1");
        assert_eq!(from1, TargetAddr::Ip(p1_addr));

        // Second packet to peer2 dissolves the UDP association and delivers to peer2
        dgram.send_to(b"two", &TargetAddr::Ip(p2_addr)).await.unwrap();
        let mut rx2 = [0u8; 32];
        let (n2, src2) = peer2.recv_from(&mut rx2).await.unwrap();
        assert_eq!(&rx2[..n2], b"two");
        peer2.send_to(b"r2", src2).await.unwrap();
        let (range2, from2) = dgram.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[range2], b"r2");
        assert_eq!(from2, TargetAddr::Ip(p2_addr));
    }

    #[test]
    fn socks5_udp_codec_round_trips_ipv4_ipv6_and_domain_and_rejects_malformed() {
        let mut hdr = [0u8; MAX_SOCKS5_UDP_HEADER_LEN];

        // IPv4-mapped IPv6 normalizes to ATYP=1 IPv4
        let mapped: SocketAddr = "[::ffff:203.0.113.5]:443".parse().unwrap();
        let len = encode_socks5_udp_header(&TargetAddr::Ip(mapped), &mut hdr).unwrap();
        assert_eq!(len, 10);
        let mut pkt = hdr[..len].to_vec();
        pkt.extend_from_slice(b"quic");
        let (frag, addr, parsed_len) = parse_socks5_udp_packet(&pkt).unwrap();
        assert_eq!(frag, 0);
        assert_eq!(parsed_len, 10);
        assert_eq!(addr, TargetAddr::Ip("203.0.113.5:443".parse().unwrap()));
        assert_eq!(&pkt[parsed_len..], b"quic");

        // Native IPv6 -> ATYP=4
        let v6: SocketAddr = "[2001:db8::1]:8443".parse().unwrap();
        let len = encode_socks5_udp_header(&TargetAddr::Ip(v6), &mut hdr).unwrap();
        assert_eq!(len, 22);
        let (frag, addr, parsed_len) = parse_socks5_udp_packet(&hdr[..len]).unwrap();
        assert_eq!(frag, 0);
        assert_eq!(parsed_len, 22);
        assert_eq!(addr, TargetAddr::Ip(v6));

        // Domain -> ATYP=3
        let dom = TargetAddr::Domain {
            name: DomainName::try_from("quic.example.test").unwrap(),
            port: 443,
            resolved: None,
        };
        let len = encode_socks5_udp_header(&dom, &mut hdr).unwrap();
        assert_eq!(len, 7 + "quic.example.test".len());
        let (frag, addr, parsed_len) = parse_socks5_udp_packet(&hdr[..len]).unwrap();
        assert_eq!(frag, 0);
        assert_eq!(parsed_len, len);
        assert_eq!(addr, dom);

        // Non-zero RSV and truncated packets rejected
        assert!(parse_socks5_udp_packet(&[0, 1, 0, 1, 1, 2, 3, 4, 0, 53]).is_err());
        assert!(parse_socks5_udp_packet(&[0, 0, 0, 1, 1, 2, 3]).is_err());
        assert!(parse_socks5_udp_packet(&[0, 0, 0, 9, 1, 2, 3, 4]).is_err());
    }
}
