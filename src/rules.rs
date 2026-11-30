use fqdn::FQDN;
use fqdn_trie::FqdnTrieMap;
use ipnet::Ipv6Net;
use iprange::IpRange;
#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd"))]
use socket2::SockRef;
use tokio::net::UdpSocket;
use tokio::time::Instant;

use std::fmt::Display;
use std::net::{Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::time::Duration;
use tokio::{
    net::{TcpSocket, TcpStream},
    time::timeout,
};
use url::Url;

use tracing::info;

use crate::get_settings;
#[cfg_attr(
    not(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd")),
    allow(unused_imports)
)]
use crate::utils::ToV6Net;
use crate::utils::{to_io_err, ToV6SockAddr};

use fast_socks5::client as socks_client;

pub const TIMEOUT: u64 = 3000;
#[cfg(target_os = "freebsd")]
const RFOR_SOCKET_COOKIE: u32 = 0x5246_4f52;

#[derive(Debug, Clone)]
pub struct Outbound {
    pub name: String,
    pub url: Option<Url>,
    pub bind_range: Option<IpRange<Ipv6Net>>,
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
    default_outbound: Option<u8>,
    pub rules: Vec<Condition>,
    pub outbounds: Vec<Outbound>,
    pub ip_db: Option<maxminddb::Reader<Vec<u8>>>,
}

#[derive(Debug, Clone)]
pub enum TargetAddr {
    /// Connect to an IP address.
    Ip(SocketAddr),
    /// Connect to a fully qualified domain name.
    ///
    /// The domain name will be passed along to the proxy server and DNS lookup
    /// will happen there.
    Domain(String, u16, Option<SocketAddr>),
}

impl Display for TargetAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TargetAddr::Ip(ip) => write!(f, "{}", ip),
            TargetAddr::Domain(domain, port, osock) => match osock {
                // Show the original destination in parentheses: the domain is
                // only used for routing, the traffic goes to this address.
                Some(sock) => write!(f, "{}:{} ({})", domain, port, sock),
                None => write!(f, "{}:{}", domain, port),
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
            rules: Vec::new(),
            outbounds: Vec::new(),
            ip_db: None,
        }
    }

    pub fn set_default_route(&mut self, index: u8) {
        self.default_outbound = Some(index);
    }

    pub fn get_outbound_by_name(&self, name: &str) -> Option<&Outbound> {
        for outbound in &self.outbounds {
            if outbound.name == name {
                return Some(outbound);
            }
        }
        return None;
    }

    pub fn get_outbound_index_by_name(&self, name: &str) -> Option<u8> {
        for (index, outbound) in self.outbounds.iter().enumerate() {
            if outbound.name == name {
                return Some(index as u8);
            }
        }
        return None;
    }

    pub fn add_empty_rule<S: ToString>(
        &mut self,
        name: S,
        url: Option<Url>,
        bind_range: Option<IpRange<Ipv6Net>>,
    ) {
        self.outbounds.push(Outbound {
            name: name.to_string(),
            url,
            bind_range,
        });

        self.rules.push(Condition::default());
    }

    fn match_route(&self, context: &RouteContext) -> tokio::io::Result<u8> {
        let mut best_domain_match: Option<(usize, usize)> = None; // (index, score)
        let mut best_ip_match: Option<(usize, u8)> = None; // (index, score)

        for (index, cond) in self.rules.iter().enumerate() {
            // Check Domain matches
            if let TargetAddr::Domain(domain, _, _) = &context.dst_addr {
                if let Some(score) = cond.match_domain(domain) {
                    if best_domain_match.map_or(true, |(_, best_score)| score > best_score) {
                        best_domain_match = Some((index, score));
                    }
                    // If we matched domain in this rule, this rule is a candidate.
                    // But we iterate all rules to find the BEST domain match.
                    continue; 
                }
            }

            // Check IP matches (only if no domain match in this rule, or target is IP)
            // Note: If TargetAddr::Domain, we also check resolved IP (dst_sock).
            let dst_sock = match &context.dst_addr {
                TargetAddr::Ip(sock) => Some(sock),
                TargetAddr::Domain(_, _, sock) => sock.as_ref(),
            };

            if let Some(sock) = dst_sock {
                if let Some(score) = cond.match_sockaddr(sock, self.ip_db.as_ref()) {
                    if best_ip_match.map_or(true, |(_, best_score)| score > best_score) {
                        best_ip_match = Some((index, score));
                    }
                }
            }
        }

        if let Some((index, _)) = best_domain_match {
            return Ok(index as u8);
        }

        if let Some((index, _)) = best_ip_match {
            return Ok(index as u8);
        }

        self.default_outbound.ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "no default route configured")
        })
    }

    pub async fn get_tcp_sock(&self, context: &RouteContext) -> tokio::io::Result<TcpStream> {
        let start = Instant::now();
        let outbound_index = self.match_route(context)?;
        let outbound = &self.outbounds[outbound_index as usize];
        let duration = start.elapsed();
        info!(
            "{} -> Outbound({}){}",
            context,
            outbound.name,
            if get_settings().read().await.debug {
                format!(", time: {}us", duration.as_micros())
            } else {
                "".to_owned()
            },
        );

        if outbound.url.is_none() {
            let sock_addr = resolve_target_addr(context.dst_addr.clone()).await?;
            let use_ipv4 = if cfg!(any(
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "macos"
            )) {
                sock_addr.is_ipv4()
            } else {
                get_settings().read().await.disable_ipv6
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
                if let Some(bind_src) =
                    tcp_bind_range_src(outbound.bind_range.as_ref(), context.src_addr, sock_addr)
                {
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

            return timeout(Duration::from_millis(TIMEOUT), sock.connect(sock_addr)).await?;
        }

        let proxy_url = outbound.url.as_ref().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "outbound has no proxy url",
            )
        })?;
        match proxy_url.scheme() {
            "drop" => {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Connection dropped",
                ))
            }
            "socks" | "socks5" => {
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
                    TargetAddr::Domain(domain, port, _) => {
                        fast_socks5::util::target_addr::TargetAddr::Domain(
                            domain.to_owned(),
                            *port,
                        )
                    }
                };

                // Build the TCP socket to the SOCKS5 server ourselves so we
                // can set SO_MARK before connect(). Otherwise the SYN to the
                // proxy server can be caught by our own REDIRECT/TPROXY rules
                // and loop back into rfor.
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
                    let socks_sock_addr = resolve_target_addr(socks_target).await?;
                    let use_ipv4 = if cfg!(any(
                        target_os = "freebsd",
                        target_os = "openbsd",
                        target_os = "macos"
                    )) {
                        socks_sock_addr.is_ipv4()
                    } else {
                        get_settings().read().await.disable_ipv6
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

                    let mut socks = socks_client::Socks5Stream::use_stream(
                        stream,
                        auth,
                        socks_client::Config::default(),
                    )
                    .await
                    .map_err(to_io_err)?;
                    socks
                        .request(
                            fast_socks5::Socks5Command::TCPConnect,
                            target,
                        )
                        .await
                        .map_err(to_io_err)?;
                    Ok::<_, std::io::Error>(socks)
                };
                let socks = timeout(Duration::from_millis(TIMEOUT), connect_and_handshake)
                    .await??;
                Ok(socks.get_socket())
            }
            scheme => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                format!("unsupported proxy scheme: {}", scheme),
            )),
        }
    }

    pub async fn get_dgram_sock(
        &self,
        context: &RouteContext,
    ) -> tokio::io::Result<Box<dyn ProxyDgram>> {
        let start = Instant::now();
        let outbound_index = self.match_route(context)?;
        let outbound = &self.outbounds[outbound_index as usize];
        let duration = start.elapsed();
        info!(
            "{} -> Outbound({}){}",
            context,
            outbound.name,
            if get_settings().read().await.debug {
                format!(", time: {}us", duration.as_micros())
            } else {
                "".to_owned()
            },
        );

        if outbound.url.is_none() {
            let disable_ipv6 = get_settings().read().await.disable_ipv6;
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

            let target_ip = match &context.dst_addr {
                TargetAddr::Ip(addr) => Some(addr.ip()),
                TargetAddr::Domain(_, _, Some(addr)) => Some(addr.ip()),
                TargetAddr::Domain(_, _, None) => None,
            };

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
                    {
                        let target = match &context.dst_addr {
                            TargetAddr::Ip(addr) => Some(*addr),
                            TargetAddr::Domain(_, _, Some(addr)) => Some(*addr),
                            _ => None,
                        };
                        if let Some(addr) = target {
                            raw_sock.connect(&socket2::SockAddr::from(
                                crate::tproxy::native_sockaddr(addr),
                            ))?;
                        }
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

            let sock = UdpSocket::from_std(unsafe {
                use std::os::fd::FromRawFd;
                std::net::UdpSocket::from_raw_fd(raw_sock.as_raw_fd())
            })?;

            core::mem::forget(raw_sock);
            return Ok(Box::new(sock));
        }

        let proxy_url = outbound.url.as_ref().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "outbound has no proxy url",
            )
        })?;
        match proxy_url.scheme() {
            "drop" => {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Connection dropped",
                ))
            }
            "socks" | "socks5" => {
                let socks_addr =
                    native_socket_addr(resolve_target_addr(proxy_target_addr(proxy_url)?).await?);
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
                        .map_err(to_io_err)?
                } else {
                    let fut = socks_client::Socks5Datagram::use_socket_with_password(
                        backing_socket,
                        out_udp,
                        proxy_url.username(),
                        proxy_url.password().unwrap_or(""),
                    );
                    timeout(Duration::from_millis(TIMEOUT), fut)
                        .await?
                        .map_err(to_io_err)?
                };
                Ok(Box::new(sock))
            }
            scheme => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                format!("unsupported proxy scheme: {}", scheme),
            )),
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

fn proxy_target_addr(proxy_url: &Url) -> tokio::io::Result<TargetAddr> {
    let port = proxy_url.port_or_known_default().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing proxy port")
    })?;
    match proxy_url.host() {
        Some(url::Host::Ipv4(v4)) => Ok(TargetAddr::Ip(SocketAddr::new(
            std::net::IpAddr::V4(v4),
            port,
        ))),
        Some(url::Host::Ipv6(v6)) => Ok(TargetAddr::Ip(SocketAddr::new(
            std::net::IpAddr::V6(v6),
            port,
        ))),
        Some(url::Host::Domain(domain)) => match parse_ip_literal(domain) {
            Some(ip) => Ok(TargetAddr::Ip(SocketAddr::new(ip, port))),
            None => Ok(TargetAddr::Domain(domain.to_owned(), port, None)),
        },
        None => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "missing proxy host",
        )),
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

async fn resolve_target_addr(target: TargetAddr) -> tokio::io::Result<SocketAddr> {
    let disable_ipv6 = get_settings().read().await.disable_ipv6;
    let raw = match target {
        TargetAddr::Ip(addr) => addr,
        TargetAddr::Domain(domain, port, osock) => match osock {
            Some(sock) => sock,
            None => resolve_host_port(domain.as_str(), port, disable_ipv6).await?,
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
            TargetAddr::Domain(_, _, Some(address)) => sockaddr_is_ipv4(address),
            TargetAddr::Domain(_, _, None) => disable_ipv6,
        }
    } else {
        disable_ipv6
    }
}

#[cfg(target_os = "macos")]
fn socket_is_ipv4(sockfd: i32) -> tokio::io::Result<bool> {
    let mut storage: nix::libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<nix::libc::sockaddr_storage>() as nix::libc::socklen_t;
    let ret = unsafe {
        nix::libc::getsockname(
            sockfd,
            &mut storage as *mut _ as *mut nix::libc::sockaddr,
            &mut len,
        )
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(storage.ss_family as i32 == nix::libc::AF_INET)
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
            | crate::settings::InterceptMode::UTUN { .. }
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
            | crate::settings::InterceptMode::UTUN { .. } => {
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

    #[cfg(target_os = "macos")]
    {
        if dst_ip.is_some_and(|ip| ip.is_loopback()) {
            return Ok(());
        }
        let is_ipv4 = match dst_ip {
            Some(std::net::IpAddr::V4(_)) => true,
            Some(std::net::IpAddr::V6(v6)) => v6.to_ipv4_mapped().is_some(),
            None => socket_is_ipv4(sockfd)?,
        };
        if let Some(ifindex) = crate::tproxy::utun_macos::egress_ifindex(is_ipv4) {
            crate::tproxy::utun_macos::bind_socket_to_ifindex(sockfd, is_ipv4, ifindex)?;
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "freebsd", target_os = "macos")))]
    {
        let _ = (sockfd, dst_ip); // Suppress unused variable warning
    }

    Ok(())
}

#[async_trait::async_trait]
pub trait ProxyDgram: Send + Sync {
    async fn recv_from(&self, buf: &mut [u8]) -> tokio::io::Result<(usize, TargetAddr)>;
    async fn send_to(&self, buf: &[u8], target: TargetAddr) -> tokio::io::Result<usize>;
}

#[async_trait::async_trait]
impl ProxyDgram for UdpSocket {
    async fn recv_from(&self, buf: &mut [u8]) -> tokio::io::Result<(usize, TargetAddr)> {
        #[cfg(unix)]
        {
            use crate::tproxy::common::{recv_udp_msg, UdpRecvOutcome};
            use std::os::unix::io::AsRawFd;
            use tokio::io::Interest;

            let eof_addr = || TargetAddr::Ip(SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0)));
            loop {
                let ready = self.ready(Interest::READABLE | Interest::ERROR).await?;
                let try_interest = if ready.is_readable() || ready.is_read_closed() {
                    Interest::READABLE
                } else {
                    Interest::ERROR
                };
                match self.try_io(try_interest, || recv_udp_msg(self.as_raw_fd(), buf)) {
                    Ok(UdpRecvOutcome::Data(size, peer)) => {
                        let addr = peer
                            .or_else(|| self.peer_addr().ok())
                            .unwrap_or_else(|| SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0)));
                        return Ok((size, TargetAddr::Ip(addr)));
                    }
                    Ok(UdpRecvOutcome::ZeroAddressed) => continue,
                    Ok(UdpRecvOutcome::Eof) => return Ok((0, eof_addr())),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if ready.is_read_closed() {
                            return Ok((0, eof_addr()));
                        }
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        #[cfg(not(unix))]
        {
            let (size, addr) = self.recv_from(buf).await?;
            Ok((size, TargetAddr::Ip(addr)))
        }
    }

    async fn send_to(&self, buf: &[u8], target: TargetAddr) -> tokio::io::Result<usize> {
        let sock = resolve_target_addr(target).await?;
        match self.send_to(buf, sock).await {
            Ok(size) => Ok(size),
            // OpenBSD rejects sendto(2) on a connected UDP socket. This path is
            // used when bind_range connects the upstream socket for
            // divert-reply source preservation.
            Err(err) if err.raw_os_error() == Some(nix::libc::EISCONN) => self.send(buf).await,
            Err(err) => Err(err),
        }
    }
}

#[async_trait::async_trait]
impl ProxyDgram for fast_socks5::client::Socks5Datagram<tokio::net::TcpStream> {
    async fn recv_from(&self, buf: &mut [u8]) -> tokio::io::Result<(usize, TargetAddr)> {
        let (size, addr) = self
            .recv_from(buf)
            .await
            .map_err(|e| tokio::io::Error::new(tokio::io::ErrorKind::NetworkUnreachable, e))?;
        Ok((
            size,
            match addr {
                fast_socks5::util::target_addr::TargetAddr::Ip(addr) => TargetAddr::Ip(addr),
                fast_socks5::util::target_addr::TargetAddr::Domain(domain, port) => {
                    TargetAddr::Domain(domain, port, None)
                }
            },
        ))
    }

    async fn send_to(&self, buf: &[u8], target: TargetAddr) -> tokio::io::Result<usize> {
        match target {
            TargetAddr::Ip(addr) => self.send_to(buf, addr).await,
            TargetAddr::Domain(domain, port, _) => self.send_to(buf, (domain.as_str(), port)).await,
        }
        .map_err(to_io_err)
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
            TargetAddr::Ip(addr) => {
                assert_eq!(addr, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1080))
            }
            other => panic!("expected TargetAddr::Ip, got {:?}", other),
        }

        let v6_url: Url = "socks5://[::1]:1080".parse().unwrap();
        match proxy_target_addr(&v6_url).unwrap() {
            TargetAddr::Ip(addr) => {
                assert_eq!(addr, SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 1080))
            }
            other => panic!("expected TargetAddr::Ip, got {:?}", other),
        }

        let domain_url: Url = "socks5://proxy.example.com:1080".parse().unwrap();
        match proxy_target_addr(&domain_url).unwrap() {
            TargetAddr::Domain(host, port, None) => {
                assert_eq!(host, "proxy.example.com");
                assert_eq!(port, 1080);
            }
            other => panic!("expected TargetAddr::Domain, got {:?}", other),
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

#[cfg(all(test, unix))]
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

        let dgram: &dyn ProxyDgram = &sock;
        let mut buf = [0u8; 64];
        let (size, _) = tokio::time::timeout(Duration::from_millis(500), dgram.recv_from(&mut buf))
            .await
            .expect("ProxyDgram::recv_from hung after SHUT_RD")
            .expect("ProxyDgram::recv_from errored after SHUT_RD");
        assert_eq!(size, 0);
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

        let dgram: &dyn ProxyDgram = &recv_sock;
        let mut buf = [0u8; 64];
        let (size, _) = tokio::time::timeout(Duration::from_millis(500), dgram.recv_from(&mut buf))
            .await
            .expect("ProxyDgram::recv_from timed out waiting for follow-up datagram")
            .expect("ProxyDgram::recv_from failed");
        follow_up.await.unwrap();
        assert_eq!(&buf[..size], b"ok");
    }
}
