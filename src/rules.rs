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
#[cfg(not(any(target_os = "openbsd", target_os = "macos")))]
use crate::utils::rfor_bind_addr;
#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd"))]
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

#[cfg(target_os = "macos")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IcmpRouteAction {
    Direct { outbound: String },
    Proxy { outbound: String },
    Drop { outbound: String },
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

    #[cfg(target_os = "macos")]
    pub fn resolve_icmp_action(
        &self,
        dst_ip: std::net::IpAddr,
    ) -> tokio::io::Result<IcmpRouteAction> {
        let context = RouteContext {
            src_addr: SocketAddr::new(dst_ip, 0),
            dst_addr: TargetAddr::Ip(SocketAddr::new(dst_ip, 0)),
            inbound_proto: Some(InboundProtocol::TPROXY),
            socket_type: SocketType::DGRAM,
            sniffed_proto: None,
        };
        let outbound_index = self.match_route(&context)?;
        let outbound = &self.outbounds[outbound_index as usize];
        match outbound.url.as_ref().map(|u| u.scheme()) {
            None => Ok(IcmpRouteAction::Direct {
                outbound: outbound.name.clone(),
            }),
            Some("drop") => Ok(IcmpRouteAction::Drop {
                outbound: outbound.name.clone(),
            }),
            Some(_) => Ok(IcmpRouteAction::Proxy {
                outbound: outbound.name.clone(),
            }),
        }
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
            if matches!(
                inbound_proto,
                InboundProtocol::TPROXY | InboundProtocol::REDIRECT
            ) {
                if let InboundProtocol::TPROXY = inbound_proto {
                    if let Some(bind_range) = &outbound.bind_range {
                        if let Ok(ipv6_net) = context.src_addr.ip().to_ipv6_net() {
                            if bind_range.contains(&ipv6_net) {
                                crate::tproxy::tproxy_bind_src(
                                    socket2::SockRef::from(&sock),
                                    context.src_addr,
                                )?;
                                sock.set_reuseaddr(true)?;
                            }
                        }
                    }
                }

                prepare_socket_bypass_mangle_for_addr(sock.as_raw_fd(), Some(sock_addr.ip()))
                    .await?;
            }

            #[cfg(target_os = "macos")]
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
                if let Some(bind_range) = &outbound.bind_range {
                    if let Ok(ipv6_net) = context.src_addr.ip().to_ipv6_net() {
                        if bind_range.contains(&ipv6_net) {
                            // OpenBSD PF identifies the divert-to flow and the
                            // bind_range upstream flow by the same 5-tuple when
                            // the client's source port is reused. The server
                            // reply then matches the divert-to state instead of
                            // the upstream socket, so UDP source preservation
                            // must keep the address but let the kernel choose
                            // a fresh source port.
                            #[cfg(target_os = "openbsd")]
                            let bind_src =
                                std::net::SocketAddr::new(context.src_addr.ip(), 0);
                            #[cfg(not(target_os = "openbsd"))]
                            let bind_src = context.src_addr;
                            crate::tproxy::tproxy_bind_src(
                                SockRef::from(&raw_sock),
                                bind_src,
                            )?;

                            // OpenBSD's divert-reply delivery only reaches a
                            // connected UDP socket. Keep the upstream socket
                            // connected for the lifetime of this (source,
                            // target) session when source preservation is on.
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
                }

                prepare_socket_bypass_mangle_for_addr(raw_sock.as_raw_fd(), target_ip).await?;
            }

            #[cfg(target_os = "macos")]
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
                #[cfg(not(any(target_os = "openbsd", target_os = "macos")))]
                let socks_server = format!(
                    "{}:{}",
                    proxy_url.host_str().ok_or_else(|| {
                        std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing proxy host")
                    })?,
                    proxy_url.port_or_known_default().ok_or_else(|| {
                        std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing proxy port")
                    })?
                );

                #[cfg(any(target_os = "openbsd", target_os = "macos"))]
                let (backing_socket, socks_udp_bind, socks_ip) = {
                    let socks_addr =
                        resolve_target_addr(proxy_target_addr(proxy_url)?).await?;
                    let socks_udp_bind = if socks_addr.is_ipv4() {
                        "0.0.0.0:0".to_owned()
                    } else {
                        "[::]:0".to_owned()
                    };
                    let sock = if socks_addr.is_ipv4() {
                        TcpSocket::new_v4()?
                    } else {
                        TcpSocket::new_v6()?
                    };
                    prepare_socket_bypass_mangle_for_addr(
                        sock.as_raw_fd(),
                        Some(socks_addr.ip()),
                    )
                    .await?;
                    let backing =
                        timeout(Duration::from_millis(TIMEOUT), sock.connect(socks_addr)).await??;
                    (backing, socks_udp_bind, socks_addr.ip())
                };
                #[cfg(not(any(target_os = "openbsd", target_os = "macos")))]
                let (backing_socket, socks_udp_bind) = (
                    timeout(
                        Duration::from_millis(TIMEOUT),
                        TcpStream::connect(&socks_server),
                    )
                    .await??,
                    rfor_bind_addr().await,
                );

                #[cfg(target_os = "macos")]
                let sock = {
                    let out_udp = UdpSocket::bind(&socks_udp_bind).await?;
                    prepare_socket_bypass_mangle_for_addr(out_udp.as_raw_fd(), Some(socks_ip))
                        .await?;
                    if proxy_url.username().is_empty() {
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
                    }
                };

                #[cfg(not(target_os = "macos"))]
                let sock = {
                    #[cfg(target_os = "openbsd")]
                    let _ = socks_ip;
                    if proxy_url.username().is_empty() {
                        let fut = socks_client::Socks5Datagram::bind(
                            backing_socket,
                            socks_udp_bind,
                        );
                        timeout(Duration::from_millis(TIMEOUT), fut)
                            .await?
                            .map_err(to_io_err)?
                    } else {
                        let fut = socks_client::Socks5Datagram::bind_with_password(
                            backing_socket,
                            socks_udp_bind,
                            proxy_url.username(),
                            proxy_url.password().unwrap_or(""),
                        );
                        timeout(Duration::from_millis(TIMEOUT), fut)
                            .await?
                            .map_err(to_io_err)?
                    }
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

async fn resolve_host_port(host: &str, port: u16) -> tokio::io::Result<SocketAddr> {
    if let Some(ip) = parse_ip_literal(host) {
        return Ok(SocketAddr::new(ip, port));
    }
    tokio::net::lookup_host((host, port))
        .await?
        .next()
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("DNS lookup returned no results for {}:{}", host, port),
            )
        })
}

async fn resolve_target_addr(target: TargetAddr) -> tokio::io::Result<SocketAddr> {
    let address = match target {
        TargetAddr::Ip(addr) => {
            if cfg!(any(target_os = "freebsd", target_os = "openbsd", target_os = "macos")) {
                addr
            } else {
                match get_settings().read().await.disable_ipv6 {
                    false => addr.to_ipv6_sockaddr(),
                    true => addr,
                }
            }
        }
        TargetAddr::Domain(domain, port, osock) => match osock {
            Some(sock) => sock,
            None => {
                let sock = resolve_host_port(domain.as_str(), port).await?;
                if cfg!(any(target_os = "freebsd", target_os = "openbsd", target_os = "macos")) {
                    sock
                } else {
                    match get_settings().read().await.disable_ipv6 {
                        false => sock.to_ipv6_sockaddr(),
                        true => sock,
                    }
                }
            }
        },
    };

    Ok(if cfg!(any(target_os = "freebsd", target_os = "openbsd", target_os = "macos")) {
        native_socket_addr(address)
    } else {
        address
    })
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
        loop {
            let ready = self
                .ready(tokio::io::Interest::READABLE | tokio::io::Interest::ERROR)
                .await?;
            match self.try_recv_from(buf) {
                Ok((0, addr)) => {
                    if ready.is_read_closed() {
                        return Ok((0, TargetAddr::Ip(addr)));
                    }
                    // Probe once to clear readiness after a single empty datagram;
                    // a second immediate Ok((0, _)) confirms sticky EOF.
                    match self.try_recv_from(buf) {
                        Ok((0, eof_addr)) => return Ok((0, TargetAddr::Ip(eof_addr))),
                        Ok((next_size, next_addr)) => {
                            return Ok((next_size, TargetAddr::Ip(next_addr)));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                        Err(e) => return Err(e),
                    }
                }
                Ok((size, addr)) => return Ok((size, TargetAddr::Ip(addr))),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e)
                    if e.kind() == std::io::ErrorKind::InvalidInput && ready.is_read_closed() =>
                {
                    // On macOS/BSD, recvfrom() on a SHUT_RD / SS_DEFUNCT / SBS_CANTRCVMORE
                    // UDP socket returns 0 bytes with an unpopulated sockaddr (AF_UNSPEC),
                    // which std translates to InvalidInput. Surface that as a clean EOF.
                    return Ok((
                        0,
                        TargetAddr::Ip(SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0))),
                    ));
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn send_to(&self, buf: &[u8], target: TargetAddr) -> tokio::io::Result<usize> {
        let sock = match target {
            TargetAddr::Ip(addr) => addr,
            TargetAddr::Domain(domain, port, osock) => match osock {
                Some(sock) => sock,
                None => {
                    let sock = resolve_host_port(domain.as_str(), port).await?;
                    match get_settings().read().await.disable_ipv6 {
                        false => sock.to_ipv6_sockaddr(),
                        true => sock,
                    }
                }
            },
        };
        let sock = if cfg!(any(
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "macos"
        )) {
            native_socket_addr(sock)
        } else {
            sock
        };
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

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn insert_cidr(cond: &mut Condition, net: ipnet::IpNet) {
        let v6 = match net {
            ipnet::IpNet::V4(v4) => {
                Ipv6Net::new(v4.addr().to_ipv6_mapped(), 96 + v4.prefix_len()).unwrap()
            }
            ipnet::IpNet::V6(v6) => v6,
        };
        cond.dst_ip_table
            .insert(v6.addr(), v6.prefix_len() as u32, v6.prefix_len());
    }

    #[test]
    fn resolve_icmp_action_handles_direct_proxy_drop_and_default() {
        let mut rt = RouteTable::new();
        rt.add_empty_rule("DIRECT", None, None);
        rt.add_empty_rule("PROXY", Some("socks5://127.0.0.1:1080".parse().unwrap()), None);
        rt.add_empty_rule("DROP", Some("drop://0.0.0.0".parse().unwrap()), None);
        rt.set_default_route(0);

        insert_cidr(&mut rt.rules[1], "203.0.113.0/24".parse().unwrap());
        insert_cidr(&mut rt.rules[0], "203.0.113.1/32".parse().unwrap());
        insert_cidr(&mut rt.rules[2], "203.0.113.20/32".parse().unwrap());
        insert_cidr(&mut rt.rules[1], "2001:db8:cafe::/48".parse().unwrap());
        insert_cidr(&mut rt.rules[2], "2001:db8:dead::/48".parse().unwrap());

        assert_eq!(
            rt.resolve_icmp_action(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
                .unwrap(),
            IcmpRouteAction::Direct {
                outbound: "DIRECT".to_string()
            }
        );
        // Longest prefix /32 overrides /24
        assert_eq!(
            rt.resolve_icmp_action(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)))
                .unwrap(),
            IcmpRouteAction::Direct {
                outbound: "DIRECT".to_string()
            }
        );
        assert_eq!(
            rt.resolve_icmp_action(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)))
                .unwrap(),
            IcmpRouteAction::Proxy {
                outbound: "PROXY".to_string()
            }
        );
        assert_eq!(
            rt.resolve_icmp_action(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20)))
                .unwrap(),
            IcmpRouteAction::Drop {
                outbound: "DROP".to_string()
            }
        );
        assert_eq!(
            rt.resolve_icmp_action(IpAddr::V6("2001:db8:cafe::1".parse::<Ipv6Addr>().unwrap()))
                .unwrap(),
            IcmpRouteAction::Proxy {
                outbound: "PROXY".to_string()
            }
        );
        assert_eq!(
            rt.resolve_icmp_action(IpAddr::V6("2001:db8:dead::1".parse::<Ipv6Addr>().unwrap()))
                .unwrap(),
            IcmpRouteAction::Drop {
                outbound: "DROP".to_string()
            }
        );

        // When DEFAULT is PROXY, unmatched destination resolves to Proxy
        rt.set_default_route(1);
        assert_eq!(
            rt.resolve_icmp_action(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
                .unwrap(),
            IcmpRouteAction::Proxy {
                outbound: "PROXY".to_string()
            }
        );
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
    }

    #[tokio::test]
    async fn parse_ip_literal_and_resolve_host_port_handle_v4_and_v6_literals() {
        assert_eq!(
            parse_ip_literal("127.0.0.1"),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        assert_eq!(
            parse_ip_literal("::1"),
            Some(IpAddr::V6(Ipv6Addr::LOCALHOST))
        );
        assert_eq!(
            parse_ip_literal("[::1]"),
            Some(IpAddr::V6(Ipv6Addr::LOCALHOST))
        );
        assert_eq!(parse_ip_literal("proxy.example.com"), None);

        assert_eq!(
            resolve_host_port("127.0.0.1", 1080).await.unwrap(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1080)
        );
        assert_eq!(
            resolve_host_port("::1", 1080).await.unwrap(),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 1080)
        );
        assert_eq!(
            resolve_host_port("[::1]", 1080).await.unwrap(),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 1080)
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
    async fn udp_proxy_dgram_skips_single_empty_datagram_and_delivers_next() {
        let recv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let recv_addr = recv_sock.local_addr().unwrap();
        let send_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        send_sock.send_to(b"", recv_addr).await.unwrap();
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
