#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

pub const HTTP_BODY: &[u8] = b"rfor-integration-ok\n";
pub const SERVER_FIRST_BODY: &[u8] = b"server-first-ok\n";

/// Endpoint addresses shared across `local_traffic` and `forwarded_traffic` assertions.
#[derive(Clone, Debug)]
pub struct OriginEndpoints {
    pub primary_v4: String,
    pub bypass_v4: String,
    pub dns_v4: String,
    pub udp_direct_v4: String,
    pub udp_proxy_v4: String,
    pub udp_direct_v6: String,
    pub udp_proxy_v6: String,
}

impl OriginEndpoints {
    /// Offline deterministic RFC 5737 / RFC 3849 origin suite served inside the QEMU container.
    pub fn deterministic() -> Self {
        Self {
            primary_v4: "198.51.100.10".to_string(),
            bypass_v4: "198.51.100.11".to_string(),
            dns_v4: "198.51.100.53".to_string(),
            udp_direct_v4: "203.0.113.50".to_string(),
            udp_proxy_v4: "203.0.113.51".to_string(),
            udp_direct_v6: "2001:db8:50::1".to_string(),
            udp_proxy_v6: "2001:db8:51::1".to_string(),
        }
    }

    /// Public endpoints used when testing macOS Tart VMs behind vmnet NAT.
    pub fn public_internet() -> Self {
        Self {
            primary_v4: "1.1.1.1".to_string(),
            bypass_v4: "1.0.0.1".to_string(),
            dns_v4: "8.8.8.8".to_string(),
            udp_direct_v4: "203.0.113.50".to_string(),
            udp_proxy_v4: "203.0.113.51".to_string(),
            udp_direct_v6: "2001:db8:50::1".to_string(),
            udp_proxy_v6: "2001:db8:51::1".to_string(),
        }
    }

    pub fn from_env_or_deterministic() -> Self {
        let mut base = if std::env::var("RFOR_ORIGIN_MODE").as_deref() == Ok("public") {
            Self::public_internet()
        } else {
            Self::deterministic()
        };
        if let Ok(v) = std::env::var("RFOR_ORIGIN_PRIMARY_V4") {
            if !v.is_empty() {
                base.primary_v4 = v;
            }
        }
        if let Ok(v) = std::env::var("RFOR_ORIGIN_BYPASS_V4") {
            if !v.is_empty() {
                base.bypass_v4 = v;
            }
        }
        if let Ok(v) = std::env::var("RFOR_ORIGIN_DNS_V4") {
            if !v.is_empty() {
                base.dns_v4 = v;
            }
        }
        if let Ok(v) = std::env::var("RFOR_ORIGIN_UDP_DIRECT_V4") {
            if !v.is_empty() {
                base.udp_direct_v4 = v;
            }
        }
        if let Ok(v) = std::env::var("RFOR_ORIGIN_UDP_PROXY_V4") {
            if !v.is_empty() {
                base.udp_proxy_v4 = v;
            }
        }
        if let Ok(v) = std::env::var("RFOR_ORIGIN_UDP_DIRECT_V6") {
            if !v.is_empty() {
                base.udp_direct_v6 = v;
            }
        }
        if let Ok(v) = std::env::var("RFOR_ORIGIN_UDP_PROXY_V6") {
            if !v.is_empty() {
                base.udp_proxy_v6 = v;
            }
        }
        base
    }

    pub fn is_deterministic(&self) -> bool {
        self.primary_v4 == "198.51.100.10"
    }

    pub fn https_url(&self) -> String {
        format!("https://{}/", self.primary_v4)
    }

    pub fn bypass_https_url(&self) -> String {
        format!("https://{}/", self.bypass_v4)
    }

    pub fn http_bench_url(&self) -> String {
        format!("http://{}:18080/test", self.primary_v4)
    }

    pub fn v4_destinations(&self) -> [&str; 5] {
        [
            &self.primary_v4,
            &self.bypass_v4,
            &self.dns_v4,
            &self.udp_direct_v4,
            &self.udp_proxy_v4,
        ]
    }

    pub fn v6_destinations(&self) -> [&str; 2] {
        [&self.udp_direct_v6, &self.udp_proxy_v6]
    }
}

pub fn tls_server_config() -> Result<Arc<ServerConfig>> {
    let rcgen::CertifiedKey { cert, key_pair } = rcgen::generate_simple_self_signed([
        "one.one.one.one".to_string(),
        "localhost".to_string(),
        "198.51.100.10".to_string(),
        "198.51.100.11".to_string(),
        "127.0.0.1".to_string(),
    ])
    .context("failed to generate self-signed TLS certificate")?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| anyhow!("invalid TLS server protocol versions: {e}"))?
    .with_no_client_auth()
    .with_single_cert(vec![cert.der().clone()], key)
    .map_err(|e| anyhow!("invalid generated TLS cert/key: {e}"))?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

fn spawn_http_listener(listener: TcpListener) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut req = [0u8; 4096];
                let mut total = 0usize;
                while total < req.len() {
                    match stream.read(&mut req[total..]).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            total += n;
                            if req[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    HTTP_BODY.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(HTTP_BODY).await;
                let _ = stream.shutdown().await;
            });
        }
    })
}

pub fn spawn_tls_https_listener(
    listener: std::net::TcpListener,
    tls_cfg: Arc<ServerConfig>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(tcp) = incoming else {
                continue;
            };
            let cfg = tls_cfg.clone();
            std::thread::spawn(move || {
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                let Ok(conn) = ServerConnection::new(cfg) else {
                    return;
                };
                let mut tls = StreamOwned::new(conn, tcp);
                let mut req = [0u8; 4096];
                let mut total = 0usize;
                while total < req.len() {
                    match tls.read(&mut req[total..]) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            total += n;
                            if req[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    HTTP_BODY.len()
                );
                let _ = tls.write_all(resp.as_bytes());
                let _ = tls.write_all(HTTP_BODY);
                let _ = tls.flush();
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
        }
    })
}

fn spawn_server_first_listener(listener: TcpListener) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let _ = stream.write_all(SERVER_FIRST_BODY).await;
                let _ = stream.shutdown().await;
            });
        }
    })
}

/// Parse an RFC 1035 question section and synthesize a deterministic `NOERROR` response.
fn build_dns_answer(query: &[u8], answer_v4: Ipv4Addr, answer_v6: Ipv6Addr) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    while pos < query.len() {
        let len = query[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len >= 64 || pos + len > query.len() {
            return None;
        }
        pos += len;
    }
    if pos + 4 > query.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([query[pos], query[pos + 1]]);
    let q_end = pos + 4;

    let mut resp = Vec::with_capacity(q_end + 32);
    resp.extend_from_slice(&query[0..2]); // ID
    let rd = query[2] & 0x01;
    resp.push(0x84 | rd); // QR=1, AA=1, RD copied
    resp.push(0x80); // RA=1, RCODE=0 (NOERROR)
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    resp.extend_from_slice(&query[12..q_end]); // Question

    // Answer RR pointing to QNAME at offset 12 (0xc00c)
    resp.extend_from_slice(&0xc00cu16.to_be_bytes());
    if qtype == 28 {
        resp.extend_from_slice(&28u16.to_be_bytes()); // TYPE=AAAA
        resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS=IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL=60
        resp.extend_from_slice(&16u16.to_be_bytes()); // RDLENGTH=16
        resp.extend_from_slice(&answer_v6.octets());
    } else {
        resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE=A
        resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS=IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL=60
        resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH=4
        resp.extend_from_slice(&answer_v4.octets());
    }
    Some(resp)
}

fn spawn_dns_udp_server(
    sock: UdpSocket,
    answer_v4: Ipv4Addr,
    answer_v6: Ipv6Addr,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                continue;
            };
            if let Some(resp) = build_dns_answer(&buf[..n], answer_v4, answer_v6) {
                let _ = sock.send_to(&resp, peer).await;
            }
        }
    })
}

fn spawn_udp_echo_and_fullcone(
    primary: UdpSocket,
    secondary: UdpSocket,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        loop {
            let Ok((n, peer)) = primary.recv_from(&mut buf).await else {
                continue;
            };
            if let Some(rest) = buf[..n].strip_prefix(b"ECHO:") {
                let mut out = b"OK:".to_vec();
                out.extend_from_slice(rest);
                let _ = primary.send_to(&out, peer).await;
            } else if let Some(rest) = buf[..n].strip_prefix(b"CONE:") {
                let mut out = b"CONE_OK:".to_vec();
                out.extend_from_slice(rest);
                let _ = secondary.send_to(&out, peer).await;
            } else {
                // Raw echo fallback (e.g. "ping" / soak datagrams)
                let _ = primary.send_to(&buf[..n], peer).await;
            }
        }
    })
}

/// Run the full deterministic dual-stack Origin Suite (HTTP, TLS HTTPS, Server-First TCP,
/// RFC 1035 UDP DNS, and IPv4/IPv6 UDP Echo + Full-Cone secondary-port responder).
pub async fn run_deterministic_origin_suite(endpoints: &OriginEndpoints) -> Result<()> {
    let primary_v4: Ipv4Addr = endpoints.primary_v4.parse()?;
    let bypass_v4: Ipv4Addr = endpoints.bypass_v4.parse()?;
    let dns_v4: Ipv4Addr = endpoints.dns_v4.parse()?;
    let udp_direct_v4: Ipv4Addr = endpoints.udp_direct_v4.parse()?;
    let udp_proxy_v4: Ipv4Addr = endpoints.udp_proxy_v4.parse()?;
    let udp_direct_v6: Ipv6Addr = endpoints.udp_direct_v6.parse()?;
    let udp_proxy_v6: Ipv6Addr = endpoints.udp_proxy_v6.parse()?;

    let tls_cfg = tls_server_config()?;
    let mut tasks = Vec::new();

    for http_addr in [
        SocketAddr::new(IpAddr::V4(primary_v4), 80),
        SocketAddr::new(IpAddr::V4(primary_v4), 18080),
        SocketAddr::new(IpAddr::V4(bypass_v4), 80),
    ] {
        let listener = TcpListener::bind(http_addr)
            .await
            .with_context(|| format!("failed to bind HTTP origin {http_addr}"))?;
        tasks.push(spawn_http_listener(listener));
    }

    for https_addr in [
        SocketAddr::new(IpAddr::V4(primary_v4), 443),
        SocketAddr::new(IpAddr::V4(bypass_v4), 443),
    ] {
        let std_listener = std::net::TcpListener::bind(https_addr)
            .with_context(|| format!("failed to bind HTTPS origin {https_addr}"))?;
        let _ = spawn_tls_https_listener(std_listener, tls_cfg.clone());
    }

    let sf_addr = SocketAddr::new(IpAddr::V4(primary_v4), 18081);
    let sf_listener = TcpListener::bind(sf_addr)
        .await
        .with_context(|| format!("failed to bind server-first origin {sf_addr}"))?;
    tasks.push(spawn_server_first_listener(sf_listener));

    for dns_addr in [
        SocketAddr::new(IpAddr::V4(dns_v4), 53),
        SocketAddr::new(IpAddr::V4(primary_v4), 53),
        SocketAddr::new(IpAddr::V4(bypass_v4), 53),
        SocketAddr::new(IpAddr::V6(udp_direct_v6), 53),
    ] {
        let sock = UdpSocket::bind(dns_addr)
            .await
            .with_context(|| format!("failed to bind DNS UDP origin {dns_addr}"))?;
        tasks.push(spawn_dns_udp_server(sock, primary_v4, udp_direct_v6));
    }

    for ip in [
        IpAddr::V4(udp_direct_v4),
        IpAddr::V4(udp_proxy_v4),
        IpAddr::V6(udp_direct_v6),
        IpAddr::V6(udp_proxy_v6),
    ] {
        let primary = UdpSocket::bind(SocketAddr::new(ip, 9001))
            .await
            .with_context(|| format!("failed to bind UDP :9001 on {ip}"))?;
        let secondary = UdpSocket::bind(SocketAddr::new(ip, 9002))
            .await
            .with_context(|| format!("failed to bind UDP :9002 on {ip}"))?;
        tasks.push(spawn_udp_echo_and_fullcone(primary, secondary));
    }

    println!("ORIGIN_SUITE_READY");
    let _ = std::io::stdout().flush();

    tokio::signal::ctrl_c().await?;
    for t in tasks {
        t.abort();
    }
    Ok(())
}

pub async fn run_macos_udp_echo(
    v4_direct: &str,
    v4_proxy: &str,
    v6_direct: &str,
    v6_proxy: &str,
) -> Result<()> {
    let ips: Vec<IpAddr> = vec![
        v4_direct.parse()?,
        v4_proxy.parse()?,
        v6_direct.parse()?,
        v6_proxy.parse()?,
    ];
    let mut tasks = Vec::new();
    for ip in ips {
        let primary = UdpSocket::bind(SocketAddr::new(ip, 9001)).await?;
        let secondary = UdpSocket::bind(SocketAddr::new(ip, 9002)).await?;
        tasks.push(spawn_udp_echo_and_fullcone(primary, secondary));
    }
    println!("READY");
    let _ = std::io::stdout().flush();

    tokio::signal::ctrl_c().await?;
    for t in tasks {
        t.abort();
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_linux_tap(name: &str) -> Result<std::fs::File> {
    use std::os::fd::AsRawFd;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .context("failed to open /dev/net/tun")?;
    #[repr(C)]
    struct IfReq {
        ifr_name: [u8; 16],
        ifr_flags: nix::libc::c_short,
        _pad: [u8; 24],
    }
    let mut ifr = IfReq {
        ifr_name: [0u8; 16],
        ifr_flags: (0x0002 | 0x1000) as nix::libc::c_short, // IFF_TAP | IFF_NO_PI
        _pad: [0u8; 24],
    };
    let bytes = name.as_bytes();
    if bytes.len() >= 16 {
        return Err(anyhow!("TAP interface name too long: {name}"));
    }
    ifr.ifr_name[..bytes.len()].copy_from_slice(bytes);
    // TUNSETIFF = _IOW('T', 202, int) = 0x400454ca
    let rc = unsafe { nix::libc::ioctl(file.as_raw_fd(), 0x400454ca as _, &ifr) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("TUNSETIFF failed for {name}"));
    }
    Ok(file)
}

#[cfg(target_os = "linux")]
fn spawn_single_tap_socket_bridge(tap_name: &str, listen_port: u16) -> Result<()> {
    use std::os::fd::AsRawFd;
    use std::sync::Mutex;

    let tap_file = Arc::new(open_linux_tap(tap_name)?);
    let listener = std::net::TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], listen_port)))
        .with_context(|| format!("failed to bind TAP socket bridge on 0.0.0.0:{listen_port}"))?;
    let active_peer: Arc<Mutex<Option<std::net::TcpStream>>> = Arc::new(Mutex::new(None));

    let tap_reader = tap_file.clone();
    let peer_for_tx = active_peer.clone();
    std::thread::spawn(move || {
        let fd = tap_reader.as_raw_fd();
        let mut buf = vec![0u8; 65540];
        loop {
            let n = unsafe {
                nix::libc::read(
                    fd,
                    buf[4..].as_mut_ptr() as *mut nix::libc::c_void,
                    65536,
                )
            };
            if n <= 0 {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            let len = n as usize;
            buf[..4].copy_from_slice(&(len as u32).to_be_bytes());
            let mut guard = peer_for_tx.lock().unwrap();
            if let Some(stream) = guard.as_mut() {
                if stream.write_all(&buf[..4 + len]).is_err() {
                    *guard = None;
                }
            }
        }
    });

    std::thread::spawn(move || {
        let fd = tap_file.as_raw_fd();
        for incoming in listener.incoming() {
            let Ok(mut stream) = incoming else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            let Ok(tx_clone) = stream.try_clone() else {
                continue;
            };
            *active_peer.lock().unwrap() = Some(tx_clone);

            std::thread::spawn(move || {
                let mut len_buf = [0u8; 4];
                let mut frame = vec![0u8; 65536];
                loop {
                    if stream.read_exact(&mut len_buf).is_err() {
                        break;
                    }
                    let len = u32::from_be_bytes(len_buf) as usize;
                    if len == 0 || len > frame.len() {
                        break;
                    }
                    if stream.read_exact(&mut frame[..len]).is_err() {
                        break;
                    }
                    let _ = unsafe {
                        nix::libc::write(
                            fd,
                            frame.as_ptr() as *const nix::libc::c_void,
                            len,
                        )
                    };
                }
            });
        }
    });

    Ok(())
}

/// Bridges `tap-lan` (`:17001`) and `tap-wan` (`:17002`) inside the Docker container to
/// QEMU `-netdev socket,connect=...` when QEMU runs natively on the macOS host with `-accel hvf`.
pub async fn run_tap_socket_bridge() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        spawn_single_tap_socket_bridge("tap-lan", 17001)?;
        spawn_single_tap_socket_bridge("tap-wan", 17002)?;
        println!("TAP_BRIDGE_READY");
        let _ = std::io::stdout().flush();
        tokio::signal::ctrl_c().await?;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(anyhow!("run_tap_socket_bridge only runs inside the Linux QEMU container"))
    }
}
