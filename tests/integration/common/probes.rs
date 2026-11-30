#![allow(dead_code)]

use std::fs::File;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};

#[derive(Debug)]
struct NoCertVerifier;

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn tls_client_config() -> Arc<ClientConfig> {
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("valid TLS protocol versions")
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

fn parse_http_status_and_body(raw: &[u8]) -> Result<(u16, Vec<u8>)> {
    let text = String::from_utf8_lossy(raw);
    let first_line = text
        .lines()
        .next()
        .ok_or_else(|| anyhow!("empty HTTP response"))?;
    let code_str = first_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow!("malformed HTTP status line: {first_line}"))?;
    let status: u16 = code_str
        .parse()
        .with_context(|| format!("invalid HTTP status code: {code_str}"))?;
    let body = match raw.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(idx) => raw[idx + 4..].to_vec(),
        None => Vec::new(),
    };
    Ok((status, body))
}

/// Perform an HTTP/1.1 GET over plain TCP and return `(status_code, body)`.
pub fn http_get(
    addr: SocketAddr,
    host_header: &str,
    path: &str,
    timeout: Duration,
) -> Result<(u16, Vec<u8>)> {
    let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: rfor-e2e/1.0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes())?;
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    parse_http_status_and_body(&buf)
}

/// Perform an HTTPS/1.1 GET over TLS (`rustls`) to `addr` using `sni_host` as SNI & Host header.
pub fn https_get(
    addr: SocketAddr,
    sni_host: &str,
    path: &str,
    timeout: Duration,
) -> Result<u16> {
    let tcp = TcpStream::connect_timeout(&addr, timeout)?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;

    let server_name = ServerName::try_from(sni_host.to_string())
        .map_err(|e| anyhow!("invalid ServerName '{sni_host}': {e}"))?;
    let conn = ClientConnection::new(tls_client_config(), server_name)?;
    let mut tls = StreamOwned::new(conn, tcp);

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {sni_host}\r\nUser-Agent: rfor-e2e/1.0\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes())?;
    tls.flush()?;

    let mut resp = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    loop {
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                resp.extend_from_slice(&chunk[..n]);
                if resp.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(e) if !resp.is_empty() && e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e.into()),
        }
    }
    let (status, _) = parse_http_status_and_body(&resp)?;
    Ok(status)
}

pub fn parse_url_target(url: &str) -> Result<(bool, SocketAddr, String, String)> {
    let parsed = url::Url::parse(url).with_context(|| format!("invalid URL: {url}"))?;
    let is_https = match parsed.scheme() {
        "https" => true,
        "http" => false,
        other => bail!("unsupported URL scheme: {other}"),
    };
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("URL missing host: {url}"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| anyhow!("URL missing port: {url}"))?;
    let addr = if let Ok(ip) = host.parse::<IpAddr>() {
        SocketAddr::new(ip, port)
    } else {
        use std::net::ToSocketAddrs;
        (host.as_str(), port)
            .to_socket_addrs()?
            .find(|a| a.is_ipv4())
            .or_else(|| (host.as_str(), port).to_socket_addrs().ok()?.next())
            .ok_or_else(|| anyhow!("failed to resolve host {host}:{port}"))?
    };
    let path = if parsed.path().is_empty() {
        "/".to_string()
    } else {
        parsed.path().to_string()
    };
    Ok((is_https, addr, host, path))
}

pub fn probe_url_once(url: &str, timeout: Duration) -> Result<u16> {
    let (is_https, addr, host, path) = parse_url_target(url)?;
    if is_https {
        https_get(addr, &host, &path, timeout)
    } else {
        Ok(http_get(addr, &host, &path, timeout)?.0)
    }
}

pub fn probe_url_with_retries(url: &str, retries: usize, timeout: Duration) -> Result<u16> {
    let mut last_err = None;
    for attempt in 0..retries.max(1) {
        match probe_url_once(url, timeout) {
            Ok(code) if is_2xx_or_3xx(code) => return Ok(code),
            Ok(code) => last_err = Some(anyhow!("HTTP status {code} for {url}")),
            Err(e) => last_err = Some(e),
        }
        if attempt + 1 < retries {
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("probe_url_with_retries failed for {url}")))
}

pub fn is_2xx_or_3xx(code: u16) -> bool {
    (200..400).contains(&code)
}

pub async fn bench_url_burst(url: &str, count: usize, timeout: Duration) -> usize {
    let mut handles = Vec::with_capacity(count);
    for _ in 0..count {
        let u = url.to_string();
        handles.push(tokio::task::spawn_blocking(move || {
            probe_url_with_retries(&u, 2, timeout)
        }));
    }
    let mut ok = 0usize;
    for h in handles {
        if matches!(h.await, Ok(Ok(code)) if is_2xx_or_3xx(code)) {
            ok += 1;
        }
    }
    ok
}

pub fn build_dns_query(qname: &str, qid: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&qid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in qname.trim_end_matches('.').split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    pkt
}

/// Send a UDP DNS query and return `(rcode, ancount)`.
pub fn dns_query_once(
    server: SocketAddr,
    qname: &str,
    qid: u16,
    timeout: Duration,
) -> Result<(u8, u16)> {
    let bind_addr = if server.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let sock = UdpSocket::bind(bind_addr)?;
    sock.set_read_timeout(Some(timeout))?;
    sock.set_write_timeout(Some(timeout))?;
    let pkt = build_dns_query(qname, qid);
    sock.send_to(&pkt, server)?;
    let mut resp = [0u8; 4096];
    let (n, _) = sock.recv_from(&mut resp)?;
    if n < 12 {
        bail!("short DNS response ({n} bytes)");
    }
    let rx_qid = u16::from_be_bytes([resp[0], resp[1]]);
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    let qr = (flags >> 15) & 1;
    let rcode = (flags & 0x0f) as u8;
    if rx_qid != qid || qr != 1 {
        bail!("unexpected DNS header: qid={rx_qid:#x} flags={flags:#x}");
    }
    Ok((rcode, ancount))
}

pub fn dns_check_with_retries(
    server: SocketAddr,
    qname: &str,
    expect_rcode: u8,
    retries: usize,
    timeout: Duration,
) -> Result<()> {
    let mut last_err = None;
    for attempt in 0..retries.max(1) {
        let qid = 0x4240u16.wrapping_add(attempt as u16);
        match dns_query_once(server, qname, qid, timeout) {
            Ok((rcode, ancount)) => {
                if rcode != expect_rcode {
                    bail!("expected DNS rcode={expect_rcode} for {qname}, got {rcode} (ancount={ancount})");
                }
                if expect_rcode == 0 && ancount < 1 {
                    bail!("expected >=1 DNS answer for {qname}, got 0");
                }
                return Ok(());
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("DNS check failed for {qname}")))
}

pub async fn bench_dns_burst(
    server: SocketAddr,
    qname: &str,
    count: usize,
    timeout: Duration,
) -> usize {
    let mut handles = Vec::with_capacity(count);
    for _ in 0..count {
        let name = qname.to_string();
        handles.push(tokio::task::spawn_blocking(move || {
            dns_check_with_retries(server, &name, 0, 3, timeout)
        }));
    }
    let mut ok = 0usize;
    for h in handles {
        if matches!(h.await, Ok(Ok(()))) {
            ok += 1;
        }
    }
    ok
}

fn encode_quic_varint(x: u64) -> Vec<u8> {
    if x < 64 {
        vec![x as u8]
    } else if x < 16384 {
        ((x as u16) | 0x4000).to_be_bytes().to_vec()
    } else if x < (1 << 30) {
        ((x as u32) | 0x8000_0000).to_be_bytes().to_vec()
    } else {
        (x | 0xc000_0000_0000_0000).to_be_bytes().to_vec()
    }
}

fn build_bare_client_hello(host: &str) -> Result<Vec<u8>> {
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| anyhow!("invalid QUIC SNI host '{host}': {e}"))?;
    let mut client = ClientConnection::new(Arc::new(config), server_name)?;
    let mut record = Vec::new();
    client.write_tls(&mut record)?;
    if record.len() < 5 || record[0] != 0x16 {
        bail!("unexpected TLS ClientHello record");
    }
    let record_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() < 5 + record_len {
        bail!("truncated TLS ClientHello record");
    }
    Ok(record[5..5 + record_len].to_vec())
}

pub fn build_quic_initial_packet(sni_host: &str, version_label: &str) -> Result<Vec<u8>> {
    let (wire_version, rustls_version, first_byte) = match version_label {
        "v1" | "1" => (0x0000_0001u32, rustls::quic::Version::V1, 0xc3u8),
        "v2" | "2" => (0x6b33_43cfu32, rustls::quic::Version::V2, 0xd3u8),
        other => bail!("unsupported QUIC version '{other}', expected v1 or v2"),
    };

    let hello = build_bare_client_hello(sni_host)?;
    let dcid = b"\x83\x94\xc8\xf0\x3e\x51\x57\x08";
    let scid = b"\x01\x02\x03\x04";

    // CRYPTO frame (0x06): offset=0, length, ClientHello bytes.
    let mut payload = vec![0x06u8];
    payload.extend_from_slice(&encode_quic_varint(0));
    payload.extend_from_slice(&encode_quic_varint(hello.len() as u64));
    payload.extend_from_slice(&hello);

    let keys = TLS13_AES_128_GCM_SHA256
        .tls13()
        .ok_or_else(|| anyhow!("TLS 1.3 suite missing"))?
        .quic_suite()
        .ok_or_else(|| anyhow!("QUIC suite missing"))?
        .keys(dcid, rustls::Side::Client, rustls_version);

    let packet_number = 0u64;
    let pn = (packet_number as u32).to_be_bytes();
    let mut header = vec![first_byte];
    header.extend_from_slice(&wire_version.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(dcid);
    header.push(scid.len() as u8);
    header.extend_from_slice(scid);
    header.extend_from_slice(&encode_quic_varint(0)); // token length
    let hdr_len = header.len() + 2;

    let min_payload = 1200usize.saturating_sub(hdr_len + pn.len() + 16);
    if payload.len() < min_payload {
        payload.resize(min_payload, 0x00); // PADDING frames
    }
    header.extend_from_slice(&encode_quic_varint((pn.len() + payload.len() + 16) as u64));

    let mut ciphertext = payload;
    let aad = [header.as_slice(), pn.as_slice()].concat();
    let tag = keys
        .local
        .packet
        .encrypt_in_place(packet_number, &aad, &mut ciphertext)
        .map_err(|e| anyhow!("QUIC payload encrypt failed: {e}"))?;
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
        .map_err(|e| anyhow!("QUIC header protection failed: {e}"))?;
    packet[0] = protected_first;
    packet[hdr_len..hdr_len + 4].copy_from_slice(&protected_pn);

    Ok(packet)
}

pub fn send_quic_initial(target: SocketAddr, sni_host: &str, version_label: &str) -> Result<()> {
    let packet = build_quic_initial_packet(sni_host, version_label)?;
    let bind_addr = if target.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let sock = UdpSocket::bind(bind_addr)?;
    sock.send_to(&packet, target)?;
    println!(
        "sent QUIC {version_label} Initial for {sni_host} to {target} ({} bytes)",
        packet.len()
    );
    Ok(())
}

/// Managed `rfor` child process with log inspection and automatic cleanup on drop.
pub struct RforProcess {
    child: Option<Child>,
    pub log_path: PathBuf,
}

impl RforProcess {
    pub fn spawn(
        rfor_bin: &Path,
        config_path: &Path,
        work_dir: &Path,
        log_path: PathBuf,
        rust_log: Option<&str>,
    ) -> Result<Self> {
        let log_file = File::create(&log_path)
            .with_context(|| format!("failed to create rfor log {}", log_path.display()))?;
        let err_file = log_file.try_clone()?;

        let mut cmd = Command::new(rfor_bin);
        cmd.arg("--config")
            .arg(config_path)
            .arg("--work-dir")
            .arg(work_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(err_file));
        if let Some(filter) = rust_log {
            cmd.env("RUST_LOG", filter);
        }
        let child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn {}", rfor_bin.display()))?;
        Ok(Self {
            child: Some(child),
            log_path,
        })
    }

    pub fn pid(&self) -> u32 {
        self.child.as_ref().map(Child::id).unwrap_or(0)
    }

    pub fn is_running(&mut self) -> bool {
        match self.child.as_mut() {
            Some(c) => matches!(c.try_wait(), Ok(None)),
            None => false,
        }
    }

    pub fn read_log(&self) -> String {
        std::fs::read_to_string(&self.log_path).unwrap_or_default()
    }

    pub fn line_count(&self) -> usize {
        self.read_log().lines().count()
    }

    pub fn log_tail(&self, max_lines: usize) -> String {
        let text = self.read_log();
        let lines: Vec<&str> = text.lines().collect();
        let start = lines.len().saturating_sub(max_lines);
        lines[start..].join("\n")
    }

    pub async fn wait_for_log(&mut self, pattern: &str, timeout: Duration) -> Result<()> {
        self.wait_for_log_since(pattern, 0, timeout).await
    }

    pub async fn wait_for_log_tokens(&mut self, tokens: &[&str], timeout: Duration) -> Result<()> {
        self.wait_for_log_tokens_since(tokens, 0, timeout).await
    }

    pub async fn wait_for_log_tokens_since(
        &mut self,
        tokens: &[&str],
        start_line: usize,
        timeout: Duration,
    ) -> Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            let content = self.read_log();
            if content
                .lines()
                .skip(start_line)
                .any(|line| tokens.iter().all(|tok| line.contains(tok)))
            {
                return Ok(());
            }
            if !self.is_running() {
                bail!(
                    "rfor exited before logging {tokens:?}. Log tail:\n{}",
                    self.log_tail(120)
                );
            }
            if Instant::now() >= deadline {
                bail!(
                    "timed out waiting for rfor log {tokens:?}. Log tail:\n{}",
                    self.log_tail(120)
                );
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    pub async fn wait_for_log_since(
        &mut self,
        pattern: &str,
        start_line: usize,
        timeout: Duration,
    ) -> Result<()> {
        self.wait_for_log_tokens_since(&[pattern], start_line, timeout)
            .await
    }

    pub async fn stop_sigterm(&mut self, timeout: Duration) -> Result<()> {
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        #[cfg(unix)]
        unsafe {
            let _ = nix::libc::kill(child.id() as i32, nix::libc::SIGTERM);
        }
        let deadline = Instant::now() + timeout;
        loop {
            if child.try_wait()?.is_some() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                bail!(
                    "rfor did not exit within {:?} after SIGTERM. Log tail:\n{}",
                    timeout,
                    self.log_tail(80)
                );
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub async fn kill_sigkill(&mut self) -> Result<()> {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        Ok(())
    }
}

impl Drop for RforProcess {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            #[cfg(unix)]
            unsafe {
                let _ = nix::libc::kill(child.id() as i32, nix::libc::SIGTERM);
            }
            for _ in 0..20 {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
