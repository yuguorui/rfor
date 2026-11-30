#![allow(dead_code)]

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::Duration;

use anyhow::{bail, Result};

use super::local_traffic::assert_server_first_tcp;
use super::probes::{
    build_dns_query, dns_check_with_retries, http_get, https_get, is_2xx_or_3xx, probe_url_once,
    send_quic_initial,
};
use super::servers::OriginEndpoints;

/// Render the shared `local-traffic: false` gateway `rfor.yaml` used across Linux, FreeBSD,
/// OpenBSD, and macOS forwarded-traffic suites.
pub fn render_shared_forwarded_yaml(
    extra_top: &str,
    mode: &str,
    extra_intercept: &str,
    endpoints: &OriginEndpoints,
    udp_fullcone: bool,
    extra_direct_outbound: &str,
) -> String {
    let ports = if endpoints.is_deterministic() {
        "[80, 443, 53, 9001, 18081]"
    } else {
        "[80, 443, 53, 9001]"
    };
    let bypass_v4 = &endpoints.bypass_v4;
    let udp_proxy_v4 = &endpoints.udp_proxy_v4;
    let udp_proxy_v6 = &endpoints.udp_proxy_v6;

    format!(
        r#"debug: true
{extra_top}udp-enabled: true
udp-timeout: 30
udp-fullcone: {udp_fullcone}
drop-reply:
  dns: nxdomain
traffic-intercept:
  mode: {mode}
  local-traffic: false
  ports: {ports}
{extra_intercept}  bypass-cidrs:
    - "{bypass_v4}/32"
    - "30.0.0.0/8"
    - "2001:db8:cafe::/48"
outbounds:
  - name: DIRECT
{extra_direct_outbound}  - name: PROXY
    url: socks5://127.0.0.1:11081
  - name: DROP
    url: drop://0.0.0.0
rules:
  - DEFAULT,,DIRECT
  - IP-CIDR,{bypass_v4}/32,DROP
  - IP-CIDR,{udp_proxy_v4}/32,PROXY
  - IP-CIDR,{udp_proxy_v6}/128,PROXY
  - DOMAIN,one.one.one.one,PROXY
  - DOMAIN,quic-v1.test,PROXY
  - DOMAIN,quic-v2.test,PROXY
  - DOMAIN,blocked.test,DROP
"#
    )
}

/// Shared forwarded-traffic client probe phases (`https-probe`, `main`, `fullcone`),
/// executed identically on the Client VM across Linux, FreeBSD, OpenBSD, and macOS!
pub fn run_forwarded_client_phase(phase: &str, endpoints: &OriginEndpoints) -> Result<()> {
    let primary_ip = &endpoints.primary_v4;
    let bypass_ip = &endpoints.bypass_v4;
    let dns_ip = &endpoints.dns_v4;
    let v4_direct = endpoints.udp_direct_v4.as_str();
    let v4_proxy = endpoints.udp_proxy_v4.as_str();
    let v6_direct = endpoints.udp_direct_v6.as_str();
    let v6_proxy = endpoints.udp_proxy_v6.as_str();

    match phase {
        "https-probe" => {
            let target: SocketAddr = format!("{primary_ip}:443").parse()?;
            let mut ok = false;
            let mut last_code = 0u16;
            for attempt in 0..3 {
                if let Ok(code) = https_get(target, primary_ip, "/", Duration::from_secs(12)) {
                    last_code = code;
                    if is_2xx_or_3xx(code) {
                        ok = true;
                        break;
                    }
                }
                if attempt + 1 < 3 {
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
            if !ok {
                bail!("HTTPS probe to {primary_ip}:443 returned {last_code}");
            }
        }
        "main" => {
            // 1. bypass-cidrs check (<bypass_ip>/32 has IP-CIDR DROP rule, must bypass RouteTable)
            let b_code = probe_url_once(&endpoints.bypass_https_url(), Duration::from_secs(10))?;
            if !is_2xx_or_3xx(b_code) {
                bail!("forwarded client bypass HTTPS returned {b_code}");
            }
            dns_check_with_retries(
                format!("{bypass_ip}:53").parse()?,
                "example.com",
                0,
                3,
                Duration::from_secs(4),
            )?;

            // 2. TCP DIRECT HTTPS + HTTP Host PROXY + TLS SNI PROXY (+ server-first TCP)
            let c_tcp = probe_url_once(&endpoints.https_url(), Duration::from_secs(10))?;
            if !is_2xx_or_3xx(c_tcp) {
                bail!("forwarded client HTTPS returned {c_tcp}");
            }
            let (c_http, _) = http_get(
                format!("{primary_ip}:80").parse()?,
                "one.one.one.one",
                "/",
                Duration::from_secs(10),
            )?;
            if !is_2xx_or_3xx(c_http) {
                bail!("forwarded client HTTP Host returned {c_http}");
            }
            let c_tls = https_get(
                format!("{primary_ip}:443").parse()?,
                "one.one.one.one",
                "/",
                Duration::from_secs(10),
            )?;
            if !is_2xx_or_3xx(c_tls) {
                bail!("forwarded client TLS SNI returned {c_tls}");
            }
            if endpoints.is_deterministic() {
                assert_server_first_tcp(primary_ip)?;
            }

            // 3. UDP DNS DIRECT, SOCKS5 UDP ASSOCIATE PROXY, and DROP -> NXDOMAIN
            let dns_srv: SocketAddr = format!("{dns_ip}:53").parse()?;
            dns_check_with_retries(dns_srv, "example.com", 0, 3, Duration::from_secs(4))?;
            dns_check_with_retries(dns_srv, "one.one.one.one", 0, 3, Duration::from_secs(4))?;
            dns_check_with_retries(dns_srv, "blocked.test", 3, 3, Duration::from_secs(4))?;

            // 4. QUIC v1 & v2 Initial SNI
            let quic_dst: SocketAddr = format!("{primary_ip}:443").parse()?;
            send_quic_initial(quic_dst, "quic-v1.test", "v1")?;
            send_quic_initial(quic_dst, "quic-v2.test", "v2")?;

            // 5. Dual-stack near-MTU multi-packet UDP streams (DIRECT & PROXY)
            for (ip_str, payload_size) in [
                (v4_direct, 1300usize),
                (v4_proxy, 1300usize),
                (v6_direct, 1250usize),
                (v6_proxy, 1250usize),
            ] {
                let ip: IpAddr = ip_str.parse()?;
                let dst = SocketAddr::new(ip, 9001);
                let bind = if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
                let sock = UdpSocket::bind(bind)?;
                sock.set_read_timeout(Some(Duration::from_secs(4)))?;
                // Verify 0-byte UDP datagrams neither crash rfor nor poison the 4-tuple session.
                sock.send_to(&[], dst)?;
                let mut rx = [0u8; 65535];
                for i in 0..8usize {
                    let tag = format!("{i:04}:");
                    let mut body = tag.into_bytes();
                    for j in 0..(payload_size - 5) {
                        body.push(((i + j) % 251) as u8);
                    }
                    let mut req = b"ECHO:".to_vec();
                    req.extend_from_slice(&body);
                    sock.send_to(&req, dst)?;
                    let (n, peer) = sock.recv_from(&mut rx)?;
                    let mut exp = b"OK:".to_vec();
                    exp.extend_from_slice(&body);
                    if &rx[..n] != exp.as_slice() || peer != dst {
                        bail!("UDP echo mismatch for {dst} seq={i} (peer={peer}, len={n})");
                    }
                }
            }

            // 6. IPv6 DNS DROP -> NXDOMAIN
            let dns_v6_dst = SocketAddr::new(v6_direct.parse()?, 53);
            let dns_sock = UdpSocket::bind("[::]:0")?;
            dns_sock.set_read_timeout(Some(Duration::from_secs(3)))?;
            let q = build_dns_query("blocked.test", 0x6262);
            dns_sock.send_to(&q, dns_v6_dst)?;
            let mut rx = [0u8; 512];
            let (n, _) = dns_sock.recv_from(&mut rx)?;
            if n < 12 || u16::from_be_bytes([rx[0], rx[1]]) != 0x6262 || (rx[3] & 0x0f) != 3 {
                bail!("expected IPv6 NXDOMAIN reply");
            }

            // 7. Symmetric UDP rejection (secondary port :9002 dropped while `udp-fullcone: false`)
            std::thread::scope(|scope| -> Result<()> {
                let cases = [
                    (v4_direct, b"CONE:sym4".as_slice()),
                    (v4_proxy, b"CONE:sym4proxy".as_slice()),
                    (v6_direct, b"CONE:sym6".as_slice()),
                    (v6_proxy, b"CONE:sym6proxy".as_slice()),
                ];
                let mut handles = Vec::with_capacity(cases.len());
                for (ip_str, label) in cases {
                    handles.push(scope.spawn(move || -> Result<()> {
                        let ip: IpAddr = ip_str.parse()?;
                        let dst = SocketAddr::new(ip, 9001);
                        let bind = if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
                        let s = UdpSocket::bind(bind)?;
                        s.set_read_timeout(Some(Duration::from_millis(600)))?;
                        s.send_to(label, dst)?;
                        let mut buf = [0u8; 512];
                        if s.recv_from(&mut buf).is_ok() {
                            bail!("expected symmetric drop from {ip}:9002");
                        }
                        Ok(())
                    }));
                }
                for h in handles {
                    h.join().map_err(|_| anyhow::anyhow!("symmetric UDP check thread panicked"))??;
                }
                Ok(())
            })?;
        }
        "fullcone" => {
            for (ip_str, tag) in [
                (v4_direct, b"fc4".as_slice()),
                (v4_proxy, b"fc4proxy".as_slice()),
                (v6_direct, b"fc6".as_slice()),
                (v6_proxy, b"fc6proxy".as_slice()),
            ] {
                let ip: IpAddr = ip_str.parse()?;
                let dst = SocketAddr::new(ip, 9001);
                let exp_peer = SocketAddr::new(ip, 9002);
                let bind = if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
                let s = UdpSocket::bind(bind)?;
                s.set_read_timeout(Some(Duration::from_secs(4)))?;
                let mut req = b"CONE:".to_vec();
                req.extend_from_slice(tag);
                s.send_to(&req, dst)?;
                let mut buf = [0u8; 512];
                let (n, peer) = s.recv_from(&mut buf)?;
                let mut exp = b"CONE_OK:".to_vec();
                exp.extend_from_slice(tag);
                if &buf[..n] != exp.as_slice() || peer != exp_peer {
                    bail!("fullcone mismatch for {ip}: peer={peer}");
                }
            }
        }
        other => bail!("unknown RFOR_FWD_PHASE: {other}"),
    }
    Ok(())
}

/// Shared gateway log assertions after `run_forwarded_client_phase("main", endpoints)`.
///
/// Works identically across Unix `TPROXY` (`[::ffff:x.x.x.x]:port` or `x.x.x.x:port`)
/// and macOS `utun` (`x.x.x.x:port`).
pub fn assert_forwarded_gateway_logs(
    os_name: &str,
    client_v4: &str,
    endpoints: &OriginEndpoints,
    gw_log: &str,
    up_log: &str,
) -> Result<()> {
    let primary_ip = &endpoints.primary_v4;
    let bypass_ip = &endpoints.bypass_v4;
    let dns_ip = &endpoints.dns_v4;
    let v4_direct = &endpoints.udp_direct_v4;
    let v4_proxy = &endpoints.udp_proxy_v4;
    let v6_direct = &endpoints.udp_direct_v6;
    let v6_proxy = &endpoints.udp_proxy_v6;

    if gw_log
        .lines()
        .any(|l| l.contains(bypass_ip) && l.contains("-> Outbound("))
    {
        bail!(
            "[{os_name}] bypassed forwarded destination {bypass_ip} unexpectedly entered RouteTable:\n{gw_log}"
        );
    }

    let assert_tokens = |tokens: &[&str], desc: &str| -> Result<()> {
        if !gw_log
            .lines()
            .any(|l| tokens.iter().all(|t| l.contains(t)))
        {
            bail!("[{os_name}] gateway log missing {desc} {tokens:?}:\n{gw_log}");
        }
        Ok(())
    };

    assert_tokens(
        &[client_v4, "STREAM ->", primary_ip, ":443", "-> Outbound(DIRECT)"],
        "forwarded TCP DIRECT",
    )?;
    assert_tokens(
        &[
            client_v4,
            "STREAM -> one.one.one.one:80",
            primary_ip,
            "[http] -> Outbound(PROXY)",
        ],
        "forwarded HTTP PROXY",
    )?;
    assert_tokens(
        &[client_v4, "STREAM -> one.one.one.one:443", "[tls] -> Outbound(PROXY)"],
        "forwarded TLS PROXY",
    )?;
    assert_tokens(
        &[
            client_v4,
            "DGRAM -> example.com:53",
            dns_ip,
            "[dns] -> Outbound(DIRECT)",
        ],
        "forwarded UDP DNS DIRECT",
    )?;
    assert_tokens(
        &[
            client_v4,
            "DGRAM -> one.one.one.one:53",
            dns_ip,
            "[dns] -> Outbound(PROXY)",
        ],
        "forwarded UDP DNS PROXY",
    )?;
    assert_tokens(
        &[
            client_v4,
            "DGRAM -> blocked.test:53",
            dns_ip,
            "[dns] -> Outbound(DROP)",
        ],
        "forwarded UDP DNS DROP",
    )?;
    assert_tokens(
        &[
            client_v4,
            "DGRAM -> quic-v1.test:443",
            primary_ip,
            "[quic-v1] -> Outbound(PROXY)",
        ],
        "forwarded QUIC v1 PROXY",
    )?;
    assert_tokens(
        &[
            client_v4,
            "DGRAM -> quic-v2.test:443",
            primary_ip,
            "[quic-v2] -> Outbound(PROXY)",
        ],
        "forwarded QUIC v2 PROXY",
    )?;
    assert_tokens(
        &[client_v4, "DGRAM ->", v4_direct, ":9001", "-> Outbound(DIRECT)"],
        "IPv4 UDP DIRECT stream",
    )?;
    assert_tokens(
        &[client_v4, "DGRAM ->", v4_proxy, ":9001", "-> Outbound(PROXY)"],
        "IPv4 UDP PROXY stream",
    )?;
    assert_tokens(
        &["DGRAM ->", &format!("[{v6_direct}]:9001"), "-> Outbound(DIRECT)"],
        "IPv6 UDP DIRECT stream",
    )?;
    assert_tokens(
        &["DGRAM ->", &format!("[{v6_proxy}]:9001"), "-> Outbound(PROXY)"],
        "IPv6 UDP PROXY stream",
    )?;
    assert_tokens(
        &[
            "DGRAM -> blocked.test:53",
            &format!("[{v6_direct}]:53"),
            "[dns] -> Outbound(DROP)",
        ],
        "IPv6 UDP DNS DROP",
    )?;

    let has_up_v4_udp = up_log
        .lines()
        .any(|l| l.contains("DGRAM ->") && l.contains(v4_proxy) && l.contains(":9001"));
    let has_up_v6_udp = up_log.contains(&format!("DGRAM -> [{v6_proxy}]:9001"));
    if !has_up_v4_udp || !has_up_v6_udp {
        bail!("[{os_name}] upstream SOCKS5 log missing IPv4/IPv6 UDP PROXY streams:\n{gw_log}\n{up_log}");
    }
    Ok(())
}

/// Concurrent UDP DNS `bind_range` + `divert-reply` stress & bypass verification from LAN client.
pub async fn run_openbsd_client_stress(ep: &OriginEndpoints) -> Result<()> {
    super::probes::dns_check_with_retries(
        format!("{}:53", ep.bypass_v4).parse()?,
        "example.com",
        0,
        3,
        Duration::from_secs(4),
    )?;
    super::probes::probe_url_with_retries(&ep.bypass_https_url(), 3, Duration::from_secs(6))?;
    // Also exercise intercepted TCP :443 under `bind_range` + `divert-reply`!
    let tcp_ok = super::probes::bench_url_burst(&ep.https_url(), 4, Duration::from_secs(8)).await;
    if tcp_ok != 4 {
        bail!("OpenBSD bind_range intercepted TCP HTTPS succeeded {tcp_ok}/4");
    }
    {
        let dst6 = SocketAddr::new(ep.udp_direct_v6.parse()?, 9001);
        let sock6 = UdpSocket::bind("[::]:0")?;
        sock6.set_read_timeout(Some(Duration::from_secs(4)))?;
        sock6.send_to(b"ECHO:bypass6", dst6)?;
        let mut rx = [0u8; 64];
        let (n, peer) = sock6.recv_from(&mut rx)?;
        if &rx[..n] != b"OK:bypass6" || peer != dst6 {
            bail!("IPv6 bypassed UDP echo failed under bind_range: peer={peer}, n={n}");
        }
    }

    let server: SocketAddr = std::env::var("RFOR_STRESS_SERVER")
        .unwrap_or_else(|_| format!("{}:53", ep.dns_v4))
        .parse()?;
    let count: usize = std::env::var("RFOR_CLIENT_STRESS_COUNT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(64);
    let iterations: usize = std::env::var("RFOR_CLIENT_STRESS_ITERATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2);

    let mut total_ok = 0usize;
    for iter in 0..iterations {
        let mut handles = Vec::with_capacity(count);
        for q in 1..=count {
            let qname = format!("q{q}.example.com");
            let qid = ((iter as u16) << 8) ^ (q as u16);
            handles.push(tokio::task::spawn_blocking(move || {
                super::probes::dns_query_once(server, &qname, qid, Duration::from_secs(3))
            }));
        }
        for h in handles {
            if let Ok(Ok((0, an))) = h.await {
                if an >= 1 {
                    total_ok += 1;
                }
            }
        }
    }
    println!(
        "OpenBSD client stress finished ({iterations} iterations x {count} concurrent queries, ok={total_ok})"
    );
    if total_ok == 0 {
        bail!("OpenBSD client stress received zero valid DNS replies from {server}");
    }
    Ok(())
}
