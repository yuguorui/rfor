#![allow(dead_code)]

use std::fs;
use std::io::Read;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use super::probes::{
    bench_dns_burst, bench_url_burst, dns_check_with_retries, http_get, https_get, is_2xx_or_3xx,
    probe_url_with_retries, send_quic_initial, RforProcess,
};
use super::servers::{OriginEndpoints, SERVER_FIRST_BODY};

/// Thin OS-specific hooks for the shared `local-traffic: true` end-to-end test engine.
pub trait LocalTrafficPlatform {
    fn name(&self) -> &'static str;
    fn ready_log_marker(&self) -> &'static str;
    fn upstream_yaml(&self) -> String;
    fn rfor_yaml(&self, endpoints: &OriginEndpoints, ports: &str, udp_enabled: bool) -> String;
    fn is_backend_ready(&self, require_active: bool) -> bool;
    fn verify_clean(&mut self, ignore_default_flags: bool) -> Result<()>;

    fn assert_bypass_post_setup(&self, _endpoints: &OriginEndpoints) -> Result<()> {
        Ok(())
    }

    fn check_icmp_passthrough(&self, _endpoints: &OriginEndpoints) -> Result<()> {
        Ok(())
    }
}

pub fn render_shared_rfor_yaml(
    extra_top: &str,
    mode: &str,
    extra_intercept: &str,
    endpoints: &OriginEndpoints,
    ports: &str,
    udp_enabled: bool,
) -> String {
    let bypass_v4 = &endpoints.bypass_v4;
    format!(
        r#"debug: true
{extra_top}udp-enabled: {udp_enabled}
udp-timeout: 30
drop-reply:
  dns: nxdomain
traffic-intercept:
  mode: {mode}
  local-traffic: true
  ports: {ports}
{extra_intercept}  bypass-cidrs:
    - "{bypass_v4}/32"
    - "30.0.0.0/8"
    - "2001:db8:cafe::/48"
outbounds:
  - name: DIRECT
  - name: PROXY
    url: socks5://127.0.0.1:11081
  - name: DROP
    url: drop://0.0.0.0
rules:
  - DEFAULT,,DIRECT
  - IP-CIDR,{bypass_v4}/32,DROP
  - DOMAIN,one.one.one.one,PROXY
  - DOMAIN,quic-v1.test,PROXY
  - DOMAIN,quic-v2.test,PROXY
  - DOMAIN,blocked.test,DROP
"#
    )
}

pub async fn start_local_rfor<P: LocalTrafficPlatform>(
    platform: &P,
    rfor_bin: &Path,
    conf: &Path,
    work_dir: &Path,
    log_path: PathBuf,
    filter: &str,
    require_active: bool,
) -> Result<RforProcess> {
    let mut proc = RforProcess::spawn(rfor_bin, conf, work_dir, log_path, Some(filter))?;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if !proc.is_running() {
            bail!(
                "{} rfor exited early:\n{}",
                platform.name(),
                proc.log_tail(100)
            );
        }
        let has_log = proc.read_log().contains(platform.ready_log_marker());
        if has_log && platform.is_backend_ready(require_active) {
            return Ok(proc);
        }
        if Instant::now() >= deadline {
            bail!(
                "{} rfor failed to become ready:\n{}",
                platform.name(),
                proc.log_tail(100)
            );
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

pub async fn stop_and_verify_clean<P: LocalTrafficPlatform>(
    platform: &mut P,
    proc: &mut RforProcess,
    ignore_default_flags: bool,
) -> Result<()> {
    proc.stop_sigterm(Duration::from_secs(10)).await?;
    platform
        .verify_clean(ignore_default_flags)
        .with_context(|| format!("rfor shutdown log tail:\n{}", proc.log_tail(80)))
}

pub fn assert_server_first_tcp(primary_ip: &str) -> Result<()> {
    let addr: SocketAddr = format!("{primary_ip}:18081").parse()?;
    let timeout = Duration::from_secs(8);
    let mut sock = TcpStream::connect_timeout(&addr, timeout)?;
    sock.set_read_timeout(Some(timeout))?;
    let mut buf = [0u8; 128];
    let n = sock.read(&mut buf)?;
    let expected = std::str::from_utf8(SERVER_FIRST_BODY).unwrap().trim();
    let got = String::from_utf8_lossy(&buf[..n]).trim().to_string();
    if got != expected {
        bail!("unexpected server-first TCP banner from {addr}: {got:?}");
    }
    Ok(())
}

/// Shared end-to-end `local-traffic: true` test suite used across Linux (`tproxy`),
/// FreeBSD (`ipfw`), and macOS (`utun`).
///
/// Returns the running loopback `SOCKS5` upstream `RforProcess` so callers with
/// platform-specific follow-up checks can reuse it before stopping it.
pub async fn run_shared_local_traffic_suite<P: LocalTrafficPlatform>(
    rfor_bin: &Path,
    work_dir: &Path,
    endpoints: &OriginEndpoints,
    platform: &mut P,
) -> Result<RforProcess> {
    let os_name = platform.name();
    let primary_ip = &endpoints.primary_v4;
    let bypass_ip = &endpoints.bypass_v4;
    let dns_ip = &endpoints.dns_v4;
    let tcp_url = std::env::var("RFOR_TCP_URL").unwrap_or_else(|_| endpoints.https_url());
    let bypass_url = endpoints.bypass_https_url();
    let dns_server_raw =
        std::env::var("RFOR_DNS_SERVER").unwrap_or_else(|_| dns_ip.clone());
    let dns_server: SocketAddr = dns_server_raw
        .parse()
        .or_else(|_| format!("{dns_server_raw}:53").parse())?;
    let dns_name = std::env::var("RFOR_DNS_NAME").unwrap_or_else(|_| "example.com".to_string());

    let primary_ports = if endpoints.is_deterministic() {
        "[80, 443, 53, 18081]"
    } else {
        "[80, 443, 53]"
    };

    let upstream_conf = work_dir.join("upstream.yaml");
    fs::write(&upstream_conf, platform.upstream_yaml())?;
    let mut upstream = RforProcess::spawn(
        rfor_bin,
        &upstream_conf,
        work_dir,
        work_dir.join("upstream.log"),
        None,
    )?;
    upstream
        .wait_for_log("socks5 listen: 127.0.0.1:11081", Duration::from_secs(10))
        .await?;
    println!("PASS: [{os_name}] upstream loopback SOCKS5 listener is up");

    let conf = work_dir.join("rfor.yaml");
    fs::write(&conf, platform.rfor_yaml(endpoints, primary_ports, true))?;

    let log_path = work_dir.join("rfor.log");
    let mut proc = start_local_rfor(
        platform,
        rfor_bin,
        &conf,
        work_dir,
        log_path.clone(),
        "rfor=info",
        true,
    )
    .await?;
    println!("PASS: [{os_name}] local-traffic interception is active");

    // 1. bypass-cidrs verification (<bypass_ip>/32 has an IP-CIDR DROP rule, so it only succeeds if bypassed)
    platform.assert_bypass_post_setup(endpoints)?;
    let bypass_code = probe_url_with_retries(&bypass_url, 3, Duration::from_secs(8))?;
    if proc
        .read_log()
        .lines()
        .any(|l| l.contains(bypass_ip) && l.contains(":443") && l.contains("-> Outbound("))
    {
        bail!("[{os_name}] bypassed host {bypass_ip}:443 unexpectedly evaluated RouteTable");
    }
    dns_check_with_retries(
        format!("{bypass_ip}:53").parse()?,
        &dns_name,
        0,
        3,
        Duration::from_secs(4),
    )?;
    if proc
        .read_log()
        .lines()
        .any(|l| l.contains(bypass_ip) && l.contains(":53") && l.contains("-> Outbound("))
    {
        bail!("[{os_name}] bypassed UDP {bypass_ip}:53 unexpectedly evaluated RouteTable");
    }
    println!("PASS: [{os_name}] bypass-cidrs bypassed RouteTable for TCP and UDP ({bypass_code})");

    // 2. Concurrent HTTPS -> DIRECT (plus server-first TCP on deterministic origins)
    let burst_ok = bench_url_burst(&tcp_url, 4, Duration::from_secs(10)).await;
    if burst_ok != 4 {
        bail!("[{os_name}] local TCP burst succeeded {burst_ok}/4");
    }
    println!("PASS: [{os_name}] local TCP HTTPS burst ({burst_ok}/4)");

    if endpoints.is_deterministic() {
        assert_server_first_tcp(primary_ip)?;
        println!("PASS: [{os_name}] local server-first TCP (:18081) succeeded");
    }

    // 3. HTTP Host & TLS SNI sniffing -> loopback SOCKS5 PROXY
    let (http_code, _) = http_get(
        format!("{primary_ip}:80").parse()?,
        "one.one.one.one",
        "/",
        Duration::from_secs(10),
    )?;
    if !is_2xx_or_3xx(http_code) {
        bail!("[{os_name}] HTTP Host sniffed request returned {http_code}");
    }
    proc.wait_for_log_tokens(
        &[
            "one.one.one.one:80",
            primary_ip,
            "[http] -> Outbound(PROXY)",
        ],
        Duration::from_secs(5),
    )
    .await?;
    println!("PASS: [{os_name}] HTTP Host sniffing routed through loopback SOCKS5 ({http_code})");

    let tls_code = https_get(
        format!("{primary_ip}:443").parse()?,
        "one.one.one.one",
        "/",
        Duration::from_secs(10),
    )?;
    if !is_2xx_or_3xx(tls_code) {
        bail!("[{os_name}] TLS SNI sniffed request returned {tls_code}");
    }
    proc.wait_for_log("[tls] -> Outbound(PROXY)", Duration::from_secs(5))
        .await?;
    println!("PASS: [{os_name}] TLS SNI sniffing routed through loopback SOCKS5 ({tls_code})");

    // 4. 0-byte UDP & direct-listener UDP resilience + concurrent UDP DNS -> DIRECT
    {
        let probe_sock = std::net::UdpSocket::bind("0.0.0.0:0")?;
        let _ = probe_sock.send_to(&[], dns_server);
        let _ = probe_sock.send_to(&[], "127.0.0.1:15080");
        let _ = probe_sock.send_to(b"no-origdst-cmsg", "127.0.0.1:15080");
    }
    let dns_burst_ok = bench_dns_burst(dns_server, &dns_name, 4, Duration::from_secs(3)).await;
    if dns_burst_ok < 3 {
        bail!("[{os_name}] local UDP DNS burst succeeded {dns_burst_ok}/4, need at least 3");
    }
    println!("PASS: [{os_name}] local UDP DNS burst ({dns_burst_ok}/4)");

    // 5. DNS sniffing -> SOCKS5 UDP ASSOCIATE & DROP -> NXDOMAIN
    let dns_ip_str = dns_server.ip().to_string();
    dns_check_with_retries(dns_server, "one.one.one.one", 0, 3, Duration::from_secs(4))?;
    proc.wait_for_log_tokens(
        &["one.one.one.one:53", &dns_ip_str, "[dns] -> Outbound(PROXY)"],
        Duration::from_secs(5),
    )
    .await?;
    println!("PASS: [{os_name}] DNS query sniffed and relayed via SOCKS5 UDP ASSOCIATE");

    dns_check_with_retries(dns_server, "blocked.test", 3, 3, Duration::from_secs(4))?;
    proc.wait_for_log_tokens(
        &["blocked.test:53", &dns_ip_str, "[dns] -> Outbound(DROP)"],
        Duration::from_secs(5),
    )
    .await?;
    println!("PASS: [{os_name}] DROP outbound answered blocked.test with NXDOMAIN");

    // 6. Optional ICMP passthrough hook
    platform.check_icmp_passthrough(endpoints)?;

    // 7. QUIC v1 & v2 Initial SNI sniffing -> PROXY
    let quic_target: SocketAddr = format!("{primary_ip}:443").parse()?;
    send_quic_initial(quic_target, "quic-v1.test", "v1")?;
    send_quic_initial(quic_target, "quic-v2.test", "v2")?;
    proc.wait_for_log_tokens(
        &["quic-v1.test:443", primary_ip, "[quic-v1] -> Outbound(PROXY)"],
        Duration::from_secs(5),
    )
    .await?;
    proc.wait_for_log_tokens(
        &["quic-v2.test:443", primary_ip, "[quic-v2] -> Outbound(PROXY)"],
        Duration::from_secs(5),
    )
    .await?;
    println!("PASS: [{os_name}] QUIC v1 and QUIC v2 Initial SNI sniffing routed to PROXY");

    // 8. Verify upstream SOCKS5 observed both TCP and UDP flows, then clean SIGTERM teardown
    let up_log = upstream.read_log();
    let has_up_tcp = up_log.contains("-> one.one.one.one:443");
    let has_up_udp = up_log
        .lines()
        .any(|l| l.contains("DGRAM ->") && l.contains(&dns_ip_str) && l.contains(":53"));
    if !has_up_tcp || !has_up_udp {
        bail!("[{os_name}] upstream SOCKS5 log missing expected TCP or UDP flows:\n{up_log}");
    }
    println!("PASS: [{os_name}] upstream SOCKS5 observed both TCP and UDP flows");

    stop_and_verify_clean(platform, &mut proc, false).await?;
    println!("PASS: [{os_name}] SIGTERM cleaned interception rules/routes cleanly");

    // 9. Non-intercepted TCP (:80) + UDP (:53) port bypass (`ports: [443]`) and `udp-enabled: false`
    let port_bypass_conf = work_dir.join("rfor-port-bypass.yaml");
    fs::write(&port_bypass_conf, platform.rfor_yaml(endpoints, "[443]", true))?;
    let mut port_proc = start_local_rfor(
        platform,
        rfor_bin,
        &port_bypass_conf,
        work_dir,
        log_path.clone(),
        "rfor=debug",
        true,
    )
    .await?;
    let (non_port_code, _) = http_get(
        format!("{primary_ip}:80").parse()?,
        "one.one.one.one",
        "/",
        Duration::from_secs(10),
    )?;
    if !is_2xx_or_3xx(non_port_code) {
        bail!("[{os_name}] non-intercepted TCP port 80 failed ({non_port_code})");
    }
    dns_check_with_retries(dns_server, "one.one.one.one", 0, 3, Duration::from_secs(4))?;
    let port_log = port_proc.read_log();
    if port_log.contains("one.one.one.one:80") || port_log.contains("one.one.one.one:53") {
        bail!("[{os_name}] non-intercepted TCP :80 or UDP :53 unexpectedly entered RouteTable:\n{port_log}");
    }
    stop_and_verify_clean(platform, &mut port_proc, false).await?;
    println!("PASS: [{os_name}] non-intercepted TCP :80 and UDP :53 bypassed RouteTable ({non_port_code})");

    let udp_disabled_conf = work_dir.join("rfor-udp-disabled.yaml");
    fs::write(
        &udp_disabled_conf,
        platform.rfor_yaml(endpoints, primary_ports, false),
    )?;
    let mut udp_dis_proc = start_local_rfor(
        platform,
        rfor_bin,
        &udp_disabled_conf,
        work_dir,
        log_path,
        "rfor=debug",
        true,
    )
    .await?;
    dns_check_with_retries(dns_server, "one.one.one.one", 0, 3, Duration::from_secs(4))?;
    if udp_dis_proc.read_log().contains("one.one.one.one:53") {
        bail!("[{os_name}] udp-enabled: false unexpectedly evaluated UDP RouteTable");
    }
    stop_and_verify_clean(platform, &mut udp_dis_proc, false).await?;
    println!("PASS: [{os_name}] udp-enabled: false bypassed UDP interception cleanly");

    Ok(upstream)
}
