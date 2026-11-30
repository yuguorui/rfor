//! Unified Docker + QEMU end-to-end integration and soak tests for Linux (`TPROXY` & `REDIRECT`).
//!
//! Boots a disposable Linux QEMU `Gateway` VM alongside the container's `client-lan` network
//! namespace and deterministic dual-stack Origin Suite, exercising:
//! 1. Shared `local-traffic: true` suite (`TPROXY`, `bypass-cidrs`, TCP/HTTP/TLS/Server-First/DNS/QUIC,
//!    ICMP passthrough, port bypass, `udp-enabled: false`, and restart soak);
//! 2. Linux-specific `TPROXY` & `REDIRECT` checks (`REDIRECT` NAT mode, domain/IP routing,
//!    and deleted-rule non-reconciliation);
//! 3. Shared `forwarded_traffic` suite (`client-lan -> Gateway`, `local-traffic: false`, dual-stack
//!    IPv4+IPv6 UDP, symmetric rejection, `SIGHUP` hot-reload to `udp-fullcone: true`, and clean `SIGTERM` teardown);
//! 4. Sustained `/proc` RSS/FD/UDP-socket leak soak (`linux_qemu_soak`).

use std::fs;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};

use crate::common::local_traffic::{
    assert_server_first_tcp, render_shared_rfor_yaml, run_shared_local_traffic_suite,
    LocalTrafficPlatform,
};
use crate::common::probes::{bench_url_burst, http_get, RforProcess};
use crate::common::servers::{OriginEndpoints, HTTP_BODY};

fn run_cmd_ok(bin: &str, args: &[&str]) -> bool {
    Command::new(bin)
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn run_cmd_stdout(bin: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(bin)
        .args(args)
        .output()
        .with_context(|| format!("failed to run {bin} {}", args.join(" ")))?;
    if !out.status.success() {
        bail!(
            "{bin} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn assert_tproxy_rules(local_traffic: bool, proxy_chain: &str, mark_chain: &str) -> Result<()> {
    if !run_cmd_ok(
        "iptables",
        &[
            "--wait",
            "5",
            "--table",
            "mangle",
            "--list-rules",
            proxy_chain,
        ],
    ) {
        bail!("TPROXY proxy chain {proxy_chain} is missing");
    }
    if local_traffic
        && !run_cmd_ok(
            "iptables",
            &[
                "--wait",
                "5",
                "--table",
                "mangle",
                "--check",
                "OUTPUT",
                "--jump",
                mark_chain,
            ],
        )
    {
        bail!("TPROXY OUTPUT jump to {mark_chain} is missing");
    }
    let rules = run_cmd_stdout("ip", &["rule", "show"])?;
    if !rules.contains("fwmark 0xff42 lookup 66") {
        bail!("TPROXY policy rule is missing:\n{rules}");
    }
    let routes = run_cmd_stdout("ip", &["route", "show", "table", "66"])?;
    if !routes.contains("local default dev lo") {
        bail!("TPROXY local route in table 66 is missing:\n{routes}");
    }
    Ok(())
}

fn assert_tproxy_cleanup(proxy_chain: &str, mark_chain: &str) -> Result<()> {
    if run_cmd_ok(
        "iptables",
        &[
            "--wait",
            "5",
            "--table",
            "mangle",
            "--list-rules",
            proxy_chain,
        ],
    ) {
        bail!("TPROXY proxy chain {proxy_chain} remained after shutdown");
    }
    if run_cmd_ok(
        "iptables",
        &[
            "--wait",
            "5",
            "--table",
            "mangle",
            "--list-rules",
            mark_chain,
        ],
    ) {
        bail!("TPROXY mark chain {mark_chain} remained after shutdown");
    }
    if run_cmd_stdout("ip", &["rule", "show"])?.contains("fwmark 0xff42 lookup 66") {
        bail!("TPROXY policy rule remained after shutdown");
    }
    if !run_cmd_stdout("ip", &["route", "show", "table", "66"])?
        .trim()
        .is_empty()
    {
        bail!("TPROXY route table 66 remained after shutdown");
    }
    Ok(())
}

fn assert_redirect_rules(chain: &str) -> Result<()> {
    if !run_cmd_ok(
        "iptables",
        &["--wait", "5", "--table", "nat", "--check", "OUTPUT", "--jump", chain],
    ) {
        bail!("REDIRECT OUTPUT jump is missing");
    }
    if !run_cmd_ok(
        "iptables",
        &["--wait", "5", "--table", "nat", "--list-rules", chain],
    ) {
        bail!("REDIRECT chain {chain} is missing");
    }
    Ok(())
}

fn assert_redirect_cleanup(chain: &str) -> Result<()> {
    if run_cmd_ok(
        "iptables",
        &["--wait", "5", "--table", "nat", "--list-rules", chain],
    ) {
        bail!("REDIRECT chain {chain} remained after shutdown");
    }
    Ok(())
}

struct LinuxTproxyLocalPlatform {
    work_dir: PathBuf,
}

impl Drop for LinuxTproxyLocalPlatform {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.work_dir);
    }
}

impl LocalTrafficPlatform for LinuxTproxyLocalPlatform {
    fn name(&self) -> &'static str {
        "Linux"
    }

    fn ready_log_marker(&self) -> &'static str {
        "tproxy listen:"
    }

    fn upstream_yaml(&self) -> String {
        // `mode: tproxy` without `tproxy-listen` installs zero iptables rules while marking
        // outbound sockets with `SO_MARK = 255` so they bypass `rfor-local-mark`.
        r#"debug: true
socks5-listen: "127.0.0.1:11081"
udp-enabled: true
traffic-intercept:
  mode: tproxy
  ports: [80]
  direct-mark: 255
outbounds:
  - name: DIRECT
rules:
  - DEFAULT,,DIRECT
"#
        .to_string()
    }

    fn rfor_yaml(&self, endpoints: &OriginEndpoints, ports: &str, udp_enabled: bool) -> String {
        render_shared_rfor_yaml(
            "tproxy-listen: \"[::]:15080\"\nsocks5-listen: \"127.0.0.1:11080\"\n",
            "tproxy",
            "  proxy-mark: 65346\n  direct-mark: 255\n  tproxy-proxy-chain: rfor-local-proxy\n  tproxy-mark-chain: rfor-local-mark\n  rule-table: 66\n",
            endpoints,
            ports,
            udp_enabled,
        )
    }

    fn is_backend_ready(&self, _require_active: bool) -> bool {
        assert_tproxy_rules(true, "rfor-local-proxy", "rfor-local-mark").is_ok()
    }

    fn verify_clean(&mut self, _ignore_default_flags: bool) -> Result<()> {
        assert_tproxy_cleanup("rfor-local-proxy", "rfor-local-mark")
    }

    fn assert_bypass_post_setup(&self, endpoints: &OriginEndpoints) -> Result<()> {
        let rules = run_cmd_stdout(
            "iptables",
            &[
                "--wait",
                "5",
                "--table",
                "mangle",
                "--list-rules",
                "rfor-local-mark",
            ],
        )?;
        for cidr in [&format!("{}/32", endpoints.bypass_v4), "30.0.0.0/8"] {
            if !rules.contains(cidr) {
                bail!("Linux rfor-local-mark missing bypass CIDR {cidr}:\n{rules}");
            }
        }
        Ok(())
    }

    fn check_icmp_passthrough(&self, endpoints: &OriginEndpoints) -> Result<()> {
        run_cmd_stdout("ping", &["-c", "1", "-W", "2", &endpoints.bypass_v4])?;
        run_cmd_stdout("ping", &["-c", "1", "-W", "2", &endpoints.primary_v4])?;
        println!("PASS: [Linux] ICMP Echo passed through directly");
        Ok(())
    }
}

async fn assert_not_reconciled(mode: &str, table: &str, chain: &str) -> Result<()> {
    let _ = run_cmd_stdout(
        "iptables",
        &[
            "--wait", "5", "--table", table, "--delete", "OUTPUT", "--jump", chain,
        ],
    )?;
    tokio::time::sleep(Duration::from_millis(400)).await;
    if run_cmd_ok(
        "iptables",
        &[
            "--wait", "5", "--table", table, "--check", "OUTPUT", "--jump", chain,
        ],
    ) {
        bail!("{mode}: deleted OUTPUT jump was automatically rebuilt");
    }
    Ok(())
}

async fn run_linux_redirect_mode(
    rfor_bin: &Path,
    work_dir: &Path,
    ep: &OriginEndpoints,
) -> Result<()> {
    let primary_ip = &ep.primary_v4;
    let http_addr: SocketAddr = format!("{primary_ip}:18080").parse()?;
    let redirect_conf = work_dir.join("redirect.yaml");
    fs::write(
        &redirect_conf,
        format!(
            r#"debug: true
redirect-listen: "0.0.0.0:15081"
traffic-intercept:
  mode: redirect
  local-traffic: true
  ports: [18080, 18081]
  direct-mark: 255
  tproxy-proxy-chain: rfor-it-redirect
outbounds:
  - name: DIRECT
  - name: PROXY
    url: socks5://127.0.0.1:11081
rules:
  - DEFAULT,,DIRECT
  - DOMAIN,split.test,DIRECT
  - IP-CIDR,{primary_ip}/32,PROXY
"#
        ),
    )?;
    let mut redirect = RforProcess::spawn(
        rfor_bin,
        &redirect_conf,
        work_dir,
        work_dir.join("redirect.log"),
        Some("rfor=info"),
    )?;
    redirect
        .wait_for_log("redirect listen:", Duration::from_secs(10))
        .await?;
    assert_redirect_rules("rfor-it-redirect")?;

    let (code_dom, body_dom) = http_get(http_addr, "split.test", "/test", Duration::from_secs(5))?;
    let (code_ip, body_ip) = http_get(http_addr, primary_ip, "/test", Duration::from_secs(5))?;
    if code_dom != 200 || body_dom != HTTP_BODY || code_ip != 200 || body_ip != HTTP_BODY {
        bail!("REDIRECT HTTP checks failed (dom={code_dom}, ip={code_ip})");
    }
    redirect
        .wait_for_log_tokens(
            &["-> split.test:18080", "[http] -> Outbound(DIRECT)"],
            Duration::from_secs(5),
        )
        .await?;
    redirect
        .wait_for_log_tokens(
            &[primary_ip, ":18080", "-> Outbound(PROXY)"],
            Duration::from_secs(5),
        )
        .await?;
    assert_server_first_tcp(primary_ip)?;

    let burst_ok = bench_url_burst(&ep.http_bench_url(), 4, Duration::from_secs(10)).await;
    if burst_ok != 4 || !redirect.read_log().contains("REDIRECT:") {
        bail!("REDIRECT burst failed ({burst_ok}/4)");
    }
    assert_not_reconciled("REDIRECT", "nat", "rfor-it-redirect").await?;
    redirect.stop_sigterm(Duration::from_secs(5)).await?;
    assert_redirect_cleanup("rfor-it-redirect")?;
    println!("PASS: [Linux] REDIRECT NAT mode, domain/IP routing, non-reconciliation, and cleanup");
    Ok(())
}

#[tokio::test]
#[ignore = "runs shared local-traffic + Linux REDIRECT checks inside the Linux QEMU gateway VM"]
async fn in_vm_linux_local_guest() -> Result<()> {
    if std::env::consts::OS != "linux" {
        bail!("in_vm_linux_local_guest only runs on Linux");
    }
    #[cfg(unix)]
    if unsafe { nix::libc::geteuid() } != 0 {
        bail!("root is required to run in_vm_linux_local_guest");
    }
    if std::env::var("RFOR_ALLOW_TPROXY_TEST").as_deref() != Ok("1") {
        bail!("Set RFOR_ALLOW_TPROXY_TEST=1 to install test iptables TPROXY/REDIRECT rules.");
    }
    let rfor_bin = std::env::var("RFOR_GUEST_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp/rfor-guest.bin"));

    let endpoints = OriginEndpoints::from_env_or_deterministic();
    let work_dir = std::env::temp_dir().join(format!("rfor-linux-local-{}", std::process::id()));
    fs::create_dir_all(&work_dir)?;
    let mut platform = LinuxTproxyLocalPlatform {
        work_dir: work_dir.clone(),
    };

    let mut upstream =
        run_shared_local_traffic_suite(&rfor_bin, &work_dir, &endpoints, &mut platform).await?;
    run_linux_redirect_mode(&rfor_bin, &work_dir, &endpoints).await?;
    upstream.stop_sigterm(Duration::from_secs(5)).await?;
    println!("all Linux local-traffic + REDIRECT checks passed");
    Ok(())
}

#[derive(Clone, Debug)]
struct ProcSample {
    phase: String,
    rss_kb: u64,
    threads: u64,
    fds: u64,
    udp_sockets: u64,
}

fn sample_proc(pid: u32, phase: &str) -> Result<ProcSample> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))
        .with_context(|| format!("failed to read /proc/{pid}/status"))?;
    let mut rss_kb = 0u64;
    let mut threads = 0u64;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss_kb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("Threads:") {
            threads = rest.trim().parse().unwrap_or(0);
        }
    }

    let mut fds = 0u64;
    let mut socket_inodes = std::collections::HashSet::new();
    for entry in fs::read_dir(format!("/proc/{pid}/fd"))? {
        let entry = entry?;
        fds += 1;
        if let Ok(link) = fs::read_link(entry.path()) {
            let s = link.to_string_lossy();
            if let Some(ino) = s.strip_prefix("socket:[").and_then(|v| v.strip_suffix(']')) {
                socket_inodes.insert(ino.to_string());
            }
        }
    }

    let mut udp_sockets = 0u64;
    for table in [
        format!("/proc/{pid}/net/udp"),
        format!("/proc/{pid}/net/udp6"),
    ] {
        if let Ok(text) = fs::read_to_string(table) {
            for line in text.lines().skip(1) {
                if let Some(inode) = line.split_whitespace().nth(9) {
                    if socket_inodes.contains(inode) {
                        udp_sockets += 1;
                    }
                }
            }
        }
    }

    Ok(ProcSample {
        phase: phase.to_string(),
        rss_kb,
        threads,
        fds,
        udp_sockets,
    })
}

fn env_parse<T: std::str::FromStr>(key: &str, default: T) -> T {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn run_soak_load(
    primary_ip: &str,
    udp_ip: &str,
    seconds: u64,
    tcp_workers: usize,
    udp_workers: usize,
    udp_recycle: u64,
    udp_sleep_ms: u64,
) -> (u64, u64, u64, u64) {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let counts = Arc::new(Mutex::new((0u64, 0u64, 0u64, 0u64)));
    let mut threads = Vec::with_capacity(tcp_workers + udp_workers);

    let tcp_addr: SocketAddr = format!("{primary_ip}:18080").parse().unwrap();
    for _ in 0..tcp_workers {
        let counts = counts.clone();
        let host = primary_ip.to_string();
        threads.push(std::thread::spawn(move || {
            let mut ok = 0u64;
            let mut err = 0u64;
            while Instant::now() < deadline {
                match http_get(tcp_addr, &host, "/test", Duration::from_secs(5)) {
                    Ok((200, body)) if body == HTTP_BODY => ok += 1,
                    _ => err += 1,
                }
            }
            let mut g = counts.lock().unwrap();
            g.0 += ok;
            g.1 += err;
        }));
    }

    let udp_addr: SocketAddr = format!("{udp_ip}:9001").parse().unwrap();
    let sleep_dur = Duration::from_millis(udp_sleep_ms);
    for _ in 0..udp_workers {
        let counts = counts.clone();
        threads.push(std::thread::spawn(move || {
            let mut ok = 0u64;
            let mut err = 0u64;
            let mut sock: Option<UdpSocket> = None;
            let mut sent_on_sock = 0u64;
            let mut buf = [0u8; 64];
            while Instant::now() < deadline {
                if sock.is_none() || (udp_recycle > 0 && sent_on_sock >= udp_recycle) {
                    sock = UdpSocket::bind("0.0.0.0:0").ok().inspect(|s| {
                        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    });
                    sent_on_sock = 0;
                }
                let Some(s) = sock.as_ref() else {
                    err += 1;
                    continue;
                };
                if s.send_to(b"ping", udp_addr).is_ok() {
                    sent_on_sock += 1;
                    match s.recv_from(&mut buf) {
                        Ok((n, _)) if &buf[..n] == b"ping" => ok += 1,
                        _ => {
                            err += 1;
                            sock = None;
                        }
                    }
                } else {
                    err += 1;
                    sock = None;
                }
                if !sleep_dur.is_zero() {
                    std::thread::sleep(sleep_dur);
                }
            }
            let mut g = counts.lock().unwrap();
            g.2 += ok;
            g.3 += err;
        }));
    }

    for t in threads {
        let _ = t.join();
    }
    let res = *counts.lock().unwrap();
    res
}

#[tokio::test]
#[ignore = "runs /proc RSS/FD/socket soak inside the Linux QEMU gateway VM"]
async fn in_vm_linux_soak_guest() -> Result<()> {
    if std::env::consts::OS != "linux" {
        bail!("in_vm_linux_soak_guest only runs on Linux");
    }
    #[cfg(unix)]
    if unsafe { nix::libc::geteuid() } != 0 {
        bail!("root is required to run in_vm_linux_soak_guest");
    }
    if std::env::var("RFOR_ALLOW_TPROXY_TEST").as_deref() != Ok("1") {
        bail!("Set RFOR_ALLOW_TPROXY_TEST=1 to install test iptables TPROXY rules.");
    }
    let rfor_bin = std::env::var("RFOR_GUEST_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp/rfor-guest.bin"));
    let work_dir = PathBuf::from("/tmp/rfor-soak");
    fs::create_dir_all(&work_dir)?;

    let ep = OriginEndpoints::from_env_or_deterministic();
    let soak_seconds: u64 = env_parse("SOAK_SECONDS", 20);
    let idle_seconds: u64 = env_parse("SOAK_IDLE_SECONDS", 18);
    let cycles: usize = env_parse("SOAK_CYCLES", 2);
    let tcp_workers: usize = env_parse("SOAK_TCP_WORKERS", 4);
    let udp_workers: usize = env_parse("SOAK_UDP_WORKERS", 4);
    let udp_recycle: u64 = env_parse("SOAK_UDP_RECYCLE", 16);
    let udp_sleep_ms: u64 = env_parse("SOAK_UDP_SLEEP_MS", 5);
    let max_rss_delta_kb: i64 = env_parse("SOAK_MAX_RSS_DELTA_KB", 16384);
    let max_errors: u64 = env_parse("SOAK_MAX_ERRORS", 0);

    let upstream_conf = work_dir.join("upstream.yaml");
    fs::write(
        &upstream_conf,
        r#"debug: false
socks5-listen: "127.0.0.1:11081"
udp-enabled: true
traffic-intercept:
  mode: tproxy
  ports: [80]
  direct-mark: 255
outbounds:
  - name: DIRECT
rules:
  - DEFAULT,,DIRECT
"#,
    )?;
    let mut upstream = RforProcess::spawn(
        &rfor_bin,
        &upstream_conf,
        &work_dir,
        work_dir.join("upstream.log"),
        Some("rfor=warn"),
    )?;
    upstream
        .wait_for_log("socks5 listen: 127.0.0.1:11081", Duration::from_secs(10))
        .await?;

    let tproxy_conf = work_dir.join("soak-tproxy.yaml");
    fs::write(
        &tproxy_conf,
        format!(
            r#"debug: false
tproxy-listen: "[::]:15080"
udp-enabled: true
udp-timeout: 10
traffic-intercept:
  mode: tproxy
  local-traffic: true
  ports: [18080, 9001]
  proxy-mark: 65346
  direct-mark: 255
  tproxy-proxy-chain: rfor-soak-proxy
  tproxy-mark-chain: rfor-soak-mark
  rule-table: 66
outbounds:
  - name: DIRECT
  - name: PROXY
    url: socks5://127.0.0.1:11081
rules:
  - DEFAULT,,DIRECT
  - IP-CIDR,{}/32,PROXY
"#,
            ep.primary_v4
        ),
    )?;
    let mut proc = RforProcess::spawn(
        &rfor_bin,
        &tproxy_conf,
        &work_dir,
        work_dir.join("soak.log"),
        Some("rfor=warn"),
    )?;
    proc.wait_for_log("tproxy listen: [::]:15080", Duration::from_secs(10))
        .await?;
    assert_tproxy_rules(true, "rfor-soak-proxy", "rfor-soak-mark")?;

    let pid = proc.pid();
    let _ = run_soak_load(&ep.primary_v4, &ep.udp_direct_v4, 2, 2, 2, 8, 5);
    tokio::time::sleep(Duration::from_secs(idle_seconds)).await;
    let baseline = sample_proc(pid, "baseline")?;
    let mut samples = vec![baseline.clone()];
    let mut totals = (0u64, 0u64, 0u64, 0u64);

    for cycle in 1..=cycles {
        let (t_ok, t_err, u_ok, u_err) = run_soak_load(
            &ep.primary_v4,
            &ep.udp_direct_v4,
            soak_seconds,
            tcp_workers,
            udp_workers,
            udp_recycle,
            udp_sleep_ms,
        );
        totals.0 += t_ok;
        totals.1 += t_err;
        totals.2 += u_ok;
        totals.3 += u_err;
        samples.push(sample_proc(pid, &format!("cycle-{cycle}-load"))?);
        tokio::time::sleep(Duration::from_secs(idle_seconds)).await;
        samples.push(sample_proc(pid, &format!("cycle-{cycle}-idle"))?);
    }

    let final_idle = samples.last().unwrap().clone();
    let rss_delta = (final_idle.rss_kb as i64) - (baseline.rss_kb as i64);
    let fd_delta = (final_idle.fds as i64) - (baseline.fds as i64);
    let udp_delta = (final_idle.udp_sockets as i64) - (baseline.udp_sockets as i64);
    let total_errors = totals.1 + totals.3;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    for s in &samples {
        println!(
            "[soak] sample phase={} rss_kb={} threads={} fds={} udp_sockets={}",
            s.phase, s.rss_kb, s.threads, s.fds, s.udp_sockets
        );
    }
    println!(
        "[soak] ts={ts} tcp_ok={} tcp_err={} udp_ok={} udp_err={} rss_delta_kb={rss_delta} fd_delta={fd_delta} udp_sock_delta={udp_delta}",
        totals.0, totals.1, totals.2, totals.3
    );

    let tproxy_counters = run_cmd_stdout(
        "iptables",
        &[
            "--wait",
            "5",
            "--table",
            "mangle",
            "-vxnL",
            "rfor-soak-proxy",
        ],
    )?;
    let intercepted_pkts: u64 = tproxy_counters
        .lines()
        .filter(|line| line.contains("TPROXY"))
        .filter_map(|line| line.split_whitespace().next()?.parse::<u64>().ok())
        .sum();
    println!("[soak] rfor-soak-proxy TPROXY intercepted packets={intercepted_pkts}");

    proc.stop_sigterm(Duration::from_secs(5)).await?;
    assert_tproxy_cleanup("rfor-soak-proxy", "rfor-soak-mark")?;
    upstream.stop_sigterm(Duration::from_secs(5)).await?;

    if intercepted_pkts == 0 {
        bail!(
            "soak did not intercept any packets via rfor-soak-proxy TPROXY rules:\n{tproxy_counters}"
        );
    }
    if totals.0 == 0 || totals.2 == 0 {
        bail!("soak generated zero successful TCP or UDP operations");
    }
    if total_errors > max_errors {
        bail!("soak errors {total_errors} exceeded SOAK_MAX_ERRORS={max_errors}");
    }
    if rss_delta > max_rss_delta_kb {
        bail!("RSS delta {rss_delta} KB exceeded {max_rss_delta_kb} KB");
    }
    if fd_delta > 4 || udp_delta > 1 {
        bail!("FD/UDP socket leak detected: fd_delta={fd_delta}, udp_delta={udp_delta}");
    }
    Ok(())
}

#[cfg(all(any(target_os = "macos", target_os = "linux"), not(target_env = "musl")))]
#[test]
#[ignore = "requires Docker; run with `cargo test --test integration linux_qemu_integration -- --ignored --nocapture`"]
fn linux_qemu_integration() -> Result<()> {
    use crate::common::forwarded_traffic::render_shared_forwarded_yaml;
    use crate::common::qemu::{
        default_linux_ssh_key_path, ensure_linux_musl_binaries, GuestOsSpec, QemuCluster,
    };

    let skip_build = std::env::var("RFOR_SKIP_BUILD").as_deref() == Ok("1");
    let (arch, rfor_bin, test_bin) = ensure_linux_musl_binaries("integration", skip_build)?;
    let ssh_key = default_linux_ssh_key_path();

    let cluster = QemuCluster::start(
        "rfor-linux-qemu",
        GuestOsSpec::Linux { arch },
        &ssh_key,
        &rfor_bin,
        Some(&test_bin),
        &test_bin,
    )?;

    // 1. Run shared `local-traffic: true` suite + Linux REDIRECT checks on Gateway VM.
    let local_ok = cluster.ssh_gw_inherit(
        "RFOR_ALLOW_TPROXY_TEST=1 RFOR_GUEST_BIN=/tmp/rfor-guest.bin /tmp/rfor-test.bin --ignored --exact linux::in_vm_linux_local_guest --nocapture",
    )?;
    if !local_ok {
        let diag = cluster
            .container
            .exec_ok(&[
                "sh",
                "-c",
                "echo '--- origin.log ---'; cat /tmp/origin.log 2>/dev/null || true; echo '--- ps ---'; ps aux 2>/dev/null || ls -l /proc/*/exe 2>/dev/null || true",
            ])
            .unwrap_or_default();
        let gw_routes = cluster
            .ssh_gw("ip route show; ip -6 route show; ip rule show")
            .unwrap_or_default();
        cluster.shutdown_guests();
        bail!("Linux QEMU local-traffic guest suite failed\nContainer diag:\n{diag}\nGateway routes:\n{gw_routes}");
    }

    // 2. Run shared `forwarded_traffic` suite (`Client -> Gateway -> OriginSuite`).
    let upstream_yaml = r#"debug: true
socks5-listen: "127.0.0.1:11081"
udp-enabled: true
traffic-intercept:
  mode: manual
outbounds:
  - name: DIRECT
rules:
  - DEFAULT,,DIRECT
"#;
    let rfor_fwd_yaml = render_shared_forwarded_yaml(
        "tproxy-listen: \"[::]:15080\"\nsocks5-listen: \"127.0.0.1:11080\"\n",
        "tproxy",
        "  proxy-mark: 65346\n  direct-mark: 255\n  tproxy-proxy-chain: rfor-fwd-proxy\n  tproxy-mark-chain: rfor-fwd-mark\n  rule-table: 66\n",
        &cluster.endpoints,
        false,
        "",
    );

    let fwd_res = cluster.run_forwarded_suite(
        "Linux",
        upstream_yaml,
        &rfor_fwd_yaml,
        "tproxy listen: [::]:15080",
        &|c| {
            c.ssh_gw(
                "iptables --wait 5 -t mangle -S rfor-fwd-proxy >/dev/null && \
! iptables --wait 5 -t mangle -C OUTPUT -j rfor-fwd-mark 2>/dev/null && \
ip rule show | grep -q 'fwmark 0xff42 lookup 66'",
            )?;
            Ok(())
        },
        &|c| {
            c.ssh_gw(
                "! iptables --wait 5 -t mangle -S rfor-fwd-proxy >/dev/null 2>&1 && \
! ip rule show | grep -q 'fwmark 0xff42 lookup 66' && \
[ -z \"$(ip route show table 66)\" ]",
            )?;
            Ok(())
        },
    );
    cluster.shutdown_guests();
    fwd_res?;

    println!("all Linux Docker + QEMU local and forwarded integration tests passed");
    Ok(())
}

#[cfg(all(any(target_os = "macos", target_os = "linux"), not(target_env = "musl")))]
#[test]
#[ignore = "requires Docker; run with `cargo test --test integration linux_qemu_soak -- --ignored --nocapture`"]
fn linux_qemu_soak() -> Result<()> {
    use crate::common::qemu::{
        default_linux_ssh_key_path, ensure_linux_musl_binaries, GuestOsSpec, QemuCluster,
    };

    let skip_build = std::env::var("RFOR_SKIP_BUILD").as_deref() == Ok("1");
    let (arch, rfor_bin, test_bin) = ensure_linux_musl_binaries("integration", skip_build)?;
    let ssh_key = default_linux_ssh_key_path();

    let cluster = QemuCluster::start(
        "rfor-linux-soak",
        GuestOsSpec::Linux { arch },
        &ssh_key,
        &rfor_bin,
        Some(&test_bin),
        &test_bin,
    )?;

    let mut env_prefix = String::from("RFOR_ALLOW_TPROXY_TEST=1 RFOR_GUEST_BIN=/tmp/rfor-guest.bin");
    for var in [
        "SOAK_SECONDS",
        "SOAK_IDLE_SECONDS",
        "SOAK_CYCLES",
        "SOAK_TCP_WORKERS",
        "SOAK_UDP_WORKERS",
        "SOAK_UDP_RECYCLE",
        "SOAK_UDP_SLEEP_MS",
        "SOAK_MAX_RSS_DELTA_KB",
        "SOAK_MAX_ERRORS",
    ] {
        if let Ok(val) = std::env::var(var) {
            if val.chars().all(|c| c.is_ascii_alphanumeric()) {
                env_prefix.push_str(&format!(" {var}={val}"));
            }
        }
    }

    let ok = cluster.ssh_gw_inherit(&format!(
        "{env_prefix} /tmp/rfor-test.bin --ignored --exact linux::in_vm_linux_soak_guest --nocapture"
    ))?;
    cluster.shutdown_guests();
    if !ok {
        bail!("Linux QEMU soak test failed");
    }
    Ok(())
}
