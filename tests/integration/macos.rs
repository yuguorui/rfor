//! Apple Silicon macOS `tart` end-to-end integration tests (`utun` split-default + PF `route-to`),
//! sharing the exact same `local_traffic` and `forwarded_traffic` assertion engines as the
//! Docker + QEMU suites.

#[cfg(not(target_os = "macos"))]
#[test]
#[ignore = "requires Apple Silicon macOS with `tart` installed"]
fn macos_tart_integration() -> anyhow::Result<()> {
    anyhow::bail!("macos_tart_integration only runs on Apple Silicon macOS")
}

#[cfg(target_os = "macos")]
mod macos_suite {
    use std::fs;
    use std::net::{SocketAddr, UdpSocket};
    use std::os::fd::AsRawFd;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use anyhow::{anyhow, bail, Context, Result};

    use crate::common;
    use crate::common::forwarded_traffic::{
        assert_forwarded_gateway_logs, render_shared_forwarded_yaml,
    };
    use crate::common::local_traffic::{
        render_shared_rfor_yaml, run_shared_local_traffic_suite, start_local_rfor,
        stop_and_verify_clean, LocalTrafficPlatform,
    };
    use crate::common::probes::{dns_check_with_retries, is_2xx_or_3xx, probe_url_once};
    use crate::common::servers::OriginEndpoints;

    const GW_LINK_IP: &str = "10.200.0.1";
    const CLIENT_LINK_IP: &str = "10.200.0.2";
    const GW_LINK_V6: &str = "fd00:200::1";
    const CLIENT_LINK_V6: &str = "fd00:200::2";
    const WIRE_MAGIC: &[u8; 8] = b"RFORWIRE";

    fn run_cmd_out(bin: &str, args: &[&str]) -> Result<String> {
        let out = Command::new(bin).args(args).output()?;
        if !out.status.success() {
            bail!(
                "{bin} {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn route_get_field(extra_args: &[&str], field: &str) -> Option<String> {
        let out = Command::new("route")
            .arg("-n")
            .arg("get")
            .args(extra_args)
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix(field) {
                return Some(rest.trim().to_string());
            }
        }
        None
    }

    fn snapshot_utuns() -> Vec<String> {
        let Ok(out) = Command::new("ifconfig").arg("-l").output() else {
            return Vec::new();
        };
        let mut list: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .filter(|s| s.starts_with("utun"))
            .map(|s| s.to_string())
            .collect();
        list.sort();
        list
    }

    fn snapshot_v4_routes(ignore_default_flags: bool) -> Vec<String> {
        let Ok(out) = Command::new("netstat").args(["-rn", "-f", "inet"]).output() else {
            return Vec::new();
        };
        let mut rows = Vec::new();
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 4 && !cols[2].contains('W') {
                let flags = if ignore_default_flags && cols[0] == "default" {
                    "*"
                } else {
                    cols[2]
                };
                rows.push(format!("{} {} {} {}", cols[0], cols[1], flags, cols[3]));
            }
        }
        rows.sort();
        rows
    }

    fn check_low_cpu(pid: u32, phase: &str) -> Result<()> {
        let out = run_cmd_out("ps", &["-p", &pid.to_string(), "-o", "%cpu="])?;
        let val: f64 = out
            .trim()
            .parse()
            .with_context(|| format!("failed to parse ps CPU output '{out}' during {phase}"))?;
        if val >= 25.0 {
            bail!("rfor CPU too high during {phase} ({val:.1}%)");
        }
        Ok(())
    }

    struct MacosUtunPlatform {
        orig_egress: String,
        orig_gw: Option<String>,
        base_utuns: Vec<String>,
        base_routes_exact: Vec<String>,
        base_routes_norm: Vec<String>,
        work_dir: PathBuf,
    }

    impl Drop for MacosUtunPlatform {
        fn drop(&mut self) {
            if let Some(gw) = &self.orig_gw {
                if route_get_field(&["default"], "interface:").is_none() {
                    let _ = Command::new("route")
                        .args(["-n", "add", "default", gw])
                        .output();
                }
            }
            let _ = fs::remove_dir_all(&self.work_dir);
        }
    }

    impl LocalTrafficPlatform for MacosUtunPlatform {
        fn name(&self) -> &'static str {
            "macOS"
        }

        fn ready_log_marker(&self) -> &'static str {
            "utun listen:"
        }

        fn upstream_yaml(&self) -> String {
            format!(
                r#"debug: true
socks5-listen: "127.0.0.1:11081"
egress-interface: "{}"
udp-enabled: true
traffic-intercept:
  mode: manual
outbounds:
  - name: DIRECT
rules:
  - DEFAULT,,DIRECT
"#,
                self.orig_egress
            )
        }

        fn rfor_yaml(
            &self,
            endpoints: &OriginEndpoints,
            ports: &str,
            udp_enabled: bool,
        ) -> String {
            render_shared_rfor_yaml("", "auto", "", endpoints, ports, udp_enabled)
        }

        fn is_backend_ready(&self, require_active: bool) -> bool {
            if !require_active {
                return true;
            }
            let r = snapshot_v4_routes(false);
            r.iter().any(|l| l.starts_with("0/1 ")) && r.iter().any(|l| l.starts_with("128.0/1 "))
        }

        fn verify_clean(&mut self, ignore_default_flags: bool) -> Result<()> {
            let expected_routes = if ignore_default_flags {
                &self.base_routes_norm
            } else {
                &self.base_routes_exact
            };
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let cur_utuns = snapshot_utuns();
                let cur_routes = snapshot_v4_routes(ignore_default_flags);
                if cur_utuns == self.base_utuns && &cur_routes == expected_routes {
                    break;
                }
                if Instant::now() >= deadline {
                    bail!(
                        "utun interface or routes did not return to baseline.\nexpected utuns={:?}, got={cur_utuns:?}\nexpected routes={expected_routes:?}, got={cur_routes:?}",
                        self.base_utuns
                    );
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            let v6 = run_cmd_out("netstat", &["-rn", "-f", "inet6"]).unwrap_or_default();
            if v6.lines().any(|l| l.starts_with("2001:db8:cafe::")) {
                bail!("IPv6 bypass-cidrs route 2001:db8:cafe::/48 still present after SIGTERM");
            }
            Ok(())
        }

        fn assert_bypass_post_setup(&self, endpoints: &OriginEndpoints) -> Result<()> {
            for probe_ip in [endpoints.bypass_v4.as_str(), "30.0.0.1"] {
                let iface = route_get_field(&[probe_ip], "interface:").unwrap_or_default();
                if !iface.starts_with("utun") {
                    bail!("expected {probe_ip} to route into utun, got '{iface}'");
                }
            }
            Ok(())
        }

        fn check_icmp_passthrough(&self, endpoints: &OriginEndpoints) -> Result<()> {
            run_cmd_out("ping", &["-n", "-c", "2", "-t", "4", &endpoints.bypass_v4])?;
            run_cmd_out("ping", &["-n", "-c", "2", "-t", "4", &endpoints.primary_v4])?;
            println!(
                "PASS: [macOS] ICMP Echo passed through directly via physical egress interface"
            );
            Ok(())
        }
    }

    async fn wait_for_routes_active() -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            let lo = route_get_field(&["1.0.0.0"], "interface:").unwrap_or_default();
            let hi = route_get_field(&["128.0.0.1"], "interface:").unwrap_or_default();
            if lo.starts_with("utun") && hi.starts_with("utun") {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        bail!("timed out waiting for utun split-default routes to become active")
    }

    async fn wait_for_routes_withdrawn() -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let r_if = route_get_field(&["1.0.0.0"], "interface:").unwrap_or_default();
            if !r_if.starts_with("utun") {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        bail!("timed out waiting for utun split-default routes to withdraw")
    }

    pub async fn run_macos_local(rfor_bin: &Path) -> Result<()> {
        if unsafe { nix::libc::geteuid() } != 0 {
            bail!("root is required for run_macos_local");
        }
        if std::env::var("RFOR_ALLOW_UTUN_TEST").as_deref() != Ok("1") {
            bail!("Set RFOR_ALLOW_UTUN_TEST=1 on a disposable macOS VM.");
        }
        if !rfor_bin.is_file() {
            bail!("rfor binary not executable: {}", rfor_bin.display());
        }

        let endpoints = OriginEndpoints::public_internet();
        let tcp_url =
            std::env::var("RFOR_TCP_URL").unwrap_or_else(|_| endpoints.https_url());
        let dns_server_ip =
            std::env::var("RFOR_DNS_SERVER").unwrap_or_else(|_| endpoints.dns_v4.clone());
        let dns_server: SocketAddr = format!("{dns_server_ip}:53").parse()?;
        let dns_name =
            std::env::var("RFOR_DNS_NAME").unwrap_or_else(|_| "example.com".to_string());

        let work_dir =
            std::env::temp_dir().join(format!("rfor-macos-local-{}", std::process::id()));
        fs::create_dir_all(&work_dir)?;

        let orig_egress = route_get_field(&["default"], "interface:")
            .ok_or_else(|| anyhow!("failed to determine default egress interface"))?;
        let orig_gw = route_get_field(&["default"], "gateway:")
            .ok_or_else(|| anyhow!("failed to determine default gateway"))?;

        let mut platform = MacosUtunPlatform {
            orig_egress: orig_egress.clone(),
            orig_gw: Some(orig_gw.clone()),
            base_utuns: snapshot_utuns(),
            base_routes_exact: snapshot_v4_routes(false),
            base_routes_norm: snapshot_v4_routes(true),
            work_dir: work_dir.clone(),
        };

        let mut upstream =
            run_shared_local_traffic_suite(rfor_bin, &work_dir, &endpoints, &mut platform).await?;

        // macOS utun-specific checks: offline startup, live disconnect/reconnect route
        // withdrawal, and kill -9 fail-open recovery.
        let log_path = work_dir.join("rfor.log");
        let offline_conf = work_dir.join("rfor-offline.yaml");
        fs::write(
            &offline_conf,
            render_shared_rfor_yaml(
                "",
                "auto",
                &format!("  egress-interface: \"{orig_egress}\"\n"),
                &endpoints,
                "[80, 443, 53]",
                true,
            ),
        )?;

        run_cmd_out("route", &["-n", "delete", "default"])?;
        let mut proc = start_local_rfor(
            &platform,
            rfor_bin,
            &offline_conf,
            &work_dir,
            log_path.clone(),
            "rfor=debug",
            false,
        )
        .await?;
        let _ = probe_url_once(&tcp_url, Duration::from_secs(2));
        tokio::time::sleep(Duration::from_secs(2)).await;
        if !proc.is_running() {
            bail!("rfor died while idle offline");
        }
        if route_get_field(&["1.0.0.0"], "interface:")
            .unwrap_or_default()
            .starts_with("utun")
        {
            bail!("1.0.0.0 unexpectedly routed into utun while offline");
        }
        check_low_cpu(proc.pid(), "offline idle")?;
        println!("PASS: [macOS] offline startup deferred split-default routes and stayed low-CPU");

        run_cmd_out("route", &["-n", "add", "default", &orig_gw])?;
        wait_for_routes_active().await?;
        let rec_code = probe_url_once(&tcp_url, Duration::from_secs(10))?;
        if !is_2xx_or_3xx(rec_code) {
            bail!("DIRECT HTTPS failed after network recovery ({rec_code})");
        }
        dns_check_with_retries(dns_server, &dns_name, 0, 3, Duration::from_secs(3))?;
        println!(
            "PASS: [macOS] network recovery installed utun split-default routes ({rec_code})"
        );

        let p_ip = &endpoints.primary_v4;
        {
            let s = UdpSocket::bind("0.0.0.0:0")?;
            s.send_to(b"bypass-probe", format!("{p_ip}:9999"))?;
            s.send_to(b"relay-probe", format!("{p_ip}:443"))?;
        }
        proc.wait_for_log(&format!("{p_ip}:9999"), Duration::from_secs(3))
            .await?;
        proc.wait_for_log(&format!("{p_ip}:443"), Duration::from_secs(3))
            .await?;
        let mark = proc.line_count();

        let _ = Command::new("route").args(["-n", "delete", "default"]).output();
        let _ = Command::new("route")
            .args([
                "-n",
                "delete",
                "-inet",
                "-ifscope",
                &orig_egress,
                "default",
                &orig_gw,
            ])
            .output();
        wait_for_routes_withdrawn().await?;
        proc.wait_for_log_since(
            &format!("closing session for {p_ip}:9999 on egress change"),
            mark,
            Duration::from_secs(4),
        )
        .await?;
        proc.wait_for_log_since(
            &format!("closing session for {p_ip}:443 on egress change"),
            mark,
            Duration::from_secs(4),
        )
        .await?;
        check_low_cpu(proc.pid(), "post-disconnect idle")?;
        println!("PASS: [macOS] disconnect withdrew split-default routes and closed UDP sessions");

        run_cmd_out("route", &["-n", "add", "default", &orig_gw])?;
        wait_for_routes_active().await?;
        let rec2_code = probe_url_once(&tcp_url, Duration::from_secs(10))?;
        if !is_2xx_or_3xx(rec2_code) {
            bail!("HTTPS failed after reconnect ({rec2_code})");
        }
        stop_and_verify_clean(&mut platform, &mut proc, true).await?;

        let mut proc = start_local_rfor(
            &platform,
            rfor_bin,
            &offline_conf,
            &work_dir,
            log_path.clone(),
            "rfor=debug",
            true,
        )
        .await?;
        proc.kill_sigkill().await?;
        wait_for_routes_withdrawn().await?;
        let fo_code = probe_url_once(&tcp_url, Duration::from_secs(10))?;
        if !is_2xx_or_3xx(fo_code) {
            bail!("fail-open HTTPS failed after kill -9 ({fo_code})");
        }
        let mut proc = start_local_rfor(
            &platform,
            rfor_bin,
            &offline_conf,
            &work_dir,
            log_path,
            "rfor=debug",
            true,
        )
        .await?;
        let cr_code = probe_url_once(&tcp_url, Duration::from_secs(10))?;
        if !is_2xx_or_3xx(cr_code) {
            bail!("HTTPS failed after kill -9 restart ({cr_code})");
        }
        stop_and_verify_clean(&mut platform, &mut proc, true).await?;
        println!(
            "PASS: [macOS] kill -9 failed open ({fo_code}) and restarted idempotently ({cr_code})"
        );

        upstream.stop_sigterm(Duration::from_secs(5)).await?;
        platform.orig_gw = None;
        println!("all macOS local-traffic integration tests passed");
        Ok(())
    }

    const AF_SYSTEM: i32 = 32;
    const SYSPROTO_CONTROL: i32 = 2;
    const AF_SYS_CONTROL: u16 = 2;
    const UTUN_OPT_IFNAME: i32 = 2;
    const CTLIOCGINFO: nix::libc::c_ulong = 0xC064_4E03;

    #[repr(C)]
    struct CtlInfo {
        ctl_id: u32,
        ctl_name: [u8; 96],
    }

    #[repr(C)]
    struct SockaddrCtl {
        sc_len: u8,
        sc_family: u8,
        ss_sysaddr: u16,
        sc_id: u32,
        sc_unit: u32,
        sc_reserved: [u32; 5],
    }

    fn open_utun(local_ip: &str, peer_ip: &str, local_v6: Option<&str>) -> Result<(i32, String)> {
        let fd = unsafe { nix::libc::socket(AF_SYSTEM, nix::libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("socket(AF_SYSTEM) failed");
        }
        let result = (|| -> Result<(i32, String)> {
            let mut info = CtlInfo {
                ctl_id: 0,
                ctl_name: [0u8; 96],
            };
            let name = b"com.apple.net.utun_control";
            info.ctl_name[..name.len()].copy_from_slice(name);
            if unsafe { nix::libc::ioctl(fd, CTLIOCGINFO, &mut info) } < 0 {
                return Err(std::io::Error::last_os_error()).context("ioctl(CTLIOCGINFO) failed");
            }
            let addr = SockaddrCtl {
                sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
                sc_family: AF_SYSTEM as u8,
                ss_sysaddr: AF_SYS_CONTROL,
                sc_id: info.ctl_id,
                sc_unit: 0,
                sc_reserved: [0; 5],
            };
            if unsafe {
                nix::libc::connect(
                    fd,
                    &addr as *const _ as *const nix::libc::sockaddr,
                    std::mem::size_of::<SockaddrCtl>() as nix::libc::socklen_t,
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error()).context("connect(utun) failed");
            }
            let mut name_buf = [0u8; 64];
            let mut name_len = name_buf.len() as nix::libc::socklen_t;
            if unsafe {
                nix::libc::getsockopt(
                    fd,
                    SYSPROTO_CONTROL,
                    UTUN_OPT_IFNAME,
                    name_buf.as_mut_ptr() as *mut nix::libc::c_void,
                    &mut name_len,
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error())
                    .context("getsockopt(UTUN_OPT_IFNAME) failed");
            }
            let nul = name_buf
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_len as usize);
            let ifname = String::from_utf8_lossy(&name_buf[..nul]).to_string();

            run_cmd_out(
                "ifconfig",
                &[
                    &ifname,
                    "inet",
                    local_ip,
                    peer_ip,
                    "netmask",
                    "255.255.255.255",
                    "mtu",
                    "1500",
                    "up",
                ],
            )?;
            if let Some(v6) = local_v6 {
                run_cmd_out("ifconfig", &[&ifname, "inet6", v6, "prefixlen", "64"])?;
            }
            Ok((fd, ifname))
        })();

        if result.is_err() {
            unsafe {
                nix::libc::close(fd);
            }
        }
        result
    }

    pub fn run_wire_guest(local_ip: &str, peer_ip: &str, local_v6: Option<&str>) -> Result<()> {
        let (fd, ifname) = open_utun(local_ip, peer_ip, local_v6)?;
        let stdin_fd = std::io::stdin().as_raw_fd();
        let stdout_fd = std::io::stdout().as_raw_fd();

        unsafe {
            let _ = nix::libc::write(
                stdout_fd,
                WIRE_MAGIC.as_ptr() as *const _,
                WIRE_MAGIC.len(),
            );
        }
        eprintln!("READY {ifname}");

        let mut inbuf = Vec::with_capacity(65536);
        loop {
            let mut pfds = [
                nix::libc::pollfd {
                    fd,
                    events: nix::libc::POLLIN,
                    revents: 0,
                },
                nix::libc::pollfd {
                    fd: stdin_fd,
                    events: nix::libc::POLLIN,
                    revents: 0,
                },
            ];
            let rc = unsafe { nix::libc::poll(pfds.as_mut_ptr(), 2, 1000) };
            if rc < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if pfds[0].revents & nix::libc::POLLIN != 0 {
                let mut pkt = [0u8; 65535];
                let n = unsafe { nix::libc::read(fd, pkt.as_mut_ptr() as *mut _, pkt.len()) };
                if n <= 0 {
                    break;
                }
                let n = n as usize;
                let mut frame = Vec::with_capacity(2 + n);
                frame.extend_from_slice(&(n as u16).to_be_bytes());
                frame.extend_from_slice(&pkt[..n]);
                let mut written = 0;
                while written < frame.len() {
                    let w = unsafe {
                        nix::libc::write(
                            stdout_fd,
                            frame[written..].as_ptr() as *const _,
                            frame.len() - written,
                        )
                    };
                    if w <= 0 {
                        unsafe { nix::libc::close(fd) };
                        return Ok(());
                    }
                    written += w as usize;
                }
            }
            if pfds[1].revents & (nix::libc::POLLIN | nix::libc::POLLHUP) != 0 {
                let mut chunk = [0u8; 65535];
                let n =
                    unsafe { nix::libc::read(stdin_fd, chunk.as_mut_ptr() as *mut _, chunk.len()) };
                if n <= 0 {
                    break;
                }
                inbuf.extend_from_slice(&chunk[..n as usize]);
                while inbuf.len() >= 2 {
                    let plen = u16::from_be_bytes([inbuf[0], inbuf[1]]) as usize;
                    if inbuf.len() < 2 + plen {
                        break;
                    }
                    let _ = unsafe { nix::libc::write(fd, inbuf[2..].as_ptr() as *const _, plen) };
                    inbuf.drain(..2 + plen);
                }
            }
        }
        unsafe {
            nix::libc::close(fd);
        }
        Ok(())
    }

    pub fn run_wire_bridge(
        ssh_key: &str,
        gw_target: &str,
        cl_target: &str,
        gw_ip: &str,
        cl_ip: &str,
        ready_file: &str,
        gw_v6: Option<&str>,
        cl_v6: Option<&str>,
    ) -> Result<()> {
        let fmt_cmd = |local_ip: &str, peer_ip: &str, v6: Option<&str>| {
            let v6_env = v6.map(|v| format!("RFOR_WIRE_V6={v} ")).unwrap_or_default();
            format!(
                "exec sudo RFOR_WIRE_LOCAL={local_ip} RFOR_WIRE_PEER={peer_ip} {v6_env}/tmp/rfor-test.bin --ignored --exact macos::macos_suite::in_vm_utun_wire_guest --nocapture"
            )
        };
        let gw_cmd = fmt_cmd(gw_ip, cl_ip, gw_v6);
        let cl_cmd = fmt_cmd(cl_ip, gw_ip, cl_v6);
        common::ssh::run_ssh_wire_bridge(
            Path::new(ssh_key),
            gw_target,
            cl_target,
            &gw_cmd,
            &cl_cmd,
            WIRE_MAGIC,
            Path::new(ready_file),
        )
    }

    struct TartVm {
        name: String,
        run_child: Option<Child>,
        delete_on_drop: bool,
    }

    impl TartVm {
        fn clone_and_boot(base_vm: &str, name: String, log_path: &Path) -> Result<Self> {
            let _ = Command::new("tart")
                .args(["stop", &name])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = Command::new("tart")
                .args(["delete", &name])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();

            let status = Command::new("tart")
                .args(["clone", base_vm, &name])
                .status()
                .with_context(|| format!("failed to tart clone {base_vm} -> {name}"))?;
            if !status.success() {
                bail!("tart clone {base_vm} -> {name} failed");
            }

            let mut vm = Self {
                name,
                run_child: None,
                delete_on_drop: true,
            };
            vm.boot(log_path)?;
            Ok(vm)
        }

        fn boot(&mut self, log_path: &Path) -> Result<()> {
            let log_file = fs::File::create(log_path)?;
            let log_err = log_file.try_clone()?;
            let child = Command::new("tart")
                .args(["run", "--no-graphics", &self.name])
                .stdout(Stdio::from(log_file))
                .stderr(Stdio::from(log_err))
                .spawn()
                .with_context(|| format!("failed to start tart VM {}", self.name))?;
            self.run_child = Some(child);
            Ok(())
        }

        fn wait_ip(&self, timeout: Duration) -> Result<String> {
            let deadline = Instant::now() + timeout;
            while Instant::now() < deadline {
                if let Ok(out) = Command::new("tart").args(["ip", &self.name]).output() {
                    if out.status.success() {
                        let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
                        if !ip.is_empty() {
                            return Ok(ip);
                        }
                    }
                }
                std::thread::sleep(Duration::from_secs(2));
            }
            bail!("timed out waiting for tart IP of {}", self.name)
        }

        fn stop(&mut self) {
            let _ = Command::new("tart")
                .args(["stop", &self.name])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            if let Some(mut child) = self.run_child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    impl Drop for TartVm {
        fn drop(&mut self) {
            self.stop();
            if self.delete_on_drop {
                let _ = Command::new("tart")
                    .args(["delete", &self.name])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }

    struct ChildGuard(Option<Child>);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    fn tart_vm_exists(name: &str) -> Result<bool> {
        let out = Command::new("tart")
            .args(["list", "--quiet"])
            .output()
            .context("failed to run `tart list --quiet`")?;
        if !out.status.success() {
            bail!("`tart list --quiet` failed");
        }
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .any(|line| line.trim() == name))
    }

    fn wait_tcp_port(ip: &str, port: u16, timeout: Duration) -> Result<()> {
        let addr: SocketAddr = format!("{ip}:{port}").parse()?;
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_secs(2));
        }
        bail!("timed out waiting for TCP {addr}")
    }

    fn provision_base_ssh_with_password(
        guest_user: &str,
        guest_pass: &str,
        ip: &str,
        pub_key: &str,
    ) -> Result<()> {
        let escaped_key = pub_key.replace('\'', "'\\''");
        let escaped_pass = guest_pass.replace('\'', "'\\''");
        let cmd = format!(
            "mkdir -p ~/.ssh && chmod 700 ~/.ssh && \
printf '%s\\n' '{escaped_key}' >> ~/.ssh/authorized_keys && \
sort -u ~/.ssh/authorized_keys -o ~/.ssh/authorized_keys && \
chmod 600 ~/.ssh/authorized_keys && \
printf '%s\\n' '{escaped_pass}' | sudo -S sh -c 'echo \"{guest_user} ALL=(ALL) NOPASSWD: ALL\" > /etc/sudoers.d/{guest_user} && chmod 440 /etc/sudoers.d/{guest_user}'"
        );
        common::ssh::ssh_exec_with_password_ok(guest_user, ip, 22, guest_pass, &cmd)?;
        Ok(())
    }

    fn prepare_base_vm(
        base_vm: &str,
        base_ready: &Path,
        oci_image: &str,
        guest_user: &str,
        guest_pass: &str,
        ssh_key: &Path,
        pub_key: &str,
    ) -> Result<()> {
        if tart_vm_exists(base_vm)? && base_ready.is_file() {
            println!("=== Reusing cached template VM: {base_vm} ===");
            return Ok(());
        }

        if !tart_vm_exists(base_vm)? {
            println!("=== Cloning template image {oci_image} -> {base_vm} ===");
            let status = Command::new("tart")
                .args(["clone", oci_image, base_vm])
                .status()
                .context("failed to clone base macOS OCI image")?;
            if !status.success() {
                bail!("tart clone {oci_image} {base_vm} failed");
            }
        } else {
            let _ = Command::new("tart")
                .args(["stop", base_vm])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }

        println!("=== Booting {base_vm} for one-time SSH setup ===");
        let log_path = std::env::temp_dir().join("rfor-tart-base.log");
        let mut vm = TartVm {
            name: base_vm.to_string(),
            run_child: None,
            delete_on_drop: false,
        };
        vm.boot(&log_path)?;
        let base_ip = vm.wait_ip(Duration::from_secs(240))?;
        wait_tcp_port(&base_ip, 22, Duration::from_secs(240))?;
        provision_base_ssh_with_password(guest_user, guest_pass, &base_ip, pub_key)?;

        let target = format!("{guest_user}@{base_ip}");
        let _ = common::host_ssh(&target, 22, ssh_key, "sudo shutdown -h now");
        if let Some(mut child) = vm.run_child.take() {
            let deadline = Instant::now() + Duration::from_secs(60);
            while Instant::now() < deadline {
                if child.try_wait()?.is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        vm.stop();
        fs::write(base_ready, b"ready\n")?;
        println!("=== Cached template VM {base_vm} ready ===");
        Ok(())
    }

    fn run_forwarded_suite(
        ssh_key: &Path,
        gw_target: &str,
        gw_ip: &str,
        cl_target: &str,
        cl_ip: &str,
        rfor_bin: &Path,
        test_bin: &Path,
    ) -> Result<()> {
        let endpoints = OriginEndpoints::public_internet();
        let udp_direct_v4 = &endpoints.udp_direct_v4;
        let udp_proxy_v4 = &endpoints.udp_proxy_v4;
        let udp_direct_v6 = &endpoints.udp_direct_v6;
        let udp_proxy_v6 = &endpoints.udp_proxy_v6;

        println!(
            "=== Preparing forwarded-traffic assets on gateway ({gw_ip}) and client ({cl_ip}) ==="
        );
        common::host_scp_to(gw_target, 22, ssh_key, rfor_bin, "/tmp/rfor-fwd-bin")?;
        common::host_scp_to(gw_target, 22, ssh_key, test_bin, "/tmp/rfor-test.bin")?;
        common::host_scp_to(cl_target, 22, ssh_key, test_bin, "/tmp/rfor-test.bin")?;
        common::host_ssh_ok(cl_target, 22, ssh_key, "chmod 755 /tmp/rfor-test.bin")?;

        common::host_ssh_ok(
            gw_target,
            22,
            ssh_key,
            "chmod 755 /tmp/rfor-fwd-bin /tmp/rfor-test.bin && sudo rm -rf /tmp/rfor-fwd-test && mkdir -p /tmp/rfor-fwd-test && sudo sh -c '\
cp /etc/pf.conf /tmp/rfor-fwd-test/pf.conf.bak && \
sysctl -n net.inet.ip.forwarding > /tmp/rfor-fwd-test/ip_forwarding.bak && \
sysctl -n net.inet6.ip6.forwarding > /tmp/rfor-fwd-test/ip6_forwarding.bak && \
(grep -q \"anchor \\\"rfor/\\*\\\"\" /etc/pf.conf || printf \"\\nanchor \\\"rfor/*\\\"\\n\" >> /etc/pf.conf) && \
pfctl -f /etc/pf.conf && \
sysctl -w net.inet.ip.forwarding=1 && \
sysctl -w net.inet6.ip6.forwarding=1'",
        )?;

        let host_tmp = std::env::temp_dir().join(format!("rfor-fwd-host-{}", std::process::id()));
        fs::create_dir_all(&host_tmp)?;
        struct HostTmpGuard(PathBuf);
        impl Drop for HostTmpGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _host_tmp_guard = HostTmpGuard(host_tmp.clone());

        let wire_ready = host_tmp.join("wire.ready");
        let wire_log = host_tmp.join("wire.log");
        let wire_out = fs::File::create(&wire_log)?;
        let wire_err = wire_out.try_clone()?;

        println!(
            "=== Starting point-to-point L3 utun wire ({GW_LINK_IP} <-> {CLIENT_LINK_IP}, {GW_LINK_V6} <-> {CLIENT_LINK_V6}) ==="
        );
        let mut wire_child = ChildGuard(Some(
            Command::new(test_bin)
                .env("RFOR_WIRE_SSH_KEY", ssh_key)
                .env("RFOR_WIRE_GW_TARGET", gw_target)
                .env("RFOR_WIRE_CL_TARGET", cl_target)
                .env("RFOR_WIRE_READY_FILE", &wire_ready)
                .args([
                    "--ignored",
                    "--exact",
                    "macos::macos_suite::host_utun_wire_bridge",
                    "--nocapture",
                ])
                .stdout(Stdio::from(wire_out))
                .stderr(Stdio::from(wire_err))
                .spawn()
                .context("failed to spawn host_utun_wire_bridge")?,
        ));

        let wire_deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < wire_deadline {
            if let Some(child) = wire_child.0.as_mut() {
                if let Some(st) = child.try_wait()? {
                    let log = fs::read_to_string(&wire_log).unwrap_or_default();
                    bail!("utun-wire bridge exited prematurely ({st}):\n{log}");
                }
            }
            if wire_ready.is_file() && fs::metadata(&wire_ready)?.len() > 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        let ready_text = fs::read_to_string(&wire_ready).with_context(|| {
            let log = fs::read_to_string(&wire_log).unwrap_or_default();
            format!("timed out waiting for utun-wire ready file:\n{log}")
        })?;
        let cl_utun = ready_text
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("cl="))
            .ok_or_else(|| anyhow!("failed to parse cl=utunX from {ready_text:?}"))?
            .to_string();

        common::host_ssh_ok(
            cl_target,
            22,
            ssh_key,
            &format!(
                "ping -c 1 -t 2 {GW_LINK_IP} >/dev/null && ping6 -n -c 1 {GW_LINK_V6} >/dev/null"
            ),
        )?;
        println!("PASS: point-to-point L3 wire active ({})", ready_text.trim());

        let rfor_fwd_yaml = render_shared_forwarded_yaml(
            "",
            "utun",
            "  tproxy-proxy-chain: rfor-fwd\n",
            &endpoints,
            false,
            "",
        );

        common::host_ssh_ok(
            gw_target,
            22,
            ssh_key,
            &format!(
                r#"cat >/tmp/rfor-fwd-test/upstream.yaml <<'YAML'
debug: true
socks5-listen: "127.0.0.1:11081"
udp-enabled: true
traffic-intercept:
  mode: manual
outbounds:
  - name: DIRECT
rules:
  - DEFAULT,,DIRECT
YAML
cat >/tmp/rfor-fwd-test/rfor-fwd.yaml <<'YAML'
{rfor_fwd_yaml}YAML"#
            ),
        )?;

        common::host_ssh_ok(
            gw_target,
            22,
            ssh_key,
            "sudo sh -c '\
(nohup /tmp/rfor-fwd-bin -c /tmp/rfor-fwd-test/upstream.yaml -w /tmp/rfor-fwd-test >/tmp/rfor-fwd-test/upstream.log 2>&1 </dev/null & echo $! >/tmp/rfor-fwd-test/upstream.pid) </dev/null >/dev/null 2>&1; \
i=0; while [ $i -lt 20 ]; do grep -q \"socks5 listen: 127.0.0.1:11081\" /tmp/rfor-fwd-test/upstream.log 2>/dev/null && break; sleep 0.25; i=$((i+1)); done; \
grep -q \"socks5 listen: 127.0.0.1:11081\" /tmp/rfor-fwd-test/upstream.log; \
(nohup /tmp/rfor-fwd-bin -c /tmp/rfor-fwd-test/rfor-fwd.yaml -w /tmp/rfor-fwd-test >/tmp/rfor-fwd-test/rfor.log 2>&1 </dev/null & echo $! >/tmp/rfor-fwd-test/rfor.pid) </dev/null >/dev/null 2>&1; \
i=0; while [ $i -lt 30 ]; do grep -q \"utun listen:\" /tmp/rfor-fwd-test/rfor.log 2>/dev/null && break; sleep 0.25; i=$((i+1)); done; \
grep -q \"utun listen:\" /tmp/rfor-fwd-test/rfor.log'",
        )?;

        let gw_log_init =
            common::host_ssh_ok(gw_target, 22, ssh_key, "cat /tmp/rfor-fwd-test/rfor.log")?;
        let pf_anchor = gw_log_init
            .lines()
            .filter(|l| l.contains("macOS forwarded PF anchor active:"))
            .find_map(|l| l.split_whitespace().find(|w| w.starts_with("rfor/")))
            .ok_or_else(|| anyhow!("failed to extract PF anchor from gateway log:\n{gw_log_init}"))?
            .to_string();

        common::host_ssh_ok(
            gw_target,
            22,
            ssh_key,
            &format!(
                "sudo pfctl -a '{pf_anchor}' -sr | grep -q 'route-to' && \
sudo pfctl -a '{pf_anchor}' -t rfor_np4 -T show | grep -q '30\\.0\\.0\\.0/8' && \
sudo pfctl -a '{pf_anchor}' -t rfor_np6 -T show | grep -q '2001:db8:cafe::/48'"
            ),
        )?;
        println!("PASS: gateway forwarded-only utun + PF route-to anchor ({pf_anchor}) active");

        common::host_ssh_ok(
            gw_target,
            22,
            ssh_key,
            &format!(
                "sudo sh -c '\
ifconfig en0 alias 198.51.100.77/32 && \
i=0; while [ $i -lt 20 ]; do pfctl -a \"{pf_anchor}\" -t rfor_np4 -T show 2>/dev/null | grep -q \"198\\.51\\.100\\.77\" && break; sleep 0.25; i=$((i+1)); done; \
pfctl -a \"{pf_anchor}\" -t rfor_np4 -T show | grep -q \"198\\.51\\.100\\.77\" && \
ifconfig en0 -alias 198.51.100.77 && \
i=0; while [ $i -lt 20 ]; do pfctl -a \"{pf_anchor}\" -t rfor_np4 -T show 2>/dev/null | grep -q \"198\\.51\\.100\\.77\" || break; sleep 0.25; i=$((i+1)); done; \
! pfctl -a \"{pf_anchor}\" -t rfor_np4 -T show | grep -q \"198\\.51\\.100\\.77\"'"
            ),
        )?;
        println!("PASS: dynamic PF bypass tables refreshed on host address add/remove");

        common::host_ssh_ok(
            gw_target,
            22,
            ssh_key,
            &format!(
                "sudo sh -c '\
ifconfig lo0 alias {udp_direct_v4} netmask 255.255.255.255 && \
ifconfig lo0 alias {udp_proxy_v4} netmask 255.255.255.255 && \
ifconfig lo0 inet6 {udp_direct_v6} prefixlen 128 alias && \
ifconfig lo0 inet6 {udp_proxy_v6} prefixlen 128 alias; \
(nohup /tmp/rfor-test.bin --ignored --exact macos::macos_suite::in_vm_macos_udp_echo --nocapture >/tmp/rfor-fwd-test/udp_server.log 2>&1 </dev/null & echo $! >/tmp/rfor-fwd-test/udp_server.pid) </dev/null >/dev/null 2>&1; \
i=0; while [ $i -lt 20 ]; do grep -q READY /tmp/rfor-fwd-test/udp_server.log 2>/dev/null && break; sleep 0.25; i=$((i+1)); done; \
grep -q READY /tmp/rfor-fwd-test/udp_server.log'"
            ),
        )?;
        println!("PASS: gateway dual-stack UDP echo and full-cone server active");

        common::host_ssh_ok(
            gw_target,
            22,
            ssh_key,
            "RFOR_IN_VM_CLIENT=1 RFOR_ORIGIN_MODE=public RFOR_FWD_PHASE=https-probe /tmp/rfor-test.bin --ignored --exact in_vm_forwarded_client --nocapture",
        )?;
        let gw_log_after_local =
            common::host_ssh_ok(gw_target, 22, ssh_key, "cat /tmp/rfor-fwd-test/rfor.log")?;
        if gw_log_after_local
            .lines()
            .any(|l| (l.contains(gw_ip) || l.contains(GW_LINK_IP)) && l.contains("-> Outbound("))
        {
            bail!(
                "gateway host-local traffic was unexpectedly intercepted in local-traffic: false mode"
            );
        }
        println!("PASS: gateway host-local traffic bypassed interception");

        common::host_ssh_ok(
            cl_target,
            22,
            ssh_key,
            &format!(
                "sudo sh -c '\
for ip in 1.1.1.1 1.0.0.1 8.8.8.8 {udp_direct_v4} {udp_proxy_v4}; do \
  route -n delete -host $ip >/dev/null 2>&1 || true; \
  route -n add -host $ip {GW_LINK_IP} >/dev/null; \
done; \
for ip6 in {udp_direct_v6} {udp_proxy_v6}; do \
  route -n delete -inet6 -host $ip6 >/dev/null 2>&1 || true; \
  route -n add -inet6 -host $ip6 -interface {cl_utun} >/dev/null; \
done'"
            ),
        )?;

        common::host_ssh_ok(
            cl_target,
            22,
            ssh_key,
            "RFOR_IN_VM_CLIENT=1 RFOR_ORIGIN_MODE=public RFOR_FWD_PHASE=main /tmp/rfor-test.bin --ignored --exact in_vm_forwarded_client --nocapture",
        )?;
        std::thread::sleep(Duration::from_millis(500));

        let gw_log =
            common::host_ssh_ok(gw_target, 22, ssh_key, "cat /tmp/rfor-fwd-test/rfor.log")?;
        let up_log = common::host_ssh_ok(
            gw_target,
            22,
            ssh_key,
            "cat /tmp/rfor-fwd-test/upstream.log",
        )?;
        assert_forwarded_gateway_logs("macOS", CLIENT_LINK_IP, &endpoints, &gw_log, &up_log)?;
        println!(
            "PASS: forwarded TCP/HTTP/TLS/DNS/QUIC/IPv4+IPv6 UDP and symmetric rejection succeeded"
        );

        common::host_ssh_ok(
            gw_target,
            22,
            ssh_key,
            "sudo sh -c '\
sed -i \"\" \"s/udp-fullcone: false/udp-fullcone: true/\" /tmp/rfor-fwd-test/rfor-fwd.yaml && \
kill -HUP $(cat /tmp/rfor-fwd-test/rfor.pid) && \
i=0; while [ $i -lt 20 ]; do grep -q \"Settings reloaded successfully.\" /tmp/rfor-fwd-test/rfor.log 2>/dev/null && break; sleep 0.25; i=$((i+1)); done; \
grep -q \"Settings reloaded successfully.\" /tmp/rfor-fwd-test/rfor.log'",
        )?;
        common::host_ssh_ok(
            cl_target,
            22,
            ssh_key,
            "RFOR_IN_VM_CLIENT=1 RFOR_ORIGIN_MODE=public RFOR_FWD_PHASE=fullcone /tmp/rfor-test.bin --ignored --exact in_vm_forwarded_client --nocapture",
        )?;
        println!("PASS: forwarded full-cone UDP (SIGHUP reload) delivered port-9002 replies");

        common::host_ssh_ok(
            gw_target,
            22,
            ssh_key,
            &format!(
                "sudo sh -c '\
pid=$(cat /tmp/rfor-fwd-test/rfor.pid); kill -9 $pid; \
i=0; while [ $i -lt 20 ]; do kill -0 $pid 2>/dev/null || break; sleep 0.1; i=$((i+1)); done; \
pfctl -a \"{pf_anchor}\" -sr | grep -q route-to && \
: >/tmp/rfor-fwd-test/rfor-recovered.log; \
(nohup /tmp/rfor-fwd-bin -c /tmp/rfor-fwd-test/rfor-fwd.yaml -w /tmp/rfor-fwd-test >/tmp/rfor-fwd-test/rfor-recovered.log 2>&1 </dev/null & echo $! >/tmp/rfor-fwd-test/rfor.pid) </dev/null >/dev/null 2>&1; \
i=0; while [ $i -lt 30 ]; do grep -q \"utun listen:\" /tmp/rfor-fwd-test/rfor-recovered.log 2>/dev/null && break; sleep 0.25; i=$((i+1)); done; \
grep -q \"utun listen:\" /tmp/rfor-fwd-test/rfor-recovered.log && \
pfctl -a \"{pf_anchor}\" -sr | grep -q route-to'"
            ),
        )?;
        common::host_ssh_ok(
            cl_target,
            22,
            ssh_key,
            "RFOR_IN_VM_CLIENT=1 RFOR_ORIGIN_MODE=public RFOR_FWD_PHASE=https-probe /tmp/rfor-test.bin --ignored --exact in_vm_forwarded_client --nocapture",
        )?;
        println!(
            "PASS: restart after kill -9 idempotently reloaded PF anchor and restored forwarded HTTPS"
        );

        let rec_log = common::host_ssh_ok(
            gw_target,
            22,
            ssh_key,
            "cat /tmp/rfor-fwd-test/rfor-recovered.log",
        )?;
        let before_utun = rec_log
            .lines()
            .filter(|l| l.contains("utun listen:"))
            .find_map(|l| l.split_whitespace().find(|w| w.starts_with("utun")))
            .unwrap_or_default()
            .to_string();

        common::host_ssh_ok(
            gw_target,
            22,
            ssh_key,
            "sudo sh -c '\
pid=$(cat /tmp/rfor-fwd-test/rfor.pid); kill -TERM $pid; \
i=0; while [ $i -lt 20 ]; do kill -0 $pid 2>/dev/null || break; sleep 0.25; i=$((i+1)); done; \
! kill -0 $pid 2>/dev/null'",
        )?;
        let anchor_after = common::host_ssh_ok(
            gw_target,
            22,
            ssh_key,
            &format!("sudo pfctl -a '{pf_anchor}' -sr 2>/dev/null || true"),
        )?;
        if !anchor_after.trim().is_empty() {
            bail!("PF anchor {pf_anchor} still had rules after SIGTERM: {anchor_after}");
        }
        if !before_utun.is_empty() {
            let ifc = common::host_ssh(
                gw_target,
                22,
                ssh_key,
                &format!("ifconfig {before_utun} >/dev/null 2>&1"),
            )?;
            if ifc.success() {
                bail!("utun interface {before_utun} still existed after SIGTERM");
            }
        }
        println!("PASS: SIGTERM flushed PF anchor and destroyed {before_utun}");
        Ok(())
    }

    #[tokio::test]
    #[ignore = "runs inside disposable macOS Tart gateway VM"]
    async fn in_vm_macos_local() -> Result<()> {
        let rfor_bin = std::env::var("RFOR_GUEST_BIN")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/tmp/rfor-local-traffic.bin"));
        run_macos_local(&rfor_bin).await
    }

    #[tokio::test]
    #[ignore = "runs dual-stack UDP echo/fullcone server inside macOS Tart gateway VM"]
    async fn in_vm_macos_udp_echo() -> Result<()> {
        let ep = OriginEndpoints::public_internet();
        common::servers::run_macos_udp_echo(
            &ep.udp_direct_v4,
            &ep.udp_proxy_v4,
            &ep.udp_direct_v6,
            &ep.udp_proxy_v6,
        )
        .await
    }

    #[test]
    #[ignore = "runs L3 utun wire endpoint inside macOS Tart VM"]
    fn in_vm_utun_wire_guest() -> Result<()> {
        let local_ip = std::env::var("RFOR_WIRE_LOCAL")?;
        let peer_ip = std::env::var("RFOR_WIRE_PEER")?;
        let v6 = std::env::var("RFOR_WIRE_V6").ok().filter(|s| !s.is_empty());
        run_wire_guest(&local_ip, &peer_ip, v6.as_deref())
    }

    #[test]
    #[ignore = "runs host-side SSH L3 utun wire bridge between two Tart VMs"]
    fn host_utun_wire_bridge() -> Result<()> {
        let ssh_key = std::env::var("RFOR_WIRE_SSH_KEY")?;
        let gw_target = std::env::var("RFOR_WIRE_GW_TARGET")?;
        let cl_target = std::env::var("RFOR_WIRE_CL_TARGET")?;
        let ready_file = std::env::var("RFOR_WIRE_READY_FILE")?;
        run_wire_bridge(
            &ssh_key,
            &gw_target,
            &cl_target,
            GW_LINK_IP,
            CLIENT_LINK_IP,
            &ready_file,
            Some(GW_LINK_V6),
            Some(CLIENT_LINK_V6),
        )
    }

    pub fn macos_tart_integration() -> Result<()> {
        if std::env::consts::ARCH != "aarch64" {
            bail!(
                "tart requires Apple Silicon (arm64); current arch: {}",
                std::env::consts::ARCH
            );
        }
        let tart_ok = Command::new("tart")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !tart_ok {
            bail!("`tart` not found; install with `brew install cirruslabs/cli/tart`");
        }

        let oci_image = std::env::var("MACOS_OCI_IMAGE")
            .unwrap_or_else(|_| "ghcr.io/cirruslabs/macos-sequoia-base:latest".to_string());
        let base_vm = std::env::var("MACOS_BASE_VM")
            .unwrap_or_else(|_| "rfor-macos-sequoia-base".to_string());
        let guest_user = std::env::var("GUEST_USER").unwrap_or_else(|_| "admin".to_string());
        let guest_pass = std::env::var("GUEST_PASS").unwrap_or_else(|_| "admin".to_string());
        let skip_build = std::env::var("RFOR_SKIP_BUILD").as_deref() == Ok("1");
        let skip_local = std::env::var("RFOR_SKIP_LOCAL").as_deref() == Ok("1");
        let skip_forwarded = std::env::var("RFOR_SKIP_FORWARDED").as_deref() == Ok("1");

        let cache_dir = common::cache_root().join("rfor/macos-tart");
        fs::create_dir_all(&cache_dir)?;
        let ssh_key = std::env::var("SSH_KEY")
            .map(PathBuf::from)
            .unwrap_or_else(|_| cache_dir.join("id_ed25519"));
        let pub_key_path = common::ensure_ed25519_key(&ssh_key, "rfor-macos-tart")?;
        let pub_key = fs::read_to_string(&pub_key_path)?.trim().to_string();
        let base_ready = cache_dir.join(format!("{base_vm}.ready"));

        let (rfor_bin, test_bin) = common::ensure_host_release_binaries(skip_build)?;
        prepare_base_vm(
            &base_vm,
            &base_ready,
            &oci_image,
            &guest_user,
            &guest_pass,
            &ssh_key,
            &pub_key,
        )?;

        let pid = std::process::id();
        let gw_vm_name = format!("rfor-macos-test-{pid}");
        let gw_log = std::env::temp_dir().join(format!("{gw_vm_name}.log"));
        println!("=== Cloning and booting disposable gateway VM: {gw_vm_name} ===");
        let gw_vm = TartVm::clone_and_boot(&base_vm, gw_vm_name, &gw_log)?;
        let gw_ip = gw_vm.wait_ip(Duration::from_secs(240))?;
        let gw_target = format!("{guest_user}@{gw_ip}");
        common::wait_host_ssh(&gw_target, 22, &ssh_key, Duration::from_secs(120))?;
        println!("PASS: macOS gateway VM reachable over SSH at {gw_ip}");

        if !skip_local {
            common::host_scp_to(
                &gw_target,
                22,
                &ssh_key,
                &rfor_bin,
                "/tmp/rfor-local-traffic.bin",
            )?;
            common::host_scp_to(
                &gw_target,
                22,
                &ssh_key,
                &test_bin,
                "/tmp/rfor-test.bin",
            )?;
            common::host_ssh_ok(
                &gw_target,
                22,
                &ssh_key,
                "chmod 755 /tmp/rfor-local-traffic.bin /tmp/rfor-test.bin",
            )?;
            let ok = common::host_ssh_inherit(
                &gw_target,
                22,
                &ssh_key,
                "sudo RFOR_ALLOW_UTUN_TEST=1 RFOR_GUEST_BIN=/tmp/rfor-local-traffic.bin /tmp/rfor-test.bin --ignored --exact macos::macos_suite::in_vm_macos_local --nocapture",
            )?;
            if !ok {
                bail!("macOS local-traffic guest suite failed");
            }
        }

        if !skip_forwarded {
            let cl_vm_name = format!("rfor-macos-client-{pid}");
            let cl_log = std::env::temp_dir().join(format!("{cl_vm_name}.log"));
            println!("=== Cloning and booting disposable client VM: {cl_vm_name} ===");
            let cl_vm = TartVm::clone_and_boot(&base_vm, cl_vm_name, &cl_log)?;
            let cl_ip = cl_vm.wait_ip(Duration::from_secs(240))?;
            let cl_target = format!("{guest_user}@{cl_ip}");
            common::wait_host_ssh(&cl_target, 22, &ssh_key, Duration::from_secs(120))?;
            println!("PASS: macOS client VM reachable over SSH at {cl_ip}");

            run_forwarded_suite(
                &ssh_key, &gw_target, &gw_ip, &cl_target, &cl_ip, &rfor_bin, &test_bin,
            )?;
            drop(cl_vm);
        }

        drop(gw_vm);
        Ok(())
    }
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires Apple Silicon macOS with `tart` installed; run with `cargo test --test integration macos_tart_integration -- --ignored --nocapture`"]
fn macos_tart_integration() -> anyhow::Result<()> {
    macos_suite::macos_tart_integration()
}
