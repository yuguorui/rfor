//! End-to-end macOS `NETransparentProxyProvider` System Extension integration suite via `tart`.
//!
//! Exercises the signed & notarized `rfor.app` (`RforExtension.systemextension`) inside a
//! headless Tart macOS VM (`rfor-sysext-test` by default), covering:
//! - DMG / `.app` Gatekeeper verification (`spctl`) and System Extension activation
//! - Root log path & permission hardening (`/Library/Logs/rfor` `0700`, `rfor-ne.log` `0600`,
//!   CLI rejection of untrusted `log_path`, absence of `/tmp/rfor-ne*`)
//! - TCP 443 TLS SNI routing (`SOCKS5 PROXY`, `DIRECT`, `DROP`) and `flow.isBound` (`IP_BOUND_IF`) bypass
//! - UDP 53 DNS sniffing & relay (`DROP` -> immediate `NXDOMAIN`, `DIRECT`, and domain-routed
//!   `SOCKS5 UDP ASSOCIATE` relay)
//! - UDP 443 RFC 9000/9369 QUIC v1/v2 Initial SNI decryption & bidirectional datagram relay
//!   (`DIRECT`, `SOCKS5 UDP ASSOCIATE`, and `DROP`)
//! - Authenticated `STATS` / `LOGS` provider IPC, live `reload`, and empty `allowlist` bypass

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use crate::common;
use crate::common::probes::build_quic_initial_packet;

struct TartVmGuard {
    vm_name: String,
    started_by_us: bool,
    child: Option<Child>,
}

impl Drop for TartVmGuard {
    fn drop(&mut self) {
        if self.started_by_us {
            let _ = Command::new("tart")
                .args(["stop", &self.vm_name])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            if let Some(mut c) = self.child.take() {
                let _ = c.wait();
            }
        }
    }
}

fn tart_exec_stdin(vm_name: &str, remote_cmd: &str, stdin_bytes: &[u8]) -> Result<String> {
    let mut child = Command::new("tart")
        .args(["exec", "-i", vm_name, "bash", "-c", remote_cmd])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to spawn tart exec on {vm_name}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_bytes)
            .context("failed writing stdin to tart exec")?;
    }

    let out = child
        .wait_with_output()
        .context("failed waiting for tart exec")?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if !out.status.success() {
        bail!(
            "tart exec failed (status={}):\n--- stdout ---\n{}\n--- stderr ---\n{}",
            out.status,
            stdout,
            stderr
        );
    }
    Ok(stdout)
}

fn find_built_dmg(out_dir: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(out_dir).ok()?;
    let mut dmgs: Vec<(std::time::SystemTime, PathBuf)> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("dmg"))
        .filter_map(|p| {
            let mtime = fs::metadata(&p).and_then(|m| m.modified()).ok()?;
            Some((mtime, p))
        })
        .collect();
    dmgs.sort_by_key(|(mtime, _)| *mtime);
    dmgs.pop().map(|(_, p)| p)
}

fn ensure_tart_vm_running(vm_name: &str) -> Result<TartVmGuard> {
    let list_out = Command::new("tart")
        .arg("list")
        .output()
        .context("`tart` CLI not found; install tart to run macOS System Extension E2E")?;
    if !list_out.status.success() {
        bail!("`tart list` failed");
    }
    let list_str = String::from_utf8_lossy(&list_out.stdout);
    let mut found = false;
    let mut already_running = false;
    for line in list_str.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.get(1) == Some(&vm_name) {
            found = true;
            already_running = cols.last() == Some(&"running");
            break;
        }
    }
    if !found {
        bail!("Tart VM '{vm_name}' not found in `tart list` (override via RFOR_TART_VM)");
    }

    let child = if already_running {
        None
    } else {
        println!("=== Starting headless Tart VM '{vm_name}' ===");
        Some(
            Command::new("tart")
                .args(["run", "--no-graphics", vm_name])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .with_context(|| format!("failed to start Tart VM '{vm_name}'"))?,
        )
    };

    let guard = TartVmGuard {
        vm_name: vm_name.to_string(),
        started_by_us: !already_running,
        child,
    };

    let ip_out = Command::new("tart")
        .args(["ip", "--wait", "60", vm_name])
        .output()
        .context("failed waiting for Tart VM IP")?;
    if !ip_out.status.success() {
        bail!(
            "`tart ip --wait 60 {vm_name}` failed: {}",
            String::from_utf8_lossy(&ip_out.stderr)
        );
    }
    let vm_ip = String::from_utf8_lossy(&ip_out.stdout).trim().to_string();
    println!("=== Tart VM '{vm_name}' reachable at {vm_ip}; waiting for guest agent ===");

    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        if tart_exec_stdin(vm_name, "true", b"").is_ok() {
            break;
        }
        if Instant::now() >= deadline {
            bail!("timed out waiting for `tart exec` guest agent in '{vm_name}'");
        }
        std::thread::sleep(Duration::from_millis(500));
    }

    Ok(guard)
}

#[test]
#[ignore = "requires Tart VM `rfor-sysext-test` + notarized `rfor.app`; run via `make macos-test`"]
fn macos_tart_integration() -> Result<()> {
    let vm_name = std::env::var("RFOR_TART_VM").unwrap_or_else(|_| "rfor-sysext-test".to_string());
    let repo = common::repo_root();
    let macos_out = repo.join("target/macos-ne");
    let dmg_opt = find_built_dmg(&macos_out);
    if dmg_opt.is_none() && !macos_out.join("rfor.app").exists() {
        bail!(
            "No signed/notarized rfor.app or .dmg found in {}; run `./macos/RforProxy/release.sh` first",
            macos_out.display()
        );
    }

    let rfor_cli_bin = PathBuf::from(env!("CARGO_BIN_EXE_rfor"));
    let rfor_cli_bytes = fs::read(&rfor_cli_bin)
        .with_context(|| format!("failed to read {}", rfor_cli_bin.display()))?;

    // Build real RFC 9000 / RFC 9369 QUIC Initial datagrams (1200 bytes, AEAD + header protected).
    let quic_direct_pkt = build_quic_initial_packet("cloudflare-quic.com", "v1")?;
    let quic_proxy_pkt = build_quic_initial_packet("cloudflare.com", "v1")?;
    let quic_drop_pkt = build_quic_initial_packet("quic-drop.test", "v2")?;

    let _vm = ensure_tart_vm_running(&vm_name)?;

    if let Some(dmg_path) = dmg_opt {
        println!("=== Verifying {} & System Extension state in Tart VM ===", dmg_path.display());
        let dmg_bytes = fs::read(&dmg_path)?;
        tart_exec_stdin(&vm_name, "cat > /tmp/rfor-e2e.dmg", &dmg_bytes)?;
        let install_out = tart_exec_stdin(
            &vm_name,
            r#"set -euo pipefail
spctl --assess --type open --context context:primary-signature -vv /tmp/rfor-e2e.dmg
MNT=$(hdiutil attach -nobrowse -readonly /tmp/rfor-e2e.dmg | awk '/\/Volumes\// {sub(/^.*\/Volumes\//, "/Volumes/"); print; exit}')
DMG_VER="$(defaults read "$MNT/rfor.app/Contents/Info" CFBundleShortVersionString)/$(defaults read "$MNT/rfor.app/Contents/Info" CFBundleVersion)"
CUR_VER=""
if [ -d /Applications/rfor.app ]; then
  CUR_VER="$(defaults read /Applications/rfor.app/Contents/Info CFBundleShortVersionString 2>/dev/null || true)/$(defaults read /Applications/rfor.app/Contents/Info CFBundleVersion 2>/dev/null || true)"
fi
SYSEXT_LIST="$(systemextensionsctl list || true)"
if [ "$CUR_VER" != "$DMG_VER" ] || ! echo "$SYSEXT_LIST" | grep -q "yuguorui.RforApp.RforExtension.*\[activated enabled\]"; then
  echo "Updating /Applications/rfor.app in-place ($CUR_VER -> $DMG_VER)"
  /Applications/rfor.app/Contents/MacOS/rfor stop 2>/dev/null || true
  # Copy in-place with `ditto` (never `rm -rf /Applications/rfor.app`, which causes
  # `nesessionmanager` to wipe the user-approved `NETransparentProxyManager` profile).
  echo admin | sudo -S ditto "$MNT/rfor.app" /Applications/rfor.app
  /Applications/rfor.app/Contents/MacOS/rfor activate
fi
hdiutil detach "$MNT" >/dev/null
rm -f /tmp/rfor-e2e.dmg
spctl --assess --type execute -vv /Applications/rfor.app
systemextensionsctl list
"#,
            b"",
        )?;
        println!("{install_out}");
        if !install_out.contains("[activated enabled]") {
            bail!("RforExtension is not `[activated enabled]`:\n{install_out}");
        }
    }

    println!("=== Staging standalone SOCKS5 TCP+UDP upstream & QUIC Initial probes ===");
    tart_exec_stdin(
        &vm_name,
        "cat > /tmp/rfor-upstream && chmod 755 /tmp/rfor-upstream",
        &rfor_cli_bytes,
    )?;
    tart_exec_stdin(&vm_name, "cat > /tmp/quic-direct.bin", &quic_direct_pkt)?;
    tart_exec_stdin(&vm_name, "cat > /tmp/quic-proxy.bin", &quic_proxy_pkt)?;
    tart_exec_stdin(&vm_name, "cat > /tmp/quic-drop.bin", &quic_drop_pkt)?;

    println!("=== Running macOS System Extension TCP + UDP 53/443 QUIC E2E suite ===");
    let e2e_script = r#"set -euo pipefail
RFOR="/Applications/rfor.app/Contents/MacOS/rfor"
rm -f /tmp/rfor-upstream.log /tmp/evil-ne.log /tmp/rfor-ne.log /tmp/rfor-ne-traffic.json

cat > /tmp/rfor-upstream.yaml <<'YAML'
debug: true
socks5-listen: "127.0.0.1:19080"
udp-enabled: true
udp-timeout: 30
traffic-intercept:
  mode: manual
outbounds:
  - name: DIRECT
rules:
  - DEFAULT,,DIRECT
YAML

/tmp/rfor-upstream -c /tmp/rfor-upstream.yaml >/tmp/rfor-upstream.log 2>&1 &
UP_PID=$!
trap 'rc=$?; if [ $rc -ne 0 ]; then echo "=== rfor-upstream.log ===" >&2; tail -n 40 /tmp/rfor-upstream.log >&2 || true; fi; kill $UP_PID 2>/dev/null || true; "$RFOR" stop 2>/dev/null || true; rm -f /tmp/rfor-upstream /tmp/rfor-upstream.yaml /tmp/rfor-upstream.log /tmp/quic-*.bin /tmp/e2e-*.yaml' EXIT
sleep 0.6

cat > /tmp/e2e-1.yaml <<'YAML'
debug: true
udp-enabled: true
udp-timeout: 30

drop-reply:
  dns: nxdomain

traffic-intercept:
  mode: auto
  ports: [53, 80, 443]
  app-filter-mode: blocklist
  app-blocklist:
    - "rfor-upstream"

outbounds:
  - name: PROXY
    url: socks5://127.0.0.1:19080
  - name: DIRECT
  - name: DROP
    url: drop://0.0.0.0

rules:
  - DEFAULT,,DIRECT
  - DOMAIN,example.com,PROXY
  - DOMAIN,cloudflare.com,PROXY
  - DOMAIN,ads.test,DROP
  - DOMAIN,quic-drop.test,DROP
YAML

# 1. CLI must reject untrusted log_path argument AND non-NE modes (e.g. mode: manual)
if "$RFOR" start /tmp/e2e-1.yaml /tmp/evil-ne.log 2>/dev/null; then
  echo "FAIL: expected extra log_path argument to be rejected" >&2
  exit 1
fi
if "$RFOR" start /tmp/rfor-upstream.yaml 2>/dev/null; then
  echo "FAIL: expected rfor.app start to reject mode: manual" >&2
  exit 1
fi
echo "PASS [1/12]: CLI rejected untrusted log_path argument and non-NE (manual) mode"

# 2. Start System Extension transparent proxy & verify root log permissions
"$RFOR" start /tmp/e2e-1.yaml
"$RFOR" status
if "$RFOR" reload /tmp/rfor-upstream.yaml 2>/dev/null; then
  echo "FAIL: expected rfor.app reload to reject mode: manual" >&2
  exit 1
fi
sleep 1

if [ -e /tmp/evil-ne.log ] || [ -e /tmp/rfor-ne.log ] || [ -e /tmp/rfor-ne-traffic.json ]; then
  echo "FAIL: unexpected file created in /tmp" >&2
  exit 1
fi
DIR_PERM=$(stat -f "%Mp%Lp %Su:%Sg" "$HOME/Library/Logs/rfor")
FILE_PERM=$(stat -f "%Mp%Lp %Su:%Sg" "$HOME/Library/Logs/rfor/rfor-ne.log")
[ "$DIR_PERM" = "0700 $(id -un):$(id -gn)" ]
[ "$FILE_PERM" = "0600 $(id -un):$(id -gn)" ]
echo "PASS [2/12]: Private user log permissions verified ($DIR_PERM, $FILE_PERM, no /tmp artifacts)"

# 3. TCP 443 TLS SNI -> SOCKS5 PROXY
curl -fsS --max-time 10 https://example.com >/dev/null
grep -q "SOCKS5:.*:STREAM -> example.com:443" /tmp/rfor-upstream.log
echo "PASS [3/12]: TCP 443 TLS SNI (example.com) relayed via SOCKS5 STREAM"

# 4. TCP 443 TLS SNI -> DIRECT
curl -fsS --max-time 10 -I https://one.one.one.one >/dev/null
if grep -q "one.one.one.one" /tmp/rfor-upstream.log; then
  echo "FAIL: DIRECT domain hit SOCKS5 upstream" >&2
  exit 1
fi
echo "PASS [4/12]: TCP 443 TLS SNI (one.one.one.one) routed DIRECT"

# 5. Interface-bound socket (IP_BOUND_IF via --interface en0) -> native OS bypass
BEFORE_TCP=$(grep -c "SOCKS5:.*:STREAM -> example.com:443" /tmp/rfor-upstream.log)
curl -fsS --interface en0 --max-time 10 https://example.com >/dev/null
AFTER_TCP=$(grep -c "SOCKS5:.*:STREAM -> example.com:443" /tmp/rfor-upstream.log)
[ "$BEFORE_TCP" = "$AFTER_TCP" ]
echo "PASS [5/12]: Interface-bound flow (--interface en0 / flow.isBound) bypassed natively"

# 6. UDP 53 DNS DROP -> immediate NXDOMAIN
DIG_DROP=$(dig @1.1.1.1 ads.test A +time=3 +tries=1)
echo "$DIG_DROP" | grep -q "status: NXDOMAIN"
echo "PASS [6/12]: UDP 53 DNS (ads.test) returned immediate NXDOMAIN"

# 7. UDP 53 DNS DIRECT relay
DIG_DIRECT=$(dig @1.1.1.1 one.one.one.one A +short +time=3 +tries=2 | head -n 1)
[ -n "$DIG_DIRECT" ]
if grep -q "DGRAM -> .*1.1.1.1:53" /tmp/rfor-upstream.log; then
  echo "FAIL: DIRECT DNS unexpectedly hit SOCKS5 UDP upstream" >&2
  exit 1
fi
echo "PASS [7/12]: UDP 53 DNS (one.one.one.one -> $DIG_DIRECT) relayed DIRECT"

# 8. UDP 53 DNS sniffed domain -> SOCKS5 UDP ASSOCIATE relay
DIG_PROXY=$(dig @1.1.1.1 example.com A +short +time=4 +tries=2 | head -n 1)
[ -n "$DIG_PROXY" ]
grep -q "SOCKS5:.*:DGRAM -> .*1.1.1.1:53" /tmp/rfor-upstream.log
echo "PASS [8/12]: UDP 53 DNS (example.com -> $DIG_PROXY) relayed via SOCKS5 UDP ASSOCIATE"

# Helper to send a QUIC Initial datagram to 1.1.1.1:443 and inspect reply
python3 - <<'PY'
import socket, sys, time

def send_quic(pkt_path, expect_reply):
    pkt = open(pkt_path, "rb").read()
    assert len(pkt) == 1200, f"expected 1200-byte QUIC Initial, got {len(pkt)}"
    last_err = None
    attempts = 3 if expect_reply else 1
    for _ in range(attempts):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3.0 if expect_reply else 0.8)
        try:
            s.sendto(pkt, ("1.1.1.1", 443))
            data, peer = s.recvfrom(65535)
            s.close()
            if not expect_reply:
                sys.exit(f"FAIL: dropped QUIC Initial {pkt_path} received {len(data)}B reply from {peer}")
            assert len(data) >= 20 and (data[0] & 0x80) != 0, f"invalid QUIC Long Header reply len={len(data)}"
            return len(data)
        except socket.timeout as e:
            s.close()
            if not expect_reply:
                return 0
            last_err = e
            time.sleep(0.2)
    sys.exit(f"FAIL: QUIC Initial {pkt_path} timed out: {last_err}")

n_dir = send_quic("/tmp/quic-direct.bin", True)
print(f"PASS [9/12]: UDP 443 QUIC v1 Initial (cloudflare-quic.com) relayed DIRECT (rx={n_dir}B)")

n_prx = send_quic("/tmp/quic-proxy.bin", True)
print(f"PASS [10/12]: UDP 443 QUIC v1 Initial (cloudflare.com) relayed via SOCKS5 UDP ASSOCIATE (rx={n_prx}B)")

send_quic("/tmp/quic-drop.bin", False)
print("PASS [11/12]: UDP 443 QUIC v2 Initial (quic-drop.test) dropped cleanly")
PY

grep -q "SOCKS5:.*:DGRAM -> .*1.1.1.1:443" /tmp/rfor-upstream.log

# Verify telemetry snapshot + authenticated LOGS IPC + hot reload + empty allowlist
STATS_JSON=$("$RFOR" stats)
python3 - "$STATS_JSON" <<'PY'
import json, sys
s = json.loads(sys.argv[1])
flows = s.get("recent_flows", [])
def has_flow(proto, target, action):
    return any(f.get("protocol") == proto and f.get("target") == target and f.get("action") == action for f in flows)

expected = [
    ("UDP", "ads.test:53", "DROP"),
    ("UDP", "example.com:53", "PROXY"),
    ("UDP", "cloudflare-quic.com:443", "DIRECT"),
    ("UDP", "cloudflare.com:443", "PROXY"),
    ("UDP", "quic-drop.test:443", "DROP"),
]
missing = [e for e in expected if not has_flow(*e)]
if missing:
    sys.exit(f"FAIL: missing expected UDP flows in STATS IPC: {missing}\nall flows: {flows}")
PY

LOGS_OUT=$("$RFOR" logs)
echo "$LOGS_OUT" | grep -q "NETransparentProxy"

# 12. Hot reload (DROP enforcement + empty Allowlist bypass)
cat > /tmp/e2e-2.yaml <<'YAML'
debug: true
udp-enabled: true
udp-timeout: 30
traffic-intercept:
  mode: auto
  ports: [53, 80, 443]
outbounds:
  - name: DIRECT
  - name: DROP
    url: drop://0.0.0.0
rules:
  - DEFAULT,,DIRECT
  - DOMAIN,example.com,DROP
YAML
"$RFOR" reload /tmp/e2e-2.yaml
if curl -fsS --max-time 5 https://example.com >/dev/null 2>&1; then
  echo "FAIL: example.com succeeded despite DROP after hot reload" >&2
  exit 1
fi

cat > /tmp/e2e-3.yaml <<'YAML'
debug: true
udp-enabled: true
udp-timeout: 30
traffic-intercept:
  mode: auto
  ports: [53, 80, 443]
  app-filter-mode: allowlist
  app-allowlist: []
outbounds:
  - name: DIRECT
  - name: DROP
    url: drop://0.0.0.0
rules:
  - DEFAULT,,DIRECT
  - DOMAIN,example.com,DROP
YAML
"$RFOR" reload /tmp/e2e-3.yaml
curl -fsS --max-time 10 https://example.com >/dev/null

"$RFOR" stop
DISC_LOGS=$("$RFOR" logs)
echo "$DISC_LOGS" | grep -q "NETransparentProxy"
"$RFOR" clear-logs
[ "$(stat -f "%z" "$HOME/Library/Logs/rfor/rfor-ne.log")" = "0" ]
echo "PASS [12/12]: STATS/LOGS IPC, disconnected logs/clear-logs, UDP 53/443 telemetry, hot reload DROP, and empty Allowlist bypass verified"
"#;

    let suite_out = tart_exec_stdin(&vm_name, e2e_script.as_ref(), b"")?;
    println!("{suite_out}");
    Ok(())
}
