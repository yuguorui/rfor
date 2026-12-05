//! Unified end-to-end integration test suite for `rfor`:
//! - Unprivileged loopback SOCKS5 TCP & UDP E2E (`local_socks5`, runs in standard `cargo test`)
//! - Linux `TPROXY` + `REDIRECT` Docker + QEMU integration & soak (`linux`)
//! - FreeBSD 15.1 `ipfw` Docker + QEMU integration (`freebsd`)
//! - OpenBSD 8.0 `pf` (`divert-to` / `divert-reply` `bind_range`) Docker + QEMU integration (`openbsd`)
//! - macOS `NETransparentProxyProvider` System Extension Tart VM E2E (`macos`)
//! - Parallel multi-OS QEMU orchestrator (`qemu_all_suites`)

mod common;
mod freebsd;
mod linux;
mod local_socks5;
#[cfg(target_os = "macos")]
mod macos;
mod openbsd;

use anyhow::Result;

use common::forwarded_traffic::run_forwarded_client_phase;
use common::servers::OriginEndpoints;

#[tokio::test]
#[ignore = "runs deterministic Origin Suite inside the unified QEMU Docker container"]
async fn in_container_origin_suite() -> Result<()> {
    if std::env::var("RFOR_IN_CONTAINER").as_deref() != Ok("1") {
        anyhow::bail!("in_container_origin_suite requires RFOR_IN_CONTAINER=1");
    }
    common::servers::run_deterministic_origin_suite(&OriginEndpoints::deterministic()).await
}

#[tokio::test]
#[ignore = "bridges container tap-lan/tap-wan over TCP for macOS host QEMU -accel hvf"]
async fn in_container_tap_bridge() -> Result<()> {
    if std::env::var("RFOR_IN_CONTAINER").as_deref() != Ok("1") {
        anyhow::bail!("in_container_tap_bridge requires RFOR_IN_CONTAINER=1");
    }
    common::servers::run_tap_socket_bridge().await
}

#[test]
#[ignore = "runs shared forwarded-traffic client checks inside client-lan netns or guest VM"]
fn in_vm_forwarded_client() -> Result<()> {
    if std::env::var("RFOR_IN_VM_CLIENT").as_deref() != Ok("1") {
        anyhow::bail!("in_vm_forwarded_client requires RFOR_IN_VM_CLIENT=1");
    }
    let phase = std::env::var("RFOR_FWD_PHASE").unwrap_or_else(|_| "main".to_string());
    let endpoints = OriginEndpoints::from_env_or_deterministic();
    run_forwarded_client_phase(&phase, &endpoints)
}

#[tokio::test]
#[ignore = "runs OpenBSD concurrent UDP bind_range stress from client-lan netns"]
async fn in_netns_openbsd_client_stress() -> Result<()> {
    if std::env::var("RFOR_IN_CONTAINER").as_deref() != Ok("1") {
        anyhow::bail!("in_netns_openbsd_client_stress requires RFOR_IN_CONTAINER=1");
    }
    let endpoints = OriginEndpoints::from_env_or_deterministic();
    common::forwarded_traffic::run_openbsd_client_stress(&endpoints).await
}

#[cfg(all(any(target_os = "macos", target_os = "linux"), not(target_env = "musl")))]
fn spawn_prefixed_suite(
    self_exe: &std::path::Path,
    tag: &'static str,
    exact_test: &'static str,
    print_lock: &std::sync::Mutex<()>,
) -> Result<f64> {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use std::time::Instant;
    use anyhow::{bail, Context};

    let t0 = Instant::now();
    let mut child = Command::new(self_exe)
        .current_dir(common::repo_root())
        .env("RFOR_SKIP_BUILD", "1")
        .args(["--ignored", "--exact", exact_test, "--nocapture"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to spawn {exact_test}"))?;

    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();

    std::thread::scope(|s| {
        s.spawn(|| {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                let _g = print_lock.lock().unwrap();
                println!("[{tag}] {line}");
            }
        });
        s.spawn(|| {
            let reader = BufReader::new(stderr);
            for line in reader.lines().map_while(Result::ok) {
                let _g = print_lock.lock().unwrap();
                eprintln!("[{tag}] {line}");
            }
        });
    });

    let status = child.wait()?;
    let secs = t0.elapsed().as_secs_f64();
    if !status.success() {
        bail!("[{tag}] {exact_test} failed after {secs:.1}s");
    }
    Ok(secs)
}

#[cfg(all(any(target_os = "macos", target_os = "linux"), not(target_env = "musl")))]
#[test]
#[ignore = "runs Linux, FreeBSD, and OpenBSD Docker+QEMU integration suites in parallel"]
fn qemu_all_suites() -> Result<()> {
    use std::sync::Mutex;
    use std::time::Instant;
    use anyhow::{bail, Context};

    let total_start = Instant::now();
    common::ensure_docker_available()?;
    let skip_build = std::env::var("RFOR_SKIP_BUILD").as_deref() == Ok("1");
    let self_exe = std::env::current_exe().context("failed to resolve integration test binary")?;

    // Phase 1: in-process sequential warmup (zero subprocess Cargo overhead; race-free on clean hosts).
    let _ = common::qemu::ensure_qemu_docker_image()?;
    let _ = common::qemu::ensure_linux_musl_binaries("integration", skip_build)?;
    let _ = common::ensure_freebsd_binaries(skip_build)?;
    let _ = common::ensure_openbsd_rfor_binary(skip_build)?;
    freebsd::ensure_image()?;
    openbsd::ensure_image()?;

    let prep_secs = total_start.elapsed().as_secs_f64();
    println!(
        "=== Warmup complete in {prep_secs:.1}s; launching Linux, FreeBSD, and OpenBSD suites ==="
    );

    // Phase 2: parallel execution unless `RFOR_SERIAL_SUITES=1`.
    let print_lock = Mutex::new(());
    let suites = [
        ("Linux", "linux::linux_qemu_integration"),
        ("FreeBSD", "freebsd::freebsd_qemu_integration"),
        ("OpenBSD", "openbsd::openbsd_qemu_integration"),
    ];

    let mut timings = Vec::new();
    let mut errors = Vec::new();
    if std::env::var("RFOR_SERIAL_SUITES").as_deref() == Ok("1") {
        for (tag, exact_test) in suites {
            match spawn_prefixed_suite(&self_exe, tag, exact_test, &print_lock) {
                Ok(s) => timings.push((tag, s)),
                Err(e) => errors.push(e.to_string()),
            }
        }
    } else {
        std::thread::scope(|s| {
            let handles: Vec<_> = suites
                .into_iter()
                .map(|(tag, exact_test)| {
                    let exe = self_exe.as_path();
                    let lock = &print_lock;
                    s.spawn(move || (tag, spawn_prefixed_suite(exe, tag, exact_test, lock)))
                })
                .collect();
            for h in handles {
                match h.join().expect("suite thread panicked") {
                    (tag, Ok(secs)) => timings.push((tag, secs)),
                    (_, Err(e)) => errors.push(e.to_string()),
                }
            }
        });
    }

    if !errors.is_empty() {
        bail!("one or more QEMU suites failed:\n{}", errors.join("\n"));
    }

    let total_secs = total_start.elapsed().as_secs_f64();
    println!("=== QEMU Integration Timing Summary (total: {total_secs:.1}s, prep: {prep_secs:.1}s) ===");
    for (tag, secs) in timings {
        println!("  - {tag:<8}: {secs:.1}s");
    }
    Ok(())
}
