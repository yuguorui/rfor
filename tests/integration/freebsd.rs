//! Unified Docker + QEMU end-to-end integration tests for FreeBSD 15.1 (`ipfw`).
//!
//! Boots a disposable FreeBSD 15.1 QEMU `Gateway` VM alongside the container's `client-lan`
//! network namespace and deterministic dual-stack Origin Suite, exercising both:
//! 1. Shared `local-traffic: true` suite (`ipfw fwd ... not sockarg out`, `SO_USER_COOKIE`,
//!    `bypass-cidrs` table, TCP/HTTP/TLS/Server-First/DNS/QUIC, ICMP passthrough, port bypass,
//!    `udp-enabled: false`, and restart soak);
//! 2. Shared `forwarded_traffic` suite (`client-lan -> Gateway`, `local-traffic: false`, dual-stack
//!    IPv4+IPv6 UDP, symmetric rejection, `SIGHUP` hot-reload to `udp-fullcone: true`, and
//!    clean `SIGTERM` `ipfw` teardown).

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};

use crate::common::local_traffic::{
    render_shared_rfor_yaml, run_shared_local_traffic_suite, LocalTrafficPlatform,
};
use crate::common::servers::OriginEndpoints;

const IPFW_MARKER: &str = "rfor:rfortest";
const IPFW_ALLOW_MARKER: &str = "rfor:rfortest-allow";
const IPFW_ALLOW_RULE: &str = "65534";
const IPFW_TABLE: &str = "rfor_15080_rfortest";

fn ipfw_list() -> Result<String> {
    let out = Command::new("ipfw")
        .arg("list")
        .output()
        .context("failed to execute ipfw list")?;
    if !out.status.success() {
        bail!("ipfw is not loaded");
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn ipfw_has_marker(marker: &str) -> bool {
    let suffix = format!("// {marker}");
    ipfw_list()
        .map(|s| s.lines().any(|l| l.trim_end().ends_with(&suffix)))
        .unwrap_or(false)
}

fn ipfw_delete_marker(marker: &str) {
    let suffix = format!("// {marker}");
    if let Ok(list) = ipfw_list() {
        for line in list.lines() {
            if line.trim_end().ends_with(&suffix) {
                if let Some(rule_num) = line.split_whitespace().next() {
                    let _ = Command::new("ipfw").args(["delete", rule_num]).output();
                }
            }
        }
    }
}

fn ipfw_table_list(table: &str) -> Option<String> {
    let out = Command::new("ipfw")
        .args(["table", table, "list"])
        .output()
        .ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        None
    }
}

fn ipfw_table_destroy(table: &str) {
    let _ = Command::new("ipfw")
        .args(["table", table, "destroy"])
        .output();
}

struct FreebsdIpfwPlatform {
    base_rules: usize,
    work_dir: PathBuf,
}

impl FreebsdIpfwPlatform {
    fn setup(work_dir: PathBuf) -> Result<Self> {
        if ipfw_has_marker(IPFW_MARKER) {
            bail!("stale {IPFW_MARKER} ipfw rules exist");
        }
        if ipfw_has_marker(IPFW_ALLOW_MARKER) {
            bail!("stale {IPFW_ALLOW_MARKER} ipfw rules exist");
        }
        if ipfw_table_list(IPFW_TABLE).is_some() {
            bail!("stale ipfw table exists: {IPFW_TABLE}");
        }

        let status = Command::new("ipfw")
            .args([
                "add",
                IPFW_ALLOW_RULE,
                "allow",
                "all",
                "from",
                "any",
                "to",
                "any",
                "//",
                IPFW_ALLOW_MARKER,
            ])
            .status()?;
        if !status.success() {
            bail!("could not add temporary FreeBSD ipfw allow rule");
        }
        let base_rules = ipfw_list()?.lines().count();
        Ok(Self {
            base_rules,
            work_dir,
        })
    }
}

impl Drop for FreebsdIpfwPlatform {
    fn drop(&mut self) {
        ipfw_delete_marker(IPFW_MARKER);
        ipfw_delete_marker(IPFW_ALLOW_MARKER);
        ipfw_table_destroy(IPFW_TABLE);
        let _ = fs::remove_dir_all(&self.work_dir);
    }
}

impl LocalTrafficPlatform for FreebsdIpfwPlatform {
    fn name(&self) -> &'static str {
        "FreeBSD"
    }

    fn ready_log_marker(&self) -> &'static str {
        "tproxy listen:"
    }

    fn upstream_yaml(&self) -> String {
        // `mode: ipfw` without `tproxy-listen` installs zero ipfw rules while marking
        // outbound sockets with `SO_USER_COOKIE` so they bypass `not sockarg out`.
        r#"debug: true
socks5-listen: "127.0.0.1:11081"
udp-enabled: true
traffic-intercept:
  mode: ipfw
  ports: [80]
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
            "ipfw",
            "  ipfw-rule-base: 62000\n  tproxy-proxy-chain: rfor-test\n",
            endpoints,
            ports,
            udp_enabled,
        )
    }

    fn is_backend_ready(&self, _require_active: bool) -> bool {
        ipfw_has_marker(IPFW_MARKER) && ipfw_table_list(IPFW_TABLE).is_some()
    }

    fn verify_clean(&mut self, _ignore_default_flags: bool) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let cur_rules = ipfw_list()?.lines().count();
            if cur_rules == self.base_rules
                && !ipfw_has_marker(IPFW_MARKER)
                && ipfw_table_list(IPFW_TABLE).is_none()
            {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!(
                    "FreeBSD ipfw rules/table did not return to baseline (expected {} rules, got {cur_rules})",
                    self.base_rules
                );
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn assert_bypass_post_setup(&self, endpoints: &OriginEndpoints) -> Result<()> {
        let entries = ipfw_table_list(IPFW_TABLE)
            .ok_or_else(|| anyhow!("missing ipfw table {IPFW_TABLE} while active"))?;
        let bypass_cidr = format!("{}/32", endpoints.bypass_v4);
        for cidr in [bypass_cidr.as_str(), "30.0.0.0/8", "2001:db8:cafe::/48"] {
            if !entries.contains(cidr) {
                bail!("FreeBSD ipfw table {IPFW_TABLE} missing bypass CIDR {cidr}:\n{entries}");
            }
        }
        Ok(())
    }

    fn check_icmp_passthrough(&self, endpoints: &OriginEndpoints) -> Result<()> {
        let ok_b = Command::new("ping")
            .args(["-c", "1", "-t", "2", &endpoints.bypass_v4])
            .status()?
            .success();
        let ok_p = Command::new("ping")
            .args(["-c", "1", "-t", "2", &endpoints.primary_v4])
            .status()?
            .success();
        if !ok_b || !ok_p {
            bail!("FreeBSD ICMP ping passthrough failed");
        }
        println!("PASS: [FreeBSD] ICMP Echo passed through directly");
        Ok(())
    }
}

#[tokio::test]
#[ignore = "runs shared local-traffic checks inside the FreeBSD QEMU gateway VM"]
async fn in_vm_freebsd_local_guest() -> Result<()> {
    if std::env::consts::OS != "freebsd" {
        bail!("in_vm_freebsd_local_guest only runs on FreeBSD");
    }
    #[cfg(unix)]
    if unsafe { nix::libc::geteuid() } != 0 {
        bail!("root is required to run in_vm_freebsd_local_guest");
    }
    if std::env::var("RFOR_ALLOW_IPFW_TEST").as_deref() != Ok("1") {
        bail!("Set RFOR_ALLOW_IPFW_TEST=1 to install test ipfw rules.");
    }
    let rfor_bin = std::env::var("RFOR_GUEST_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp/rfor-guest.bin"));
    if !rfor_bin.is_file() {
        bail!("rfor binary not found: {}", rfor_bin.display());
    }

    let endpoints = OriginEndpoints::from_env_or_deterministic();
    let work_dir = std::env::temp_dir().join(format!("rfor-freebsd-local-{}", std::process::id()));
    fs::create_dir_all(&work_dir)?;
    let mut platform = FreebsdIpfwPlatform::setup(work_dir.clone())?;

    let mut upstream =
        run_shared_local_traffic_suite(&rfor_bin, &work_dir, &endpoints, &mut platform).await?;
    upstream.stop_sigterm(Duration::from_secs(5)).await?;
    println!("all FreeBSD local-traffic integration tests passed");
    Ok(())
}

#[cfg(all(any(target_os = "macos", target_os = "linux"), not(target_env = "musl")))]
mod host_suite {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use anyhow::{anyhow, bail, Result};

    use crate::common;
    use crate::common::forwarded_traffic::render_shared_forwarded_yaml;
    use crate::common::qemu::{
        detect_container_accel_and_cpu, detect_docker_linux_arch, ensure_linux_musl_binaries,
        ensure_qemu_docker_image, run_one_shot_setup_vm, GuestOsSpec, QemuCluster, SETUP_SSH_PORT,
    };
    use crate::common::ssh::SshEndpoint;

    const FREEBSD_AARCH64_XZ_URLS: &[&str] = &[
        "https://download.freebsd.org/releases/VM-IMAGES/15.1-RELEASE/aarch64/Latest/FreeBSD-15.1-RELEASE-arm64-aarch64-BASIC-CLOUDINIT-ufs.qcow2.xz",
        "https://ftp-archive.freebsd.org/pub/FreeBSD-Archive/old-releases/VM-IMAGES/15.1-RELEASE/aarch64/Latest/FreeBSD-15.1-RELEASE-arm64-aarch64-BASIC-CLOUDINIT-ufs.qcow2.xz",
    ];
    const FREEBSD_AARCH64_XZ_SHA256: &str =
        "9722aea499610802de9a14bb645707fc4f6df49ff765cd9ce372b783c4693963";

    const FREEBSD_X86_64_XZ_URLS: &[&str] = &[
        "https://download.freebsd.org/releases/VM-IMAGES/15.1-RELEASE/amd64/Latest/FreeBSD-15.1-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2.xz",
        "https://ftp-archive.freebsd.org/pub/FreeBSD-Archive/old-releases/VM-IMAGES/15.1-RELEASE/amd64/Latest/FreeBSD-15.1-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2.xz",
    ];
    const FREEBSD_X86_64_XZ_SHA256: &str =
        "e4ca4db889f8559c9b9dfcacc70405c038476f4b6d41649b152d3809a2ed9e1f";

    fn freebsd_cache_subdir(arch: &str) -> &'static str {
        if arch == "aarch64" {
            "rfor/freebsd-15.1"
        } else {
            "rfor/freebsd-15.1-x86_64"
        }
    }

    fn freebsd_base_image_path(arch: &str) -> PathBuf {
        std::env::var("FREEBSD_BASE_IMAGE")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                common::cache_root()
                    .join(freebsd_cache_subdir(arch))
                    .join("FreeBSD-15.1.qcow2")
            })
    }

    fn freebsd_prepared_image_path(arch: &str) -> PathBuf {
        std::env::var("FREEBSD_IMAGE")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                common::cache_root()
                    .join(freebsd_cache_subdir(arch))
                    .join("FreeBSD-15.1-prepared.qcow2")
            })
    }

    fn freebsd_ssh_key_path() -> PathBuf {
        std::env::var("SSH_KEY")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| common::cache_root().join("rfor/freebsd-test-key"))
    }

    fn ensure_freebsd_base_qcow2(arch: &str, official: &Path) -> Result<()> {
        if official.is_file() {
            return Ok(());
        }
        let parent = official
            .parent()
            .ok_or_else(|| anyhow!("invalid FreeBSD base image path {}", official.display()))?;
        fs::create_dir_all(parent)?;
        let (urls, sha256) = if arch == "aarch64" {
            (FREEBSD_AARCH64_XZ_URLS, FREEBSD_AARCH64_XZ_SHA256)
        } else {
            (FREEBSD_X86_64_XZ_URLS, FREEBSD_X86_64_XZ_SHA256)
        };
        let xz_path = parent.join(format!(
            "FreeBSD-15.1-{arch}.qcow2.xz.{}",
            common::unique_suffix()
        ));
        common::download_verified_file(urls, &xz_path, Some(sha256))?;
        println!("=== Decompressing official FreeBSD 15.1 ({arch}) qcow2.xz ===");
        let res = common::decompress_xz_file(&xz_path, official);
        let _ = fs::remove_file(&xz_path);
        res
    }

    const FREEBSD_FASTBOOT_SETUP_CMD: &str = "\
sysrc firewall_enable=YES firewall_type=open sendmail_enable=NONE growfs_enable=NO; \
sed -i '' 's/^ifconfig_DEFAULT=/#ifconfig_DEFAULT=/' /etc/rc.conf 2>/dev/null || true; \
sysrc ifconfig_vtnet0=DHCP; \
sysrc cloudinit_enable=NO 2>/dev/null || true; \
for svc in cloudinit cloud-init; do \
  if service -l 2>/dev/null | grep -qx \"$svc\"; then sysrc \"${svc}_enable=NO\"; fi; \
done; \
touch /boot/loader.conf; \
sed -i '' -e '/^autoboot_delay=/d' -e '/^ipfw_load=/d' -e '/^net\\.inet\\.ip\\.fw\\.default_to_accept=/d' /boot/loader.conf 2>/dev/null || true; \
printf 'autoboot_delay=\"0\"\\nipfw_load=\"YES\"\\nnet.inet.ip.fw.default_to_accept=\"1\"\\n' >> /boot/loader.conf; \
cat >/etc/rc.local <<'RCLOCAL'\n\
#!/bin/sh\n\
if [ -c /dev/vtbd1 ]; then\n\
    mkdir -p /root/.ssh && chmod 700 /root/.ssh\n\
    dd if=/dev/vtbd1 bs=4096 count=1 2>/dev/null | tr -d '\\000' | grep -E '^ssh-(ed25519|rsa) ' >> /root/.ssh/authorized_keys || true\n\
    sort -u /root/.ssh/authorized_keys -o /root/.ssh/authorized_keys\n\
    chmod 600 /root/.ssh/authorized_keys\n\
fi\n\
RCLOCAL\n\
chmod 755 /etc/rc.local; sync";

    fn freebsd_fastboot_stamp(prepared: &Path) -> PathBuf {
        PathBuf::from(format!("{}.fastboot-v1", prepared.display()))
    }

    fn upgrade_freebsd_fastboot(
        arch: &str,
        official: &Path,
        prepared: &Path,
        ssh_key: &Path,
        pub_key: &str,
    ) -> Result<()> {
        let stamp = freebsd_fastboot_stamp(prepared);
        if stamp.is_file() {
            return Ok(());
        }
        println!(
            "=== Upgrading cached FreeBSD ({arch}) image with fast-boot configuration (one-time) ==="
        );
        run_one_shot_setup_vm(
            "rfor-freebsd-tune",
            arch,
            false,
            prepared,
            official.is_file().then_some(official),
            ssh_key,
            pub_key,
            FREEBSD_FASTBOOT_SETUP_CMD,
        )?;
        fs::write(&stamp, b"ok\n")?;
        println!("PASS: FreeBSD ({arch}) cached image upgraded for fast boot");
        Ok(())
    }

    fn prepare_freebsd_qcow2(
        arch: &str,
        official: &Path,
        prepared: &Path,
        ssh_key: &Path,
    ) -> Result<()> {
        let force_rebuild = std::env::var("RFOR_REBUILD_IMAGE").as_deref() == Ok("1");
        let key_existed = ssh_key.is_file();
        let pub_key_path = common::ensure_ed25519_key(ssh_key, "rfor-freebsd-test")?;
        let pub_key = fs::read_to_string(&pub_key_path)?.trim().to_string();

        if prepared.is_file() && key_existed && !force_rebuild {
            println!(
                "Prepared FreeBSD ({arch}) image already exists: {}",
                prepared.display()
            );
            upgrade_freebsd_fastboot(arch, official, prepared, ssh_key, &pub_key)?;
            return Ok(());
        }
        if !force_rebuild
            && common::try_extract_ghcr_file(
                "rfor-vm-freebsd:15.1",
                arch,
                "/disk/freebsd.qcow2",
                prepared,
            )?
        {
            let _ = fs::write(freebsd_fastboot_stamp(prepared), b"ok\n");
            return Ok(());
        }

        ensure_freebsd_base_qcow2(arch, official)?;
        let docker_tag = ensure_qemu_docker_image()?;

        let prepared_dir = prepared
            .parent()
            .ok_or_else(|| anyhow!("invalid prepared image path {}", prepared.display()))?;
        fs::create_dir_all(prepared_dir)?;

        let base_name = official
            .file_name()
            .ok_or_else(|| anyhow!("invalid base image filename {}", official.display()))?
            .to_string_lossy()
            .into_owned();
        let prepared_name = prepared
            .file_name()
            .ok_or_else(|| anyhow!("invalid prepared image filename {}", prepared.display()))?
            .to_string_lossy()
            .into_owned();

        let seed_dir =
            common::cache_root().join(format!("rfor/freebsd-seed-{}", common::unique_suffix()));
        fs::create_dir_all(&seed_dir)?;
        struct TempSeedGuard(PathBuf);
        impl Drop for TempSeedGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _seed_guard = TempSeedGuard(seed_dir.clone());

        fs::write(
            seed_dir.join("meta-data"),
            "instance-id: rfor-freebsd-prepared\nlocal-hostname: freebsd-rfor\n",
        )?;
        fs::write(
            seed_dir.join("user-data"),
            format!(
                r#"#cloud-config
runcmd:
  - mkdir -p /root/.ssh
  - chmod 700 /root/.ssh
  - echo "{pub_key}" > /root/.ssh/authorized_keys
  - chmod 600 /root/.ssh/authorized_keys
  - sed -i '' -e 's/^#PermitRootLogin.*/PermitRootLogin prohibit-password/' -e 's/^PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config
  - service sshd restart
"#
            ),
        )?;

        let same_dir = official.parent() == Some(prepared_dir);
        let mut mounts = vec![
            (prepared_dir.to_path_buf(), "/image".to_string(), false),
            (seed_dir, "/seed".to_string(), true),
        ];
        if !same_dir {
            mounts.push((
                official.to_path_buf(),
                format!("/base/{base_name}"),
                true,
            ));
        }

        let container = common::TestContainer::start(
            &docker_tag,
            &mounts,
            &[],
            &[],
            &[],
            &[SETUP_SSH_PORT],
            true,
            None,
        )?;

        let container_partial = format!("/image/{prepared_name}.partial");
        let container_final = format!("/image/{prepared_name}");
        container.exec_ok(&["rm", "-f", &container_partial])?;
        if same_dir {
            container.exec_ok(&[
                "qemu-img",
                "create",
                "-f",
                "qcow2",
                "-b",
                &base_name,
                "-F",
                "qcow2",
                &container_partial,
            ])?;
        } else {
            // Standalone copy when `FREEBSD_BASE_IMAGE` lives outside `prepared_dir` so host HVF
            // does not depend on a relative backing file path that does not exist next to `prepared`.
            container.exec_ok(&["cp", &format!("/base/{base_name}"), &container_partial])?;
        }
        container.exec_ok(&[
            "genisoimage",
            "-quiet",
            "-output",
            "/tmp/seed.iso",
            "-volid",
            "cidata",
            "-joliet",
            "-rock",
            "/seed",
        ])?;

        let (accel, cpu) = detect_container_accel_and_cpu(&container, arch);
        let (qemu_bin, machine) = if arch == "aarch64" {
            ("qemu-system-aarch64", "virt")
        } else {
            ("qemu-system-x86_64", "q35")
        };
        println!("=== Preparing FreeBSD 15.1 ({arch}, {accel}) image (one-time cloud-init) ===");
        let drive_arg = format!("file={container_partial},if=virtio,format=qcow2");
        let netdev_arg = format!("user,id=n0,hostfwd=tcp:0.0.0.0:{SETUP_SSH_PORT}-:22");
        let mut args = vec![
            qemu_bin,
            "-M",
            machine,
            "-cpu",
            cpu,
            "-accel",
            accel,
            "-m",
            "1024",
            "-smp",
            "2",
            "-drive",
            &drive_arg,
            "-cdrom",
            "/tmp/seed.iso",
            "-netdev",
            &netdev_arg,
            "-device",
            "virtio-net-pci,netdev=n0,romfile=",
        ];
        if arch == "aarch64" {
            args.extend_from_slice(&["-bios", "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd"]);
        }
        args.extend_from_slice(&[
            "-display",
            "none",
            "-serial",
            "file:/tmp/freebsd-serial.log",
            "-daemonize",
            "-pidfile",
            "/tmp/qemu.pid",
        ]);
        container.exec_ok(&args)?;

        let ssh = SshEndpoint::new(
            "root",
            container.host_ip()?,
            container.host_port(SETUP_SSH_PORT)?,
            ssh_key.to_path_buf(),
        );
        ssh.wait_ready(Duration::from_secs(1800))?;
        ssh.exec_ok(FREEBSD_FASTBOOT_SETUP_CMD)?;
        let _ = ssh.exec("shutdown -p now || poweroff || halt -p");

        let wait_deadline = Instant::now() + Duration::from_secs(180);
        let mut exited = false;
        while Instant::now() < wait_deadline {
            let alive = container
                .exec(&["sh", "-c", "kill -0 $(cat /tmp/qemu.pid) 2>/dev/null"])?
                .success();
            if !alive {
                exited = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        if !exited {
            let _ = container.exec(&["sh", "-c", "kill -KILL $(cat /tmp/qemu.pid) 2>/dev/null || true"]);
            let _ = container.exec(&["rm", "-f", &container_partial]);
            bail!("FreeBSD setup QEMU VM did not power off cleanly within 180s; refusing to promote dirty qcow2");
        }
        container.exec_ok(&["mv", &container_partial, &container_final])?;
        let _ = fs::write(freebsd_fastboot_stamp(prepared), b"ok\n");
        println!("Prepared FreeBSD image: {}", prepared.display());
        Ok(())
    }

    pub fn ensure_image() -> Result<()> {
        common::ensure_docker_available()?;
        let arch = detect_docker_linux_arch()?;
        let official = freebsd_base_image_path(arch);
        let prepared = freebsd_prepared_image_path(arch);
        let ssh_key = freebsd_ssh_key_path();
        prepare_freebsd_qcow2(arch, &official, &prepared, &ssh_key)
    }

    pub fn run_freebsd_qemu_integration() -> Result<()> {
        common::ensure_docker_available()?;
        let arch = detect_docker_linux_arch()?;
        let official = freebsd_base_image_path(arch);
        let prepared = freebsd_prepared_image_path(arch);
        let ssh_key = freebsd_ssh_key_path();

        prepare_freebsd_qcow2(arch, &official, &prepared, &ssh_key)?;

        let skip_build = std::env::var("RFOR_SKIP_BUILD").as_deref() == Ok("1");
        let (built_arch, rfor_bin, test_bin) = common::ensure_freebsd_binaries(skip_build)?;
        let (_, _, origin_runner_bin) = ensure_linux_musl_binaries("integration", skip_build)?;

        let cluster = QemuCluster::start(
            "rfor-freebsd-qemu",
            GuestOsSpec::FreeBsd {
                arch: built_arch,
                prepared_qcow2: prepared,
                base_qcow2: official,
            },
            &ssh_key,
            &rfor_bin,
            Some(&test_bin),
            &origin_runner_bin,
        )?;

        cluster.ssh_gw("test \"$(sysrc -n cloudinit_enable 2>/dev/null)\" = NO")?;
        println!("PASS: [FreeBSD] cloud-init is disabled in the prepared image");

        // 1. Run shared `local-traffic: true` suite on FreeBSD Gateway VM.
        let local_ok = cluster.ssh_gw_inherit(
            "RFOR_ALLOW_IPFW_TEST=1 RFOR_GUEST_BIN=/tmp/rfor-guest.bin /tmp/rfor-test.bin --ignored --exact freebsd::in_vm_freebsd_local_guest --nocapture",
        )?;
        if !local_ok {
            cluster.shutdown_guests();
            bail!("FreeBSD QEMU local-traffic guest suite failed");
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
            "ipfw",
            "  ipfw-rule-base: 62000\n  tproxy-proxy-chain: rfor-fwd\n",
            &cluster.endpoints,
            false,
            "",
        );

        let fwd_res = cluster.run_forwarded_suite(
            "FreeBSD",
            upstream_yaml,
            &rfor_fwd_yaml,
            "tproxy listen: [::]:15080",
            &|c| {
                c.ssh_gw(
                    "ipfw list | grep -q '// rfor:rforfwd$' && \
! ipfw list | grep '// rfor:rforfwd$' | grep -q 'not sockarg out' && \
ipfw table rfor_15080_rforfwd list >/dev/null",
                )?;
                Ok(())
            },
            &|c| {
                c.ssh_gw(
                    "! ipfw list | grep -q '// rfor:rforfwd$' && \
! ipfw table rfor_15080_rforfwd list >/dev/null 2>&1",
                )?;
                Ok(())
            },
        );
        cluster.shutdown_guests();
        fwd_res?;

        println!("all FreeBSD Docker + QEMU local and forwarded integration tests passed");
        Ok(())
    }
}

#[cfg(all(any(target_os = "macos", target_os = "linux"), not(target_env = "musl")))]
pub(crate) use host_suite::ensure_image;

#[cfg(all(any(target_os = "macos", target_os = "linux"), not(target_env = "musl")))]
#[test]
#[ignore = "prepares FreeBSD 15.1 qcow2 overlay under Docker+QEMU if missing"]
fn freebsd_build_image() -> Result<()> {
    host_suite::ensure_image()
}

#[cfg(all(any(target_os = "macos", target_os = "linux"), not(target_env = "musl")))]
#[test]
#[ignore = "requires Docker + cached FreeBSD 15.1 qcow2 image; run with `cargo test --test integration freebsd_qemu_integration -- --ignored --nocapture`"]
fn freebsd_qemu_integration() -> Result<()> {
    host_suite::run_freebsd_qemu_integration()
}
