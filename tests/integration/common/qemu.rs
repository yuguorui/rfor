#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use super::docker::{
    docker_build_target, docker_image_exists_locally, docker_image_id, ensure_docker_available,
    extract_from_image, try_pull_ghcr_image, TestContainer,
};
pub use super::docker::detect_docker_linux_arch;
use super::servers::OriginEndpoints;
use super::ssh::{ensure_ed25519_key, SshEndpoint};
use super::{
    cache_root, copy_newest_test_dep, cross_build_in_docker, force_docker_cross, has_host_cmd,
    host_has_rust_target_std, host_has_zigbuild, pick_free_tcp_port, repo_root,
    run_cargo_fast_release, unique_suffix,
};

pub const GW_SSH_PORT: u16 = 2222;
pub const SETUP_SSH_PORT: u16 = 2223;
pub const BRIDGE_LAN_PORT: u16 = 17001;
pub const BRIDGE_WAN_PORT: u16 = 17002;

pub const GW_LAN_V4: &str = "10.55.0.1";
pub const CL_LAN_V4: &str = "10.55.0.2";
pub const GW_LAN_V6: &str = "fd00:55::1";
pub const CL_LAN_V6: &str = "fd00:55::2";

pub const CONTAINER_WAN_V4: &str = "10.66.0.1";
pub const GW_WAN_V4: &str = "10.66.0.2";
pub const CONTAINER_WAN_V6: &str = "fd00:66::1";
pub const GW_WAN_V6: &str = "fd00:66::2";

static QEMU_IMAGE_READY: Mutex<bool> = Mutex::new(false);

pub fn qemu_docker_image() -> String {
    std::env::var("RFOR_QEMU_DOCKER_IMAGE")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "rfor-qemu-test".to_string())
}

pub fn ensure_qemu_docker_image() -> Result<String> {
    ensure_docker_available()?;
    let tag = qemu_docker_image();
    let mut ready = QEMU_IMAGE_READY.lock().unwrap_or_else(|e| e.into_inner());
    if !*ready {
        let force_rebuild = std::env::var("RFOR_REBUILD_DOCKER").as_deref() == Ok("1")
            || std::env::var("RFOR_REBUILD_QEMU_DOCKER").as_deref() == Ok("1");
        if force_rebuild
            || (!docker_image_exists_locally(&tag)
                && !try_pull_ghcr_image("rfor-qemu-runner:v1", &tag))
        {
            docker_build_target(&tag, &repo_root().join("tests/qemu"), Some("qemu-runner"))?;
        }
        *ready = true;
    }
    Ok(tag)
}

/// Cross-build `rfor` and a Linux integration test binary (`<arch>-unknown-linux-musl`)
/// matching the Docker daemon architecture (`aarch64` or `x86_64`).
pub fn ensure_linux_musl_binaries(
    test_name: &str,
    skip_build: bool,
) -> Result<(String, PathBuf, PathBuf)> {
    let arch = detect_docker_linux_arch()?;
    let triple = format!("{arch}-unknown-linux-musl");
    let root = repo_root();
    let target_dir = root.join("target").join(&triple).join("release");
    let test_cross_root = root.join("target/test-cross");
    let test_deps_dir = test_cross_root.join(&triple).join("release/deps");
    let custom_rfor = std::env::var("RFOR_LINUX_BIN")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let rfor_bin = custom_rfor
        .clone()
        .unwrap_or_else(|| target_dir.join("rfor"));
    let test_bin = target_dir.join(test_name);

    let can_host_zig = host_has_zigbuild() && host_has_rust_target_std(&triple);
    let can_host_native_musl = !force_docker_cross()
        && cfg!(target_os = "linux")
        && std::env::consts::ARCH == arch
        && has_host_cmd(&format!("{arch}-linux-musl-gcc"), "--version")
        && host_has_rust_target_std(&triple);

    let need_rfor = custom_rfor.is_none() && (!skip_build || !rfor_bin.is_file());
    let need_test = !skip_build || !test_bin.is_file();

    if need_rfor || need_test {
        println!("=== Building Linux ({triple}) rfor and {test_name} ===");
        if can_host_zig || can_host_native_musl {
            let subcmd = if can_host_zig { "zigbuild" } else { "build" };
            let envs: &[(&str, &str)] = if can_host_zig {
                &[]
            } else {
                &[("RUSTFLAGS", "-C target-feature=+crt-static")]
            };
            if need_rfor {
                run_cargo_fast_release(
                    subcmd,
                    None,
                    envs,
                    &["--target", &triple, "--release", "--bin", "rfor"],
                )?;
            }
            if need_test {
                run_cargo_fast_release(
                    subcmd,
                    Some(&test_cross_root),
                    envs,
                    &[
                        "--config",
                        "profile.release.panic=\"unwind\"",
                        "--target",
                        &triple,
                        "--release",
                        "--test",
                        test_name,
                    ],
                )?;
                copy_newest_test_dep(&test_deps_dir, test_name, &test_bin)?;
            }
        } else {
            cross_build_in_docker(
                &triple,
                need_test.then_some((test_name, test_bin.as_path())),
                false,
                None,
                need_rfor.then_some(rfor_bin.as_path()),
            )?;
        }
    }

    if !rfor_bin.is_file() || !test_bin.is_file() {
        bail!(
            "Linux musl binaries missing: {} / {}",
            rfor_bin.display(),
            test_bin.display()
        );
    }
    Ok((arch.to_string(), rfor_bin, test_bin))
}

#[derive(Clone, Debug)]
pub struct HostHvfQemu {
    pub qemu_bin: PathBuf,
    pub qemu_img_bin: Option<PathBuf>,
    pub efi_bios: Option<PathBuf>,
}

fn find_host_binary(name: &str) -> Option<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(path_var) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&path_var));
    }
    dirs.push(PathBuf::from("/opt/homebrew/bin"));
    dirs.push(PathBuf::from("/usr/local/bin"));
    for dir in dirs {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

/// Detect native macOS `Hypervisor.framework` (`-accel hvf`) QEMU for `guest_arch`.
pub fn detect_host_hvf_qemu(guest_arch: &str) -> Option<HostHvfQemu> {
    if !cfg!(target_os = "macos")
        || std::env::consts::ARCH != guest_arch
        || std::env::var("RFOR_NO_HVF").as_deref() == Ok("1")
    {
        return None;
    }
    let bin_name = format!("qemu-system-{guest_arch}");
    let qemu_bin = find_host_binary(&bin_name)?;
    let out = Command::new(&qemu_bin)
        .args(["-accel", "help"])
        .output()
        .ok()?;
    if !out.status.success() || !String::from_utf8_lossy(&out.stdout).contains("hvf") {
        return None;
    }

    let qemu_img_bin = qemu_bin
        .parent()
        .map(|p| p.join("qemu-img"))
        .filter(|p| p.is_file())
        .or_else(|| find_host_binary("qemu-img"));

    let efi_bios = if guest_arch == "aarch64" {
        let mut bios_candidates = Vec::new();
        if let Some(prefix) = qemu_bin.parent().and_then(|p| p.parent()) {
            bios_candidates.push(prefix.join("share/qemu/edk2-aarch64-code.fd"));
        }
        bios_candidates.push(PathBuf::from("/opt/homebrew/share/qemu/edk2-aarch64-code.fd"));
        bios_candidates.push(PathBuf::from("/usr/local/share/qemu/edk2-aarch64-code.fd"));
        let found = bios_candidates.into_iter().find(|p| p.is_file())?;
        Some(found)
    } else {
        None
    };

    Some(HostHvfQemu {
        qemu_bin,
        qemu_img_bin,
        efi_bios,
    })
}

fn ensure_host_linux_guest_assets(docker_tag: &str, arch: &str) -> Result<PathBuf> {
    let image_id = docker_image_id(docker_tag)?;
    let dir = cache_root().join(format!("rfor/linux-guest-{arch}"));
    let stamp = dir.join(".image-id");
    if stamp.is_file()
        && fs::read_to_string(&stamp).unwrap_or_default().trim() == image_id
        && dir.join("vmlinuz-virt").is_file()
        && dir.join("initramfs-virt").is_file()
        && dir.join("linux.qcow2").is_file()
    {
        return Ok(dir);
    }

    let stage = cache_root().join(format!("rfor/linux-guest-{arch}.stage.{}", unique_suffix()));
    let _ = fs::remove_dir_all(&stage);
    extract_from_image(docker_tag, None, "/opt/linux-guest", &stage, true)?;
    fs::write(stage.join(".image-id"), format!("{image_id}\n"))?;
    let _ = fs::remove_dir_all(&dir);
    fs::rename(&stage, &dir)?;
    Ok(dir)
}

pub fn authkey_raw_bytes(pub_key: &str) -> Vec<u8> {
    let mut key_bytes = vec![0u8; 4096];
    let line = format!("{pub_key}\n");
    let n = line.len().min(4096);
    key_bytes[..n].copy_from_slice(&line.as_bytes()[..n]);
    key_bytes
}

pub fn write_authkey_raw(path: &Path, pub_key: &str) -> Result<()> {
    fs::write(path, authkey_raw_bytes(pub_key))?;
    Ok(())
}

pub fn detect_container_accel_and_cpu(
    container: &TestContainer,
    guest_arch: &str,
) -> (&'static str, &'static str) {
    let has_kvm = container
        .exec(&[
            "sh",
            "-c",
            &format!("[ -c /dev/kvm ] && [ \"$(uname -m)\" = \"{guest_arch}\" ]"),
        ])
        .map(|o| o.success())
        .unwrap_or(false);
    if has_kvm {
        ("kvm", "host")
    } else {
        ("tcg,thread=multi", "max")
    }
}

#[allow(clippy::too_many_arguments)]
fn single_nic_setup_qemu_args(
    arch: &str,
    is_openbsd: bool,
    accel: &str,
    cpu: &str,
    disk: &str,
    auth: &str,
    ssh_bind: &str,
    ssh_port: u16,
    bios: Option<&str>,
    serial_log: &str,
    pid_file: &str,
) -> Vec<String> {
    let machine = if arch == "aarch64" {
        "virt"
    } else if is_openbsd {
        "pc"
    } else {
        "q35"
    };
    let mem = if is_openbsd { "768" } else { "1024" };
    let mut args = vec![
        "-M".to_string(),
        machine.to_string(),
        "-cpu".to_string(),
        cpu.to_string(),
        "-accel".to_string(),
        accel.to_string(),
        "-m".to_string(),
        mem.to_string(),
        "-smp".to_string(),
        "2".to_string(),
    ];
    if is_openbsd {
        args.extend([
            "-drive".to_string(),
            format!("if=none,id=hd0,file={disk},format=qcow2"),
            "-device".to_string(),
            "virtio-blk-pci,drive=hd0,bootindex=0".to_string(),
            "-drive".to_string(),
            format!("if=none,id=hd1,file={auth},format=raw,readonly=on"),
            "-device".to_string(),
            "virtio-blk-pci,drive=hd1".to_string(),
            "-netdev".to_string(),
            format!(
                "user,id=n0,net=192.168.51.0/24,host=192.168.51.1,hostfwd=tcp:{ssh_bind}:{ssh_port}-192.168.51.254:22"
            ),
        ]);
    } else {
        args.extend([
            "-drive".to_string(),
            format!("file={disk},if=virtio,format=qcow2"),
            "-drive".to_string(),
            format!("file={auth},if=virtio,format=raw,readonly=on"),
            "-netdev".to_string(),
            format!("user,id=n0,hostfwd=tcp:{ssh_bind}:{ssh_port}-:22"),
        ]);
    }
    args.extend([
        "-device".to_string(),
        "virtio-net-pci,netdev=n0,romfile=".to_string(),
    ]);
    if let Some(b) = bios {
        args.extend(["-bios".to_string(), b.to_string()]);
    }
    args.extend([
        "-display".to_string(),
        "none".to_string(),
        "-serial".to_string(),
        format!("file:{serial_log}"),
        "-daemonize".to_string(),
        "-pidfile".to_string(),
        pid_file.to_string(),
    ]);
    args
}

/// Boot a single-NIC QEMU guest (via host `hvf` when available, otherwise inside `rfor-qemu-test`),
/// execute `setup_cmd` over native `russh`, and shut it down cleanly so changes flush to `disk_path`.
#[allow(clippy::too_many_arguments)]
pub fn run_one_shot_setup_vm(
    prefix: &str,
    arch: &str,
    is_openbsd: bool,
    disk_path: &Path,
    extra_ro_disk: Option<&Path>,
    ssh_key: &Path,
    pub_key: &str,
    setup_cmd: &str,
) -> Result<()> {
    let poweroff_cmd = if is_openbsd {
        "halt -p || poweroff"
    } else {
        "shutdown -p now || poweroff || halt -p"
    };

    let work_dir = std::env::temp_dir().join(format!("{prefix}-{}", unique_suffix()));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir)?;
    struct WorkGuard(PathBuf);
    impl Drop for WorkGuard {
        fn drop(&mut self) {
            kill_pidfile_and_remove_dir(&self.0);
        }
    }
    let _guard = WorkGuard(work_dir.clone());

    let auth_raw = work_dir.join("authkey.raw");
    write_authkey_raw(&auth_raw, pub_key)?;

    if let Some(hvf) = detect_host_hvf_qemu(arch) {
        let ssh_port = pick_free_tcp_port()?;
        let pid_file = work_dir.join("gw.pid");
        let serial_log = work_dir.join("serial.log");
        let bios_str = hvf.efi_bios.as_ref().map(|p| p.to_string_lossy().into_owned());
        let args = single_nic_setup_qemu_args(
            arch,
            is_openbsd,
            "hvf",
            "host",
            &disk_path.to_string_lossy(),
            &auth_raw.to_string_lossy(),
            "127.0.0.1",
            ssh_port,
            bios_str.as_deref(),
            &serial_log.to_string_lossy(),
            &pid_file.to_string_lossy(),
        );
        let out = Command::new(&hvf.qemu_bin).args(&args).output()?;
        if !out.status.success() {
            bail!(
                "host HVF QEMU failed during {prefix}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let ssh = SshEndpoint::new("root", "127.0.0.1", ssh_port, ssh_key.to_path_buf());
        if let Err(err) = ssh.wait_ready(Duration::from_secs(120)) {
            let serial = fs::read_to_string(&serial_log).unwrap_or_default();
            bail!("{err}\nsetup serial log:\n{serial}");
        }
        ssh.exec_ok(setup_cmd)?;
        let _ = ssh.exec(poweroff_cmd);
        #[cfg(unix)]
        if let Ok(pid) = fs::read_to_string(&pid_file)
            .unwrap_or_default()
            .trim()
            .parse::<i32>()
        {
            let deadline = Instant::now() + Duration::from_secs(60);
            let mut exited = false;
            while Instant::now() < deadline {
                if unsafe { nix::libc::kill(pid, 0) != 0 } {
                    exited = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            if !exited {
                bail!("host HVF setup VM {prefix} did not shut down cleanly within 60s");
            }
        }
        return Ok(());
    }

    let docker_tag = ensure_qemu_docker_image()?;
    let disk_dir = disk_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("invalid disk path {}", disk_path.display()))?;
    let disk_name = disk_path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("missing disk filename {}", disk_path.display()))?
        .to_string_lossy()
        .into_owned();
    let mut mounts = vec![(disk_dir.to_path_buf(), "/image".to_string(), false)];
    if let Some(extra) = extra_ro_disk.filter(|p| p.is_file() && p.parent() != Some(disk_dir)) {
        let base_name = extra.file_name().unwrap().to_string_lossy().into_owned();
        mounts.push((extra.to_path_buf(), format!("/image/{base_name}"), true));
    }
    let container = TestContainer::start(
        &docker_tag,
        &mounts,
        &[],
        &[("/tmp/authkey.raw", authkey_raw_bytes(pub_key))],
        &[],
        &[SETUP_SSH_PORT],
        true,
        None,
    )?;

    let (accel, cpu) = detect_container_accel_and_cpu(&container, arch);
    let qemu_bin = if arch == "aarch64" {
        "qemu-system-aarch64"
    } else {
        "qemu-system-x86_64"
    };
    let bios = (arch == "aarch64").then_some("/usr/share/qemu-efi-aarch64/QEMU_EFI.fd");
    let mut cmd_args = vec![qemu_bin.to_string()];
    cmd_args.extend(single_nic_setup_qemu_args(
        arch,
        is_openbsd,
        accel,
        cpu,
        &format!("/image/{disk_name}"),
        "/tmp/authkey.raw",
        "0.0.0.0",
        SETUP_SSH_PORT,
        bios,
        "/tmp/setup-serial.log",
        "/tmp/qemu.pid",
    ));
    let refs: Vec<&str> = cmd_args.iter().map(String::as_str).collect();
    container.exec_ok(&refs)?;

    let ssh = SshEndpoint::new(
        "root",
        container.host_ip()?,
        container.host_port(SETUP_SSH_PORT)?,
        ssh_key.to_path_buf(),
    );
    if let Err(err) = ssh.wait_ready(Duration::from_secs(480)) {
        let serial = container
            .exec_ok(&["tail", "-n", "120", "/tmp/setup-serial.log"])
            .unwrap_or_default();
        bail!("{err}\nsetup serial tail:\n{serial}");
    }
    ssh.exec_ok(setup_cmd)?;
    let _ = ssh.exec(poweroff_cmd);
    let wait_deadline = Instant::now() + Duration::from_secs(120);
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
        let _ = container.exec(&["sh", "-c", "kill -9 $(cat /tmp/qemu.pid) 2>/dev/null || true"]);
        bail!("container setup VM {prefix} did not shut down cleanly within 120s");
    }
    Ok(())
}

pub fn kill_pidfile_and_remove_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(s) = fs::read_to_string(dir.join("gw.pid")) {
        if let Ok(pid) = s.trim().parse::<i32>() {
            if pid > 1 {
                unsafe {
                    let _ = nix::libc::kill(pid, nix::libc::SIGTERM);
                }
                let mut still_alive = true;
                for _ in 0..15 {
                    if unsafe { nix::libc::kill(pid, 0) != 0 } {
                        still_alive = false;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                if still_alive {
                    unsafe {
                        let _ = nix::libc::kill(pid, nix::libc::SIGKILL);
                    }
                }
            }
        }
    }
    let _ = fs::remove_dir_all(dir);
}

struct HostWorkDirGuard(PathBuf);

impl Drop for HostWorkDirGuard {
    fn drop(&mut self) {
        kill_pidfile_and_remove_dir(&self.0);
    }
}

#[derive(Clone)]
pub enum GuestOsSpec {
    Linux {
        arch: String,
    },
    FreeBsd {
        arch: String,
        prepared_qcow2: PathBuf,
        base_qcow2: PathBuf,
    },
    OpenBsd {
        arch: String,
        qcow2: PathBuf,
    },
}

impl GuestOsSpec {
    fn arch(&self) -> &str {
        match self {
            GuestOsSpec::Linux { arch }
            | GuestOsSpec::FreeBsd { arch, .. }
            | GuestOsSpec::OpenBsd { arch, .. } => arch,
        }
    }
}

/// Unified `testcontainers` + Single-Gateway-VM QEMU test cluster with an isolated `client-lan`
/// Linux network namespace and in-container deterministic dual-stack Origin Suite.
pub struct QemuCluster {
    pub container: TestContainer,
    pub endpoints: OriginEndpoints,
    gw_ssh: SshEndpoint,
    has_guest_test_bin: bool,
    host_work: Option<HostWorkDirGuard>,
}

impl QemuCluster {
    pub fn start(
        prefix: &str,
        spec: GuestOsSpec,
        ssh_key: &Path,
        guest_rfor_bin: &Path,
        guest_test_bin: Option<&Path>,
        origin_runner_bin: &Path,
    ) -> Result<Self> {
        let docker_tag = ensure_qemu_docker_image()?;
        let pub_key_path = ensure_ed25519_key(ssh_key, "rfor-qemu-test")?;
        let pub_key = fs::read_to_string(&pub_key_path)?.trim().to_string();

        let work_dir = std::env::temp_dir().join(format!("rfor-vm-{prefix}-{}", unique_suffix()));
        let _ = fs::remove_dir_all(&work_dir);
        fs::create_dir_all(&work_dir)?;
        let work_guard = HostWorkDirGuard(work_dir.clone());
        let auth_raw = work_dir.join("authkey.raw");
        write_authkey_raw(&auth_raw, &pub_key)?;

        let host_hvf = detect_host_hvf_qemu(spec.arch());
        let mut mounts = vec![(
            origin_runner_bin.to_path_buf(),
            "/opt/origin_runner".to_string(),
            true,
        )];
        let (copy_files, exposed_ports): (Vec<(&str, Vec<u8>)>, &[u16]) = if host_hvf.is_some() {
            (Vec::new(), &[BRIDGE_LAN_PORT, BRIDGE_WAN_PORT])
        } else {
            match &spec {
                GuestOsSpec::Linux { .. } => {}
                GuestOsSpec::FreeBsd {
                    prepared_qcow2,
                    base_qcow2,
                    ..
                } => {
                    mounts.push((
                        prepared_qcow2.clone(),
                        "/image/freebsd.qcow2".to_string(),
                        true,
                    ));
                    if base_qcow2.is_file() {
                        let base_name = base_qcow2
                            .file_name()
                            .unwrap()
                            .to_string_lossy()
                            .into_owned();
                        mounts.push((base_qcow2.clone(), format!("/image/{base_name}"), true));
                    }
                }
                GuestOsSpec::OpenBsd { qcow2, .. } => {
                    mounts.push((qcow2.clone(), "/image/openbsd.qcow2".to_string(), true));
                }
            }
            (
                vec![("/tmp/authkey.raw", authkey_raw_bytes(&pub_key))],
                &[GW_SSH_PORT],
            )
        };

        let container = TestContainer::start(
            &docker_tag,
            &mounts,
            &[],
            &copy_files,
            &[],
            exposed_ports,
            true,
            None,
        )?;
        let endpoints = OriginEndpoints::deterministic();
        let host_ip = container.host_ip()?;

        let gw_ssh = if let Some(hvf) = host_hvf.as_ref() {
            Self::setup_container_for_host_hvf(&container, &endpoints)?;
            let ssh_port = pick_free_tcp_port()?;
            let lan_port = container.host_port(BRIDGE_LAN_PORT)?;
            let wan_port = container.host_port(BRIDGE_WAN_PORT)?;
            Self::boot_host_hvf_gateway_vm(
                &work_dir,
                &auth_raw,
                &docker_tag,
                hvf,
                &spec,
                ssh_key,
                &host_ip,
                ssh_port,
                lan_port,
                wan_port,
            )?
        } else {
            Self::setup_container_network_and_origins(&container, &endpoints)?;
            let ssh_ep = SshEndpoint::new(
                "root",
                host_ip,
                container.host_port(GW_SSH_PORT)?,
                ssh_key.to_path_buf(),
            );
            Self::boot_gateway_vm(&container, &spec, &endpoints, &ssh_ep)?;
            Self::add_container_return_routes(&container)?;
            ssh_ep
        };

        let cluster = Self {
            container,
            endpoints,
            gw_ssh,
            has_guest_test_bin: guest_test_bin.is_some(),
            host_work: Some(work_guard),
        };
        cluster.configure_gateway_and_client(&spec, guest_rfor_bin, guest_test_bin)?;
        Ok(cluster)
    }

    fn configure_loopback_origins(container: &TestContainer, ep: &OriginEndpoints) -> Result<()> {
        let lo_script = format!(
            "set -eu; \
echo 1 > /proc/sys/net/ipv4/ip_forward; \
echo 0 > /proc/sys/net/ipv6/conf/all/disable_ipv6; \
echo 0 > /proc/sys/net/ipv6/conf/default/disable_ipv6; \
echo 0 > /proc/sys/net/ipv6/conf/lo/disable_ipv6; \
echo 1 > /proc/sys/net/ipv6/conf/all/forwarding; \
ip link set lo up; \
for ip in {p4} {b4} {d4} {u4d} {u4p}; do ip addr add \"$ip/32\" dev lo; done; \
for ip6 in {u6d} {u6p}; do ip -6 addr add \"$ip6/128\" nodad dev lo; done",
            p4 = ep.primary_v4,
            b4 = ep.bypass_v4,
            d4 = ep.dns_v4,
            u4d = ep.udp_direct_v4,
            u4p = ep.udp_proxy_v4,
            u6d = ep.udp_direct_v6,
            u6p = ep.udp_proxy_v6,
        );
        container.exec_ok(&["sh", "-c", &lo_script])?;
        Ok(())
    }

    fn setup_client_lan_netns(container: &TestContainer, ep: &OriginEndpoints) -> Result<()> {
        let netns_script = format!(
            "set -eu; \
mkdir -p /etc/netns/client-lan; \
printf '127.0.0.1 localhost\\n{} one.one.one.one split.test example.com\\n' > /etc/netns/client-lan/hosts; \
printf 'nameserver {}\\n' > /etc/netns/client-lan/resolv.conf; \
ip netns add client-lan; \
ip link set tap-lan netns client-lan; \
ip netns exec client-lan sh -c '\
echo 0 > /proc/sys/net/ipv6/conf/all/disable_ipv6 && \
echo 0 > /proc/sys/net/ipv6/conf/default/disable_ipv6 && \
echo 0 > /proc/sys/net/ipv6/conf/lo/disable_ipv6 && \
echo 0 > /proc/sys/net/ipv6/conf/tap-lan/disable_ipv6 && \
ip link set lo up && \
ip link set tap-lan up && \
ip addr add {CL_LAN_V4}/24 dev tap-lan && \
ip -6 addr add {CL_LAN_V6}/64 nodad dev tap-lan && \
ip route replace 198.51.100.0/24 via {GW_LAN_V4} dev tap-lan && \
ip route replace 203.0.113.0/24 via {GW_LAN_V4} dev tap-lan && \
ip -6 route replace 2001:db8::/32 via {GW_LAN_V6} dev tap-lan'",
            ep.primary_v4, ep.dns_v4
        );
        container.exec_ok(&["sh", "-c", &netns_script])?;
        Ok(())
    }

    fn start_and_wait_origin_suite(container: &TestContainer) -> Result<()> {
        container.exec_detached(&[
            "sh",
            "-c",
            "RFOR_IN_CONTAINER=1 exec /opt/origin_runner --ignored --exact in_container_origin_suite --nocapture >/tmp/origin.log 2>&1",
        ])?;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let log = container
                .exec_ok(&["sh", "-c", "cat /tmp/origin.log 2>/dev/null || true"])
                .unwrap_or_default();
            if log.contains("ORIGIN_SUITE_READY") {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!("deterministic Origin Suite failed to start inside container:\n{log}");
            }
            std::thread::sleep(Duration::from_millis(30));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_gateway_qemu_args(
        spec: &GuestOsSpec,
        accel: &str,
        cpu: &str,
        linux_dir: &str,
        disk: &str,
        auth: &str,
        ssh_bind: &str,
        ssh_port: u16,
        lan_netdev: &str,
        wan_netdev: &str,
        bios: Option<&str>,
        serial_log: &str,
        pid_file: &str,
    ) -> Vec<String> {
        let arch = spec.arch();
        let (machine, mem, mac_prefix) = match spec {
            GuestOsSpec::Linux { .. } => {
                (if arch == "aarch64" { "virt" } else { "q35" }, "512", "20")
            }
            GuestOsSpec::FreeBsd { .. } => {
                (if arch == "aarch64" { "virt" } else { "q35" }, "1024", "30")
            }
            GuestOsSpec::OpenBsd { .. } => {
                (if arch == "aarch64" { "virt" } else { "pc" }, "768", "40")
            }
        };
        let mut args = vec![
            "-M".to_string(),
            machine.to_string(),
            "-cpu".to_string(),
            cpu.to_string(),
            "-accel".to_string(),
            accel.to_string(),
            "-m".to_string(),
            mem.to_string(),
            "-smp".to_string(),
            "2".to_string(),
        ];
        match spec {
            GuestOsSpec::Linux { .. } => {
                let console = if arch == "aarch64" {
                    "ttyAMA0,115200"
                } else {
                    "ttyS0,115200"
                };
                args.extend([
                    "-kernel".to_string(),
                    format!("{linux_dir}/vmlinuz-virt"),
                    "-initrd".to_string(),
                    format!("{linux_dir}/initramfs-virt"),
                    "-append".to_string(),
                    format!("root=/dev/vda rw rootfstype=ext4 console={console} init=/sbin/rfor-init quiet"),
                    "-drive".to_string(),
                    format!("file={disk},if=virtio,format=qcow2,snapshot=on"),
                    "-drive".to_string(),
                    format!("file={auth},if=virtio,format=raw,readonly=on"),
                    "-netdev".to_string(),
                    format!("user,id=g0,hostfwd=tcp:{ssh_bind}:{ssh_port}-10.0.2.15:22"),
                ]);
            }
            GuestOsSpec::FreeBsd { .. } => {
                args.extend([
                    "-drive".to_string(),
                    format!("file={disk},if=virtio,format=qcow2,snapshot=on"),
                    "-drive".to_string(),
                    format!("file={auth},if=virtio,format=raw,readonly=on"),
                    "-netdev".to_string(),
                    format!("user,id=g0,hostfwd=tcp:{ssh_bind}:{ssh_port}-:22"),
                ]);
            }
            GuestOsSpec::OpenBsd { .. } => {
                args.extend([
                    "-drive".to_string(),
                    format!("if=none,id=hd0,file={disk},format=qcow2,snapshot=on"),
                    "-device".to_string(),
                    "virtio-blk-pci,drive=hd0,bootindex=0".to_string(),
                    "-drive".to_string(),
                    format!("if=none,id=hd1,file={auth},format=raw,readonly=on"),
                    "-device".to_string(),
                    "virtio-blk-pci,drive=hd1".to_string(),
                    "-netdev".to_string(),
                    format!(
                        "user,id=g0,net=192.168.51.0/24,host=192.168.51.1,hostfwd=tcp:{ssh_bind}:{ssh_port}-192.168.51.254:22"
                    ),
                ]);
            }
        }
        args.extend([
            "-device".to_string(),
            format!("virtio-net-pci,netdev=g0,mac=52:54:00:{mac_prefix}:01:01,romfile="),
            "-netdev".to_string(),
            lan_netdev.to_string(),
            "-device".to_string(),
            format!("virtio-net-pci,netdev=g1,mac=52:54:00:{mac_prefix}:01:02,romfile="),
            "-netdev".to_string(),
            wan_netdev.to_string(),
            "-device".to_string(),
            format!("virtio-net-pci,netdev=g2,mac=52:54:00:{mac_prefix}:01:03,romfile="),
        ]);
        if let Some(b) = bios {
            args.extend(["-bios".to_string(), b.to_string()]);
        }
        args.extend([
            "-display".to_string(),
            "none".to_string(),
            "-serial".to_string(),
            format!("file:{serial_log}"),
            "-daemonize".to_string(),
            "-pidfile".to_string(),
            pid_file.to_string(),
        ]);
        args
    }

    fn setup_container_for_host_hvf(
        container: &TestContainer,
        ep: &OriginEndpoints,
    ) -> Result<()> {
        Self::configure_loopback_origins(container, ep)?;
        container.exec_detached(&[
            "sh",
            "-c",
            "RFOR_IN_CONTAINER=1 exec /opt/origin_runner --ignored --exact in_container_tap_bridge --nocapture >/tmp/tap-bridge.log 2>&1",
        ])?;
        let bridge_deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let log = container
                .exec_ok(&["sh", "-c", "cat /tmp/tap-bridge.log 2>/dev/null || true"])
                .unwrap_or_default();
            if log.contains("TAP_BRIDGE_READY") {
                break;
            }
            if Instant::now() >= bridge_deadline {
                bail!("TAP socket bridge failed to start inside container:\n{log}");
            }
            std::thread::sleep(Duration::from_millis(30));
        }

        container.exec_ok(&[
            "sh",
            "-c",
            &format!(
                "set -eu; \
echo 0 > /proc/sys/net/ipv6/conf/tap-wan/disable_ipv6; \
ip addr add {CONTAINER_WAN_V4}/24 dev tap-wan; \
ip -6 addr add {CONTAINER_WAN_V6}/64 nodad dev tap-wan; \
ip link set tap-wan up"
            ),
        ])?;
        Self::add_container_return_routes(container)?;
        Self::setup_client_lan_netns(container, ep)?;
        Self::start_and_wait_origin_suite(container)?;
        println!("PASS: deterministic dual-stack Origin Suite & HVF TAP bridge active");
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn boot_host_hvf_gateway_vm(
        work_dir: &Path,
        auth_raw: &Path,
        docker_tag: &str,
        hvf: &HostHvfQemu,
        spec: &GuestOsSpec,
        ssh_key: &Path,
        bridge_host: &str,
        ssh_port: u16,
        lan_port: u16,
        wan_port: u16,
    ) -> Result<SshEndpoint> {
        let pid_file = work_dir.join("gw.pid");
        let serial_log = work_dir.join("gw-serial.log");
        let lan_netdev = format!("socket,id=g1,connect={bridge_host}:{lan_port}");
        let wan_netdev = format!("socket,id=g2,connect={bridge_host}:{wan_port}");

        let (linux_dir, disk) = match spec {
            GuestOsSpec::Linux { arch } => {
                let assets = ensure_host_linux_guest_assets(docker_tag, arch)?;
                (
                    assets.to_string_lossy().into_owned(),
                    assets.join("linux.qcow2").to_string_lossy().into_owned(),
                )
            }
            GuestOsSpec::FreeBsd { prepared_qcow2, .. } => {
                (String::new(), prepared_qcow2.to_string_lossy().into_owned())
            }
            GuestOsSpec::OpenBsd { qcow2, .. } => {
                (String::new(), qcow2.to_string_lossy().into_owned())
            }
        };
        let bios = match spec {
            GuestOsSpec::Linux { .. } => None,
            _ => hvf.efi_bios.as_ref().map(|p| p.to_string_lossy().into_owned()),
        };
        println!("=== Booting {} (hvf) gateway QEMU VM ===", spec.arch());
        let args = Self::build_gateway_qemu_args(
            spec,
            "hvf",
            "host",
            &linux_dir,
            &disk,
            &auth_raw.to_string_lossy(),
            "127.0.0.1",
            ssh_port,
            &lan_netdev,
            &wan_netdev,
            bios.as_deref(),
            &serial_log.to_string_lossy(),
            &pid_file.to_string_lossy(),
        );
        let out = Command::new(&hvf.qemu_bin)
            .args(&args)
            .output()
            .context("failed to spawn host HVF QEMU")?;
        if !out.status.success() {
            bail!(
                "host HVF QEMU failed to start: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }

        let ssh = SshEndpoint::new("root", "127.0.0.1", ssh_port, ssh_key.to_path_buf());
        if let Err(err) = ssh.wait_ready(Duration::from_secs(90)) {
            let serial = fs::read_to_string(&serial_log).unwrap_or_default();
            bail!("{err}\nhost HVF serial log:\n{serial}");
        }
        println!("PASS: gateway QEMU VM (hvf) reachable over SSH");
        Ok(ssh)
    }

    fn setup_container_network_and_origins(
        container: &TestContainer,
        ep: &OriginEndpoints,
    ) -> Result<()> {
        Self::configure_loopback_origins(container, ep)?;
        container.exec_ok(&[
            "sh",
            "-c",
            &format!(
                "set -eu; \
ip tuntap add dev tap-wan mode tap; \
ip tuntap add dev tap-lan mode tap; \
echo 0 > /proc/sys/net/ipv6/conf/tap-wan/disable_ipv6; \
ip addr add {CONTAINER_WAN_V4}/24 dev tap-wan; \
ip -6 addr add {CONTAINER_WAN_V6}/64 nodad dev tap-wan; \
ip link set tap-wan up"
            ),
        ])?;
        Self::start_and_wait_origin_suite(container)?;
        println!("PASS: deterministic dual-stack Origin Suite active inside QEMU container");
        Ok(())
    }

    fn add_container_return_routes(container: &TestContainer) -> Result<()> {
        let script = format!(
            "set -eu; \
ip route replace 10.55.0.0/24 via {GW_WAN_V4} dev tap-wan; \
ip -6 route replace fd00:55::/64 via {GW_WAN_V6} dev tap-wan; \
ip -6 route replace 2001:db8:beef::/48 via {GW_WAN_V6} dev tap-wan"
        );
        container.exec_ok(&["sh", "-c", &script])?;
        Ok(())
    }

    fn boot_gateway_vm(
        container: &TestContainer,
        spec: &GuestOsSpec,
        ep: &OriginEndpoints,
        ssh_ep: &SshEndpoint,
    ) -> Result<()> {
        let arch = spec.arch();
        let (accel, cpu) = detect_container_accel_and_cpu(container, arch);
        let qemu_bin = if arch == "aarch64" {
            "qemu-system-aarch64"
        } else {
            "qemu-system-x86_64"
        };
        let disk = match spec {
            GuestOsSpec::Linux { .. } => "/opt/linux-guest/linux.qcow2",
            GuestOsSpec::FreeBsd { .. } => "/image/freebsd.qcow2",
            GuestOsSpec::OpenBsd { .. } => "/image/openbsd.qcow2",
        };
        let bios = match spec {
            GuestOsSpec::Linux { .. } => None,
            _ if arch == "aarch64" => Some("/usr/share/qemu-efi-aarch64/QEMU_EFI.fd"),
            _ => None,
        };
        println!("=== Booting {arch} ({accel}) gateway QEMU VM ===");
        let mut cmd_args = vec![qemu_bin.to_string()];
        cmd_args.extend(Self::build_gateway_qemu_args(
            spec,
            accel,
            cpu,
            "/opt/linux-guest",
            disk,
            "/tmp/authkey.raw",
            "0.0.0.0",
            GW_SSH_PORT,
            "tap,id=g1,ifname=tap-lan,script=no,downscript=no",
            "tap,id=g2,ifname=tap-wan,script=no,downscript=no",
            bios,
            "/tmp/gw-serial.log",
            "/tmp/gw.pid",
        ));
        let refs: Vec<&str> = cmd_args.iter().map(String::as_str).collect();
        container.exec_ok(&refs)?;

        Self::setup_client_lan_netns(container, ep)?;

        let ssh_timeout = match spec {
            GuestOsSpec::Linux { .. } => Duration::from_secs(90),
            GuestOsSpec::FreeBsd { .. } => Duration::from_secs(300),
            GuestOsSpec::OpenBsd { .. } => Duration::from_secs(240),
        };
        if let Err(err) = ssh_ep.wait_ready(ssh_timeout) {
            let serial = container
                .exec_ok(&["tail", "-n", "120", "/tmp/gw-serial.log"])
                .unwrap_or_default();
            bail!("{err}\ngateway serial tail:\n{serial}");
        }
        println!("PASS: gateway QEMU VM reachable over SSH");
        Ok(())
    }

    fn configure_gateway_and_client(
        &self,
        spec: &GuestOsSpec,
        guest_rfor_bin: &Path,
        guest_test_bin: Option<&Path>,
    ) -> Result<()> {
        let ep = &self.endpoints;
        let hosts_and_resolv = format!(
            "printf '\\n{} one.one.one.one split.test example.com\\n' >> /etc/hosts && \
printf 'nameserver {}\\n' > /etc/resolv.conf",
            ep.primary_v4, ep.dns_v4
        );

        match spec {
            GuestOsSpec::Linux { .. } => {
                self.ssh_gw(&format!(
                    "set -eu; \
mgmt_peer=\"${{SSH_CLIENT%% *}}\"; \
[ -z \"$mgmt_peer\" ] || [ \"$mgmt_peer\" = \"10.0.2.2\" ] || ip route replace \"$mgmt_peer/32\" via 10.0.2.2 dev eth0; \
ip link set eth1 up && ip addr add {GW_LAN_V4}/24 dev eth1 && ip -6 addr add {GW_LAN_V6}/64 nodad dev eth1; \
ip link set eth2 up && ip addr add {GW_WAN_V4}/24 dev eth2 && ip -6 addr add {GW_WAN_V6}/64 nodad dev eth2; \
ip route del default 2>/dev/null || true; \
ip route add default via {CONTAINER_WAN_V4} dev eth2; \
ip -6 route replace default via {CONTAINER_WAN_V6} dev eth2; \
sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 \
  net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 \
  net.ipv4.conf.eth1.rp_filter=0 net.ipv4.conf.eth2.rp_filter=0 >/dev/null; \
{hosts_and_resolv}; \
for i in 1 2 3 4 5; do \
  ping -c 1 -W 1 {CONTAINER_WAN_V4} >/dev/null 2>&1 && \
  ping -6 -c 1 -W 1 {CONTAINER_WAN_V6} >/dev/null 2>&1 && \
  ping -c 1 -W 1 {CL_LAN_V4} >/dev/null 2>&1 && \
  ping -6 -c 1 -W 1 {CL_LAN_V6} >/dev/null 2>&1 && break; \
  sleep 0.2; \
done; \
ping -c 1 -W 2 {CONTAINER_WAN_V4} >/dev/null && \
ping -c 1 -W 2 {} >/dev/null && \
ping -6 -c 1 -W 2 {CONTAINER_WAN_V6} >/dev/null && \
ping -c 1 -W 2 {CL_LAN_V4} >/dev/null && \
ping -6 -c 1 -W 2 {CL_LAN_V6} >/dev/null",
                    ep.primary_v4
                ))?;
            }
            GuestOsSpec::FreeBsd { .. } => {
                let ipfw_loaded = self.ssh_gw_status("ipfw list >/dev/null 2>&1")?;
                if !ipfw_loaded {
                    let _ = self.ssh_gw_status(
                        "(nohup sh -c 'kldload ipfw; ipfw add 65530 allow all from any to any' >/tmp/ipfw.log 2>&1 </dev/null &) </dev/null >/dev/null 2>&1",
                    );
                    std::thread::sleep(Duration::from_secs(1));
                    self.wait_gw_ssh(Duration::from_secs(60))?;
                } else {
                    self.ssh_gw(
                        "ipfw list | grep -q '^65530 ' || ipfw add 65530 allow all from any to any",
                    )?;
                }

                self.ssh_gw(&format!(
                    "set -eu; \
mgmt_peer=\"${{SSH_CLIENT%% *}}\"; \
[ -z \"$mgmt_peer\" ] || [ \"$mgmt_peer\" = \"10.0.2.2\" ] || route add -host \"$mgmt_peer\" 10.0.2.2 >/dev/null 2>&1 || true; \
sysctl net.inet6.ip6.dad_count=0 >/dev/null; \
ifconfig vtnet1 inet {GW_LAN_V4}/24 up && ifconfig vtnet1 inet6 -ifdisabled && ifconfig vtnet1 inet6 {GW_LAN_V6}/64 up; \
ifconfig vtnet2 inet {GW_WAN_V4}/24 up && ifconfig vtnet2 inet6 -ifdisabled && ifconfig vtnet2 inet6 {GW_WAN_V6}/64 up; \
route delete default >/dev/null 2>&1 || true; \
route add default {CONTAINER_WAN_V4} >/dev/null; \
route delete -inet6 default >/dev/null 2>&1 || true; \
route add -inet6 default {CONTAINER_WAN_V6} >/dev/null; \
sysctl net.inet.ip.forwarding=1 net.inet6.ip6.forwarding=1 >/dev/null; \
{hosts_and_resolv}; \
p6() {{ ping6 -c 1 \"$1\" >/dev/null 2>&1 || ping -6 -c 1 \"$1\" >/dev/null 2>&1; }}; \
for i in 1 2 3 4 5; do \
  ping -c 1 -t 1 {CONTAINER_WAN_V4} >/dev/null 2>&1 && \
  p6 {CONTAINER_WAN_V6} && \
  ping -c 1 -t 1 {CL_LAN_V4} >/dev/null 2>&1 && \
  p6 {CL_LAN_V6} && break; \
  sleep 0.2; \
done; \
ping -c 1 -t 2 {CONTAINER_WAN_V4} >/dev/null && \
p6 {CONTAINER_WAN_V6} && \
ping -c 1 -t 2 {CL_LAN_V4} >/dev/null && \
p6 {CL_LAN_V6}"
                ))?;
            }
            GuestOsSpec::OpenBsd { .. } => {
                self.ssh_gw(&format!(
                    "set -eu; \
mgmt_peer=\"${{SSH_CLIENT%% *}}\"; \
[ -z \"$mgmt_peer\" ] || [ \"$mgmt_peer\" = \"192.168.51.1\" ] || route add -host \"$mgmt_peer\" 192.168.51.1 >/dev/null 2>&1 || true; \
sysctl net.inet6.ip6.dad_count=0 >/dev/null; \
ifconfig vio1 inet {GW_LAN_V4}/24 up && ifconfig vio1 inet6 {GW_LAN_V6}/64 up; \
ifconfig vio2 inet {GW_WAN_V4}/24 up && ifconfig vio2 inet6 {GW_WAN_V6}/64 up; \
route delete default >/dev/null 2>&1 || true; \
route add default {CONTAINER_WAN_V4} >/dev/null; \
route delete -inet6 default >/dev/null 2>&1 || true; \
route add -inet6 default {CONTAINER_WAN_V6} >/dev/null; \
sysctl net.inet.ip.forwarding=1 net.inet6.ip6.forwarding=1 >/dev/null; \
{hosts_and_resolv}; \
for i in 1 2 3 4 5; do \
  ping -c 1 -w 1 {CONTAINER_WAN_V4} >/dev/null 2>&1 && \
  ping6 -c 1 -w 1 {CONTAINER_WAN_V6} >/dev/null 2>&1 && \
  ping -c 1 -w 1 {CL_LAN_V4} >/dev/null 2>&1 && \
  ping6 -c 1 -w 1 {CL_LAN_V6} >/dev/null 2>&1 && break; \
  sleep 0.2; \
done; \
ping -c 1 -w 2 {CONTAINER_WAN_V4} >/dev/null && \
ping6 -c 1 -w 2 {CONTAINER_WAN_V6} >/dev/null && \
ping -c 1 -w 2 {CL_LAN_V4} >/dev/null && \
ping6 -c 1 -w 2 {CL_LAN_V6} >/dev/null"
                ))?;
            }
        }

        // Upload rfor (and optional guest test binary) directly over native `russh`.
        self.gw_ssh
            .upload_file(guest_rfor_bin, "/tmp/rfor-guest.bin", 0o755)?;
        if let Some(test_bin) = guest_test_bin {
            self.gw_ssh
                .upload_file(test_bin, "/tmp/rfor-test.bin", 0o755)?;
        }
        println!("PASS: gateway WAN+LAN routing, client-lan netns, and guest binaries provisioned");
        Ok(())
    }

    pub fn wait_gw_ssh(&self, timeout: Duration) -> Result<()> {
        self.gw_ssh.wait_ready(timeout)
    }

    fn ssh_gw_status(&self, cmd: &str) -> Result<bool> {
        Ok(self.gw_ssh.exec(cmd)?.success())
    }

    pub fn ssh_gw(&self, cmd: &str) -> Result<String> {
        self.gw_ssh.exec_ok(cmd)
    }

    pub fn ssh_gw_inherit(&self, cmd: &str) -> Result<bool> {
        self.gw_ssh.exec_inherit(cmd)
    }

    pub fn exec_cl_inherit(&self, cmd: &str) -> Result<bool> {
        self.container
            .exec_status_inherit(&[], &["ip", "netns", "exec", "client-lan", "sh", "-c", cmd])
    }

    pub fn run_forwarded_suite(
        &self,
        os_name: &str,
        upstream_yaml: &str,
        rfor_fwd_yaml: &str,
        ready_marker: &str,
        verify_gw_active: &dyn Fn(&QemuCluster) -> Result<()>,
        verify_gw_clean: &dyn Fn(&QemuCluster) -> Result<()>,
    ) -> Result<()> {
        let setup_gw = format!(
            "rm -rf /tmp/rfor-fwd && mkdir -p /tmp/rfor-fwd && \
cat >/tmp/rfor-fwd/upstream.yaml <<'YAML'\n{upstream_yaml}YAML\n\
cat >/tmp/rfor-fwd/rfor-fwd.yaml <<'YAML'\n{rfor_fwd_yaml}YAML\n\
(nohup /tmp/rfor-guest.bin -c /tmp/rfor-fwd/upstream.yaml -w /tmp/rfor-fwd >/tmp/rfor-fwd/upstream.log 2>&1 </dev/null & echo $! >/tmp/rfor-fwd/upstream.pid) </dev/null >/dev/null 2>&1; \
i=0; while [ $i -lt 150 ]; do grep -Fq 'socks5 listen: 127.0.0.1:11081' /tmp/rfor-fwd/upstream.log 2>/dev/null && break; sleep 0.2; i=$((i+1)); done; \
grep -Fq 'socks5 listen: 127.0.0.1:11081' /tmp/rfor-fwd/upstream.log && \
(nohup /tmp/rfor-guest.bin -c /tmp/rfor-fwd/rfor-fwd.yaml -w /tmp/rfor-fwd >/tmp/rfor-fwd/rfor.log 2>&1 </dev/null & echo $! >/tmp/rfor-fwd/rfor.pid) </dev/null >/dev/null 2>&1; \
i=0; while [ $i -lt 150 ]; do grep -Fq '{ready_marker}' /tmp/rfor-fwd/rfor.log 2>/dev/null && break; sleep 0.2; i=$((i+1)); done; \
grep -Fq '{ready_marker}' /tmp/rfor-fwd/rfor.log"
        );
        if let Err(err) = self.ssh_gw(&setup_gw) {
            let logs = self
                .ssh_gw(
                    "echo '--- upstream.log ---'; cat /tmp/rfor-fwd/upstream.log 2>/dev/null || true; \
echo '--- rfor.log ---'; cat /tmp/rfor-fwd/rfor.log 2>/dev/null || true; \
echo '--- dmesg ---'; dmesg | tail -n 8 2>/dev/null || true",
                )
                .unwrap_or_default();
            bail!("[{os_name}] failed to start gateway forwarded rfor: {err}\nLogs:\n{logs}");
        }
        verify_gw_active(self)?;
        println!("PASS: [{os_name}] gateway forwarded-only rfor active");

        // 1. Verify Gateway's own host-local traffic is NOT intercepted when `local-traffic: false`.
        if self.has_guest_test_bin {
            self.ssh_gw(
                "RFOR_IN_VM_CLIENT=1 RFOR_FWD_PHASE=https-probe /tmp/rfor-test.bin --ignored --exact in_vm_forwarded_client --nocapture",
            )?;
        } else {
            self.ssh_gw(&format!(
                "/usr/bin/ftp -VMo /dev/null http://{}:80/",
                self.endpoints.primary_v4
            ))?;
        }
        let gw_log_after_local = self.ssh_gw("cat /tmp/rfor-fwd/rfor.log")?;
        if gw_log_after_local.lines().any(|l| {
            (l.contains(GW_WAN_V4) || l.contains(GW_LAN_V4)) && l.contains("-> Outbound(")
        }) {
            bail!(
                "[{os_name}] gateway host-local traffic was unexpectedly intercepted in local-traffic: false mode:\n{gw_log_after_local}"
            );
        }
        println!("PASS: [{os_name}] gateway host-local traffic bypassed interception");

        // 2. Run main forwarded protocol checks from `client-lan` netns through Gateway VM.
        let main_ok = self.exec_cl_inherit(
            "RFOR_IN_VM_CLIENT=1 RFOR_FWD_PHASE=main /opt/origin_runner --ignored --exact in_vm_forwarded_client --nocapture",
        )?;
        if !main_ok {
            let gw_log = self
                .ssh_gw("cat /tmp/rfor-fwd/rfor.log 2>/dev/null || true")
                .unwrap_or_default();
            bail!("[{os_name}] client forwarded main phase failed.\nGateway log:\n{gw_log}");
        }
        std::thread::sleep(Duration::from_millis(150));

        let gw_log = self.ssh_gw("cat /tmp/rfor-fwd/rfor.log")?;
        let up_log = self.ssh_gw("cat /tmp/rfor-fwd/upstream.log")?;
        super::forwarded_traffic::assert_forwarded_gateway_logs(
            os_name,
            CL_LAN_V4,
            &self.endpoints,
            &gw_log,
            &up_log,
        )?;
        println!(
            "PASS: [{os_name}] forwarded TCP/HTTP/TLS/Server-First/DNS/QUIC/IPv4+IPv6 UDP & symmetric rejection succeeded"
        );

        // 3. Hot-reload `udp-fullcone: true` via SIGHUP and verify port-9002 delivery.
        self.ssh_gw(
            "cp /tmp/rfor-fwd/rfor-fwd.yaml /tmp/rfor-fwd/rfor-fwd.yaml.bak && \
sed 's/udp-fullcone: false/udp-fullcone: true/' /tmp/rfor-fwd/rfor-fwd.yaml.bak > /tmp/rfor-fwd/rfor-fwd.yaml && \
kill -HUP $(cat /tmp/rfor-fwd/rfor.pid) && \
i=0; while [ $i -lt 100 ]; do grep -Fq 'Settings reloaded successfully.' /tmp/rfor-fwd/rfor.log 2>/dev/null && break; sleep 0.2; i=$((i+1)); done; \
grep -Fq 'Settings reloaded successfully.' /tmp/rfor-fwd/rfor.log",
        )?;
        let fc_ok = self.exec_cl_inherit(
            "RFOR_IN_VM_CLIENT=1 RFOR_FWD_PHASE=fullcone /opt/origin_runner --ignored --exact in_vm_forwarded_client --nocapture",
        )?;
        if !fc_ok {
            bail!("[{os_name}] forwarded full-cone UDP phase failed after SIGHUP reload");
        }
        println!("PASS: [{os_name}] forwarded full-cone UDP (SIGHUP reload) delivered port-9002 replies");

        // 4. Clean SIGTERM shutdown & verify gateway firewall/routing rules cleaned up.
        self.ssh_gw(
            "pid=$(cat /tmp/rfor-fwd/rfor.pid); kill -TERM $pid; \
i=0; while [ $i -lt 150 ]; do kill -0 $pid 2>/dev/null || break; sleep 0.2; i=$((i+1)); done; \
! kill -0 $pid 2>/dev/null && \
upid=$(cat /tmp/rfor-fwd/upstream.pid); kill -TERM $upid 2>/dev/null || true",
        )?;
        verify_gw_clean(self)?;
        println!("PASS: [{os_name}] SIGTERM cleaned forwarded interception state cleanly");
        Ok(())
    }

    pub fn shutdown_guests(&self) {
        let _ = self.ssh_gw_status("poweroff -f || shutdown -p now || halt -p");
        if let Some(work) = &self.host_work {
            kill_pidfile_and_remove_dir(&work.0);
        }
    }
}

pub fn default_linux_ssh_key_path() -> PathBuf {
    std::env::var("LINUX_SSH_KEY")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| cache_root().join("rfor/linux-test-key"))
}
