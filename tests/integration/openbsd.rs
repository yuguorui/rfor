//! Unified Docker + QEMU end-to-end integration tests for OpenBSD 8.0 (`pf` `divert-to` / `divert-reply`).

#[cfg(all(any(target_os = "macos", target_os = "linux"), not(target_env = "musl")))]
mod host_suite {
    use std::fs;
    use std::io::{Read, Write};
    use std::path::{Path, PathBuf};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use anyhow::{anyhow, bail, Result};

    use crate::common;
    use crate::common::docker::InteractiveExec;
    use crate::common::forwarded_traffic::render_shared_forwarded_yaml;
    use crate::common::qemu::{
        detect_container_accel_and_cpu, detect_docker_linux_arch, detect_host_hvf_qemu,
        ensure_linux_musl_binaries, ensure_qemu_docker_image, run_one_shot_setup_vm, GuestOsSpec,
        QemuCluster,
    };

    const OPENBSD_X86_64_ISO_URLS: &[&str] = &[
        "https://cdn.openbsd.org/pub/OpenBSD/8.0/amd64/install80.iso",
        "https://ftp.openbsd.org/pub/OpenBSD/8.0/amd64/install80.iso",
    ];
    const OPENBSD_X86_64_ISO_SHA256: &str =
        "bc85d747c6ee4354d14fbfeee38087500386a2e9d86fa7b5ab13d840d902aa33";

    const OPENBSD_AARCH64_IMG_URLS: &[&str] = &[
        "https://cdn.openbsd.org/pub/OpenBSD/8.0/arm64/install80.img",
        "https://ftp.openbsd.org/pub/OpenBSD/8.0/arm64/install80.img",
    ];
    const OPENBSD_AARCH64_IMG_SHA256: &str =
        "941a21c43cf5b4f58435f97e34541c125dedcda1461553246b551e79ca9a693f";

    fn openbsd_image_path(arch: &str) -> PathBuf {
        if let Ok(val) = std::env::var("OPENBSD_IMAGE") {
            if !val.is_empty() {
                return PathBuf::from(val);
            }
        }
        let arch_path = common::cache_root().join(format!("rfor/openbsd-8.0-{arch}.qcow2"));
        if arch == "x86_64" && !arch_path.is_file() {
            let legacy = common::cache_root().join("rfor/openbsd-8.0.qcow2");
            if legacy.is_file() {
                return legacy;
            }
        }
        arch_path
    }

    fn openbsd_ssh_key_path() -> PathBuf {
        std::env::var("SSH_KEY")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| common::cache_root().join("rfor/openbsd-test-key"))
    }

    fn ensure_openbsd_install_media(arch: &str, cache_dir: &Path) -> Result<PathBuf> {
        fs::create_dir_all(cache_dir)?;
        if arch == "aarch64" {
            let img = cache_dir.join("install80-arm64.img");
            if !img.is_file() {
                common::download_verified_file(
                    OPENBSD_AARCH64_IMG_URLS,
                    &img,
                    Some(OPENBSD_AARCH64_IMG_SHA256),
                )?;
            }
            Ok(img)
        } else {
            let serial_iso = cache_dir.join("install80-serial.iso");
            if serial_iso.is_file() {
                return Ok(serial_iso);
            }
            let raw_iso = cache_dir.join("install80.iso");
            common::download_verified_file(
                OPENBSD_X86_64_ISO_URLS,
                &raw_iso,
                Some(OPENBSD_X86_64_ISO_SHA256),
            )?;
            let tmp_serial = cache_dir.join(format!(
                "install80-serial.iso.tmp.{}",
                common::unique_suffix()
            ));
            common::patch_openbsd_iso_boot_conf(&raw_iso, &tmp_serial)?;
            fs::rename(&tmp_serial, &serial_iso)?;
            Ok(serial_iso)
        }
    }

    fn openbsd_fastboot_setup_cmd(arch: &str) -> String {
        let boot_conf = if arch == "aarch64" {
            "set timeout 1\\n"
        } else {
            "set timeout 1\\nset tty com0\\n"
        };
        format!(
            "printf '{boot_conf}' > /etc/boot.conf && \
rcctl disable library_aslr smtpd sndiod 2>/dev/null || true; \
rm -rf /usr/share/relink/kernel/* && \
cat >/etc/pf.conf <<'PF'\n\
set skip on lo\n\
block return all\n\
anchor \"rfor/*\"\n\
pass all\n\
PF\n\
cat >/etc/rc.local <<'RCLOCAL'\n\
if [ -c /dev/rsd1c ]; then\n\
    mkdir -p /root/.ssh && chmod 700 /root/.ssh\n\
    dd if=/dev/rsd1c bs=4096 count=1 2>/dev/null | tr -d '\\000' | grep -E '^ssh-(ed25519|rsa) ' >> /root/.ssh/authorized_keys || true\n\
    sort -u /root/.ssh/authorized_keys -o /root/.ssh/authorized_keys\n\
    chmod 600 /root/.ssh/authorized_keys\n\
fi\n\
RCLOCAL\n\
chmod 644 /etc/pf.conf /etc/rc.local && rcctl enable pf && pfctl -f /etc/pf.conf && \
pfctl -s info | grep -q 'Status: Enabled' && pfctl -sr | grep -q 'anchor \"rfor/\\*\"' && sync"
        )
    }

    fn openbsd_fastboot_stamp(image_path: &Path) -> PathBuf {
        PathBuf::from(format!("{}.fastboot-v1", image_path.display()))
    }

    fn upgrade_openbsd_fastboot(
        arch: &str,
        image_path: &Path,
        ssh_key: &Path,
        pub_key: &str,
    ) -> Result<()> {
        let stamp = openbsd_fastboot_stamp(image_path);
        if stamp.is_file() {
            return Ok(());
        }
        println!(
            "=== Upgrading cached OpenBSD ({arch}) image with fast-boot configuration (one-time) ==="
        );
        run_one_shot_setup_vm(
            "rfor-openbsd-tune",
            arch,
            true,
            image_path,
            None,
            ssh_key,
            pub_key,
            &openbsd_fastboot_setup_cmd(arch),
        )?;
        fs::write(&stamp, b"ok\n")?;
        println!("PASS: OpenBSD ({arch}) cached image upgraded for fast boot");
        Ok(())
    }

    enum SerialSession {
        Host {
            child: std::process::Child,
            stdin: Option<std::process::ChildStdin>,
            stderr: Option<std::process::ChildStderr>,
            reader: Option<std::thread::JoinHandle<()>>,
        },
        Container(InteractiveExec),
    }

    impl SerialSession {
        fn from_host_child(mut child: std::process::Child) -> Result<(Self, mpsc::Receiver<Vec<u8>>)> {
            let stdin = child.stdin.take().ok_or_else(|| anyhow!("missing QEMU stdin"))?;
            let mut stdout = child
                .stdout
                .take()
                .ok_or_else(|| anyhow!("missing QEMU stdout"))?;
            let stderr = child.stderr.take();
            let (tx, rx) = mpsc::channel::<Vec<u8>>();
            let reader = std::thread::spawn(move || {
                let mut buf = [0u8; 1024];
                while let Ok(n) = stdout.read(&mut buf) {
                    if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            });
            Ok((
                Self::Host {
                    child,
                    stdin: Some(stdin),
                    stderr,
                    reader: Some(reader),
                },
                rx,
            ))
        }

        fn write_all(&mut self, data: &[u8]) -> Result<()> {
            match self {
                Self::Host { stdin, .. } => {
                    if let Some(s) = stdin.as_mut() {
                        s.write_all(data)?;
                        s.flush()?;
                    }
                    Ok(())
                }
                Self::Container(exec) => exec.write_all(data),
            }
        }

        fn stderr_tail(&mut self) -> String {
            match self {
                Self::Host { stderr, .. } => {
                    let mut s = String::new();
                    if let Some(se) = stderr.as_mut() {
                        let _ = se.read_to_string(&mut s);
                    }
                    s
                }
                Self::Container(_) => String::new(),
            }
        }

        fn wait_exit(&mut self, timeout: Duration) -> Result<bool> {
            let deadline = Instant::now() + timeout;
            match self {
                Self::Host {
                    child,
                    stdin,
                    reader,
                    ..
                } => {
                    let mut exited = false;
                    while Instant::now() < deadline {
                        if child.try_wait()?.is_some() {
                            exited = true;
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(500));
                    }
                    if !exited {
                        let _ = child.kill();
                    }
                    let _ = child.wait();
                    let _ = stdin.take();
                    if let Some(h) = reader.take() {
                        let _ = h.join();
                    }
                    Ok(exited)
                }
                Self::Container(exec) => {
                    let mut exited = false;
                    while Instant::now() < deadline {
                        if !exec.is_running().unwrap_or(false) {
                            exited = true;
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(500));
                    }
                    Ok(exited)
                }
            }
        }
    }

    impl Drop for SerialSession {
        fn drop(&mut self) {
            if let Self::Host { child, .. } = self {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    fn build_openbsd_qcow2(arch: &str, image_path: &Path, ssh_key: &Path) -> Result<()> {
        let force_rebuild = std::env::var("RFOR_REBUILD_IMAGE").as_deref() == Ok("1");
        let key_existed = ssh_key.is_file();
        let pub_key_path = common::ensure_ed25519_key(ssh_key, "rfor-openbsd-test")?;
        let pub_key = fs::read_to_string(&pub_key_path)?.trim().to_string();

        if image_path.is_file() && key_existed && !force_rebuild {
            println!("OpenBSD ({arch}) image already exists: {}", image_path.display());
            upgrade_openbsd_fastboot(arch, image_path, ssh_key, &pub_key)?;
            return Ok(());
        }
        if !force_rebuild
            && common::try_extract_ghcr_file(
                "rfor-vm-openbsd:8.0",
                arch,
                "/disk/openbsd.qcow2",
                image_path,
            )?
        {
            let _ = fs::write(openbsd_fastboot_stamp(image_path), b"ok\n");
            return Ok(());
        }

        let cache_dir = common::cache_root().join("rfor");
        let install_media = ensure_openbsd_install_media(arch, &cache_dir)?;

        let out_dir = image_path
            .parent()
            .ok_or_else(|| anyhow!("invalid image path {}", image_path.display()))?;
        fs::create_dir_all(out_dir)?;

        let install_conf = if arch == "aarch64" {
            format!(
                "System hostname = openbsd-qemu\n\
Password for root = *************\n\
Public ssh key for root account = {pub_key}\n\
Setup a user = no\n\
Which network interface = vio0\n\
IPv4 address for vio0 = 192.168.51.254\n\
Netmask for vio0 = 255.255.255.0\n\
IPv6 address for vio0 = none\n\
Default IPv4 route = 192.168.51.1\n\
DNS domain name = lan\n\
DNS nameservers = 192.168.51.2\n\
Start sshd by default = yes\n\
Allow root ssh login = prohibit-password\n\
Do you expect to run the X Window System = no\n\
Do you want to suspend on lid close = no\n\
Which disk is the root disk = sd0\n\
Disk to install to = sd0\n\
Use (W)hole disk MBR, whole disk (G)PT or (E)dit = gpt\n\
Use (W)hole disk or (E)dit the MBR = whole\n\
Use (A)uto layout, (E)dit auto layout, or create (C)ustom layout = a\n\
Which disk do you wish to initialize = done\n\
Location of sets = disk\n\
Is the disk partition already mounted = no\n\
Which disk contains the install media = sd1\n\
Which sd1 partition has the install sets = a\n\
Pathname to the sets = 8.0/arm64\n\
Set name(s) = -man* -game* -x* done\n\
Directory does not contain SHA256.sig. Continue without verification = yes\n\
Continue without verification = yes\n\
Location of sets = done\n\
Time appears wrong. Set to = yes\n"
            )
        } else {
            format!(
                "System hostname = openbsd-qemu\n\
Password for root = *************\n\
Public ssh key for root account = {pub_key}\n\
Setup a user = no\n\
Change the default console to com0 = yes\n\
Which speed should com0 use = 115200\n\
Which network interface = vio0\n\
IPv4 address for vio0 = 192.168.51.254\n\
Netmask for vio0 = 255.255.255.0\n\
IPv6 address for vio0 = none\n\
Default IPv4 route = 192.168.51.1\n\
DNS domain name = lan\n\
DNS nameservers = 192.168.51.2\n\
Start sshd by default = yes\n\
Allow root ssh login = prohibit-password\n\
Do you expect to run the X Window System = no\n\
Do you want to suspend on lid close = no\n\
Do you want to use a disk partition = whole\n\
Which disk is the root disk = sd0\n\
Disk to install to = sd0\n\
Use (W)hole disk or (E)dit the MBR = whole\n\
Use (A)uto layout, (E)dit auto layout, or create (C)ustom layout = a\n\
Location of sets = cd0\n\
Set name(s) = -man* -game* -x* done\n\
Directory does not contain SHA256.sig. Continue without verification = yes\n\
Continue without verification = yes\n\
Location of sets = done\n\
Time appears wrong. Set to = yes\n"
            )
        };

        let host_hvf = detect_host_hvf_qemu(arch).filter(|h| h.qemu_img_bin.is_some());
        let host_tmp_image = PathBuf::from(format!("{}.tmp", image_path.display()));
        let _ = fs::remove_file(&host_tmp_image);

        let image_name = image_path
            .file_name()
            .ok_or_else(|| anyhow!("missing filename for {}", image_path.display()))?
            .to_string_lossy()
            .into_owned();
        let container_tmp_image = format!("/out/{image_name}.tmp");

        let netdev = "user,id=n0,net=192.168.51.0/24,host=192.168.51.1,dns=192.168.51.2";
        let mut build_container = None;
        let (mut session, rx) = if let Some(hvf) = &host_hvf {
            let qemu_img = hvf.qemu_img_bin.as_ref().unwrap();
            let st = std::process::Command::new(qemu_img)
                .args([
                    "create",
                    "-f",
                    "qcow2",
                    &host_tmp_image.to_string_lossy(),
                    "4G",
                ])
                .status()?;
            if !st.success() {
                bail!("host qemu-img create failed");
            }
            println!("=== Installing OpenBSD 8.0 ({arch}, hvf) under host QEMU ===");
            let mut cmd = std::process::Command::new(&hvf.qemu_bin);
            if arch == "aarch64" {
                cmd.args([
                    "-M",
                    "virt",
                    "-cpu",
                    "host",
                    "-accel",
                    "hvf",
                    "-m",
                    "1024",
                    "-smp",
                    "2",
                    "-drive",
                    &format!("if=none,id=hd0,file={},format=qcow2", host_tmp_image.display()),
                    "-device",
                    "virtio-blk-pci,drive=hd0,bootindex=2",
                    "-drive",
                    &format!(
                        "if=none,id=hd1,file={},format=raw,readonly=on",
                        install_media.display()
                    ),
                    "-device",
                    "virtio-blk-pci,drive=hd1,bootindex=1",
                    "-netdev",
                    netdev,
                    "-device",
                    "virtio-net-pci,netdev=n0,romfile=",
                ]);
                if let Some(bios) = &hvf.efi_bios {
                    cmd.args(["-bios", &bios.to_string_lossy()]);
                }
            } else {
                cmd.args([
                    "-M",
                    "pc",
                    "-cpu",
                    "host",
                    "-accel",
                    "hvf",
                    "-m",
                    "1024",
                    "-smp",
                    "2",
                    "-drive",
                    &format!("if=none,id=hd0,file={},format=qcow2", host_tmp_image.display()),
                    "-device",
                    "virtio-blk-pci,drive=hd0,bootindex=2",
                    "-cdrom",
                    &install_media.to_string_lossy(),
                    "-boot",
                    "once=d",
                    "-netdev",
                    netdev,
                    "-device",
                    "virtio-net-pci,netdev=n0,romfile=",
                ]);
            }
            let child = cmd
                .args([
                    "-no-reboot",
                    "-display",
                    "none",
                    "-serial",
                    "stdio",
                    "-monitor",
                    "none",
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()?;
            SerialSession::from_host_child(child)?
        } else {
            let docker_tag = ensure_qemu_docker_image()?;
            let container = common::TestContainer::start(
                &docker_tag,
                &[
                    (out_dir.to_path_buf(), "/out".to_string(), false),
                    (install_media, "/opt/install-media".to_string(), true),
                ],
                &[],
                &[],
                &[],
                &[],
                true,
                None,
            )?;
            container.exec_ok(&["rm", "-f", &container_tmp_image])?;
            container.exec_ok(&[
                "qemu-img",
                "create",
                "-f",
                "qcow2",
                &container_tmp_image,
                "4G",
            ])?;

            let (accel, cpu) = detect_container_accel_and_cpu(&container, arch);
            println!("=== Installing OpenBSD 8.0 ({arch}, {accel}) under QEMU ===");
            let target_drive = format!("if=none,id=hd0,file={container_tmp_image},format=qcow2");
            let mut exec = if arch == "aarch64" {
                container.spawn_exec_interactive(&[
                    "qemu-system-aarch64",
                    "-M",
                    "virt",
                    "-cpu",
                    cpu,
                    "-accel",
                    accel,
                    "-m",
                    "1024",
                    "-smp",
                    "2",
                    "-drive",
                    &target_drive,
                    "-device",
                    "virtio-blk-pci,drive=hd0,bootindex=2",
                    "-drive",
                    "if=none,id=hd1,file=/opt/install-media,format=raw,readonly=on",
                    "-device",
                    "virtio-blk-pci,drive=hd1,bootindex=1",
                    "-netdev",
                    netdev,
                    "-device",
                    "virtio-net-pci,netdev=n0,romfile=",
                    "-bios",
                    "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd",
                    "-no-reboot",
                    "-display",
                    "none",
                    "-serial",
                    "stdio",
                    "-monitor",
                    "none",
                ])?
            } else {
                container.spawn_exec_interactive(&[
                    "qemu-system-x86_64",
                    "-M",
                    "pc",
                    "-cpu",
                    cpu,
                    "-accel",
                    accel,
                    "-m",
                    "1024",
                    "-smp",
                    "2",
                    "-drive",
                    &target_drive,
                    "-device",
                    "virtio-blk-pci,drive=hd0,bootindex=2",
                    "-cdrom",
                    "/opt/install-media",
                    "-boot",
                    "once=d",
                    "-netdev",
                    netdev,
                    "-device",
                    "virtio-net-pci,netdev=n0,romfile=",
                    "-no-reboot",
                    "-display",
                    "none",
                    "-serial",
                    "stdio",
                    "-monitor",
                    "none",
                ])?
            };
            let (_, dummy_rx) = mpsc::channel();
            let rx = std::mem::replace(&mut exec.stdout_rx, dummy_rx);
            build_container = Some(container);
            (SerialSession::Container(exec), rx)
        };

        let idle_limit = if host_hvf.is_some() {
            Duration::from_secs(45)
        } else {
            Duration::from_secs(300)
        };
        let mut transcript = String::new();
        let wait_for = |session: &mut SerialSession,
                        rx: &mpsc::Receiver<Vec<u8>>,
                        transcript: &mut String,
                        patterns: &[&str],
                        timeout: Duration|
         -> Result<usize> {
            let deadline = Instant::now() + timeout;
            let mut search_from = 0usize;
            loop {
                for (idx, pat) in patterns.iter().enumerate() {
                    if transcript[search_from..].contains(pat) {
                        return Ok(idx);
                    }
                }
                search_from = transcript.len().saturating_sub(128);
                let now = Instant::now();
                if now >= deadline {
                    bail!(
                        "timed out waiting for {:?}; serial tail:\n{}",
                        patterns,
                        &transcript[transcript.len().saturating_sub(3000)..]
                    );
                }
                let wait_slice = (deadline - now).min(idle_limit);
                match rx.recv_timeout(wait_slice) {
                    Ok(chunk) => transcript.push_str(&String::from_utf8_lossy(&chunk)),
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        bail!(
                            "OpenBSD serial stalled for {:?} while waiting for {:?}; serial tail:\n{}",
                            idle_limit,
                            patterns,
                            &transcript[transcript.len().saturating_sub(3000)..]
                        );
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        let err_str = session.stderr_tail();
                        bail!(
                            "QEMU serial closed before {:?}; stderr: {}\nserial tail:\n{}",
                            patterns,
                            err_str.trim(),
                            &transcript[transcript.len().saturating_sub(3000)..]
                        );
                    }
                }
            }
        };

        wait_for(
            &mut session,
            &rx,
            &mut transcript,
            &["(A)utoinstall"],
            Duration::from_secs(300),
        )?;
        session.write_all(b"s\r")?;
        transcript.clear();
        wait_for(&mut session, &rx, &mut transcript, &["# "], Duration::from_secs(30))?;

        session.write_all(b"cat <<'__RFOR_AI_EOF__' >/auto_install.conf\r")?;
        for line in install_conf.lines() {
            session.write_all(line.as_bytes())?;
            session.write_all(b"\r")?;
            std::thread::sleep(Duration::from_millis(8));
        }
        session.write_all(b"__RFOR_AI_EOF__\r")?;
        transcript.clear();
        wait_for(&mut session, &rx, &mut transcript, &["# "], Duration::from_secs(30))?;

        session.write_all(b"autoinstall\r")?;
        println!("Started OpenBSD ({arch}) local /auto_install.conf autoinstall");

        transcript.clear();
        let idx = wait_for(
            &mut session,
            &rx,
            &mut transcript,
            &[
                "CONGRATULATIONS!",
                "(I)nstall, (U)pgrade",
                "is not in response file",
                "Response file location?",
            ],
            Duration::from_secs(3600),
        )?;
        if idx != 0 {
            bail!(
                "OpenBSD autoinstall stopped cleanly with prompt mismatch (idx={idx}):\n{}",
                &transcript[transcript.len().saturating_sub(3000)..]
            );
        }
        println!("OpenBSD ({arch}) autoinstall completed; waiting for installer shutdown");

        let exited = session.wait_exit(Duration::from_secs(180))?;
        drop(session);
        drop(build_container);
        if !exited {
            let _ = fs::remove_file(&host_tmp_image);
            bail!(
                "OpenBSD ({arch}) installer VM did not power off cleanly within 180s; refusing to promote dirty qcow2"
            );
        }

        println!("=== Provisioning PF & fast-boot config on installed OpenBSD ({arch}) image ===");
        run_one_shot_setup_vm(
            "rfor-openbsd-setup",
            arch,
            true,
            &host_tmp_image,
            None,
            ssh_key,
            &pub_key,
            &openbsd_fastboot_setup_cmd(arch),
        )?;
        fs::rename(&host_tmp_image, image_path)?;
        let _ = fs::write(openbsd_fastboot_stamp(image_path), b"ok\n");
        println!("Built OpenBSD ({arch}) image: {}", image_path.display());
        Ok(())
    }

    pub fn ensure_image() -> Result<()> {
        common::ensure_docker_available()?;
        let arch = detect_docker_linux_arch()?;
        let image = openbsd_image_path(arch);
        let ssh_key = openbsd_ssh_key_path();
        build_openbsd_qcow2(arch, &image, &ssh_key)
    }

    pub fn run_openbsd_qemu_integration() -> Result<()> {
        common::ensure_docker_available()?;
        let arch = detect_docker_linux_arch()?;

        let image = openbsd_image_path(arch);
        let ssh_key = openbsd_ssh_key_path();
        if std::env::var("RFOR_AUTO_BUILD_IMAGE").as_deref() == Ok("0") && !image.is_file() {
            bail!(
                "OpenBSD ({arch}) image not found at {} and RFOR_AUTO_BUILD_IMAGE=0",
                image.display()
            );
        }
        build_openbsd_qcow2(arch, &image, &ssh_key)?;

        let skip_build = std::env::var("RFOR_SKIP_BUILD").as_deref() == Ok("1");
        let (built_arch, rfor_bin) = common::ensure_openbsd_rfor_binary(skip_build)?;
        let (_, _, origin_runner_bin) = ensure_linux_musl_binaries("integration", skip_build)?;

        let stress_count: usize = std::env::var("RFOR_CLIENT_STRESS_COUNT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(64);
        let stress_iterations: usize = std::env::var("RFOR_CLIENT_STRESS_ITERATIONS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(2);

        let cluster = QemuCluster::start(
            "rfor-openbsd-qemu",
            GuestOsSpec::OpenBsd {
                arch: built_arch,
                qcow2: image,
            },
            &ssh_key,
            &rfor_bin,
            None,
            &origin_runner_bin,
        )?;

        // 1. Run full shared `forwarded_traffic` suite (`client-lan -> Gateway -> OriginSuite`).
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
            "pf",
            "  tproxy-proxy-chain: rfor-fwd\n",
            &cluster.endpoints,
            false,
            "",
        );

        let fwd_res = cluster.run_forwarded_suite(
            "OpenBSD",
            upstream_yaml,
            &rfor_fwd_yaml,
            "tproxy listen: [::]:15080",
            &|c| {
                c.ssh_gw(
                    "pfctl -s Anchors | grep -q 'rfor/15080_rforfwd' && \
pfctl -a rfor/15080_rforfwd -sr | grep -q 'divert-to'",
                )?;
                Ok(())
            },
            &|c| {
                let sr = c.ssh_gw("pfctl -a rfor/15080_rforfwd -sr 2>/dev/null || true")?;
                if !sr.trim().is_empty() {
                    bail!("OpenBSD PF anchor rfor/15080_rforfwd still had rules after SIGTERM:\n{sr}");
                }
                Ok(())
            },
        );
        if let Err(err) = fwd_res {
            cluster.shutdown_guests();
            return Err(err);
        }

        // 2. Run concurrent `bind_range` (`divert-reply` source-preservation) UDP stress test
        //    AND verify bypassed destinations (`! <rfor_np4>` / `! <rfor_np6>`) are NOT broken by `divert-reply`.
        let stress_yaml = format!(
            r#"debug: true
tproxy-listen: "[::]:15080"
socks5-listen: 127.0.0.1:11080
udp-enabled: true
udp-fullcone: false
traffic-intercept:
  mode: pf
  local-traffic: false
  ports: [53, 443, 9001]
  tproxy-proxy-chain: rfor-client-test
  bypass-cidrs:
    - "{}/32"
    - "{}/128"
outbounds:
  - name: DIRECT
    bind_range:
      - "::ffff:10.55.0.0/120"
      - "fd00:55::/64"
  - name: DROP
    url: drop://0.0.0.0
rules:
  - DEFAULT,,DIRECT
  - IP-CIDR,{}/32,DROP
  - IP-CIDR,{}/128,DROP
"#,
            cluster.endpoints.bypass_v4,
            cluster.endpoints.udp_direct_v6,
            cluster.endpoints.bypass_v4,
            cluster.endpoints.udp_direct_v6,
        );

        cluster.ssh_gw(&format!(
            "cat >/tmp/rfor-client-stress.yaml <<'YAML'\n{stress_yaml}YAML\n\
(nohup /tmp/rfor-guest.bin -c /tmp/rfor-client-stress.yaml -w /tmp >/tmp/gw-rfor-stress.log 2>&1 </dev/null & echo $! >/tmp/rfor-client-stress.pid) </dev/null >/dev/null 2>&1; \
i=0; while [ $i -lt 150 ]; do pfctl -s Anchors 2>/dev/null | grep -q 'rfor/15080_rforclienttest' && break; sleep 0.2; i=$((i+1)); done; \
pfctl -s Anchors | grep -q 'rfor/15080_rforclienttest' && \
pfctl -a rfor/15080_rforclienttest -sr | grep -q 'to ! <rfor_np4>.*divert-reply' && \
pfctl -a rfor/15080_rforclienttest -sr | grep -q 'to ! <rfor_np6>.*divert-reply'"
        ))?;
        println!("PASS: [OpenBSD] PF anchor rfor/15080_rforclienttest active with divert-reply");

        let dns_target = format!("{}:53", cluster.endpoints.dns_v4);
        let client_ok = cluster.exec_cl_inherit(&format!(
            "RFOR_IN_CONTAINER=1 RFOR_STRESS_SERVER={dns_target} RFOR_CLIENT_STRESS_COUNT={stress_count} RFOR_CLIENT_STRESS_ITERATIONS={stress_iterations} /opt/origin_runner --ignored --exact in_netns_openbsd_client_stress --nocapture"
        ))?;
        if !client_ok {
            cluster.shutdown_guests();
            bail!("OpenBSD client stress test exited non-zero");
        }

        std::thread::sleep(Duration::from_millis(200));
        let _ = cluster.wait_gw_ssh(Duration::from_secs(30));
        let gw_log = cluster.ssh_gw(
            "cat /tmp/gw-rfor-stress.log 2>/dev/null || true; \
pid=$(cat /tmp/rfor-client-stress.pid 2>/dev/null); kill -TERM $pid 2>/dev/null || true",
        )?;
        cluster.shutdown_guests();

        let tunnel_count = gw_log
            .lines()
            .filter(|l| l.contains("create tunnel"))
            .count();
        let bind_errors: Vec<&str> = gw_log
            .lines()
            .filter(|l| l.contains("Address already in use"))
            .collect();
        println!(
            "=== OpenBSD bind_range stress summary: create_tunnel={tunnel_count}, bind_errors={} ===",
            bind_errors.len()
        );
        if tunnel_count == 0 {
            bail!("expected gateway rfor to intercept UDP tunnels (create_tunnel=0). Log:\n{gw_log}");
        }
        if !bind_errors.is_empty() {
            bail!(
                "gateway rfor encountered {} 'Address already in use' errors:\n{}",
                bind_errors.len(),
                bind_errors.into_iter().take(10).collect::<Vec<_>>().join("\n")
            );
        }

        println!("all OpenBSD Docker + QEMU forwarded and bind_range stress tests passed");
        Ok(())
    }
}

#[cfg(all(any(target_os = "macos", target_os = "linux"), not(target_env = "musl")))]
pub(crate) use host_suite::ensure_image;

#[cfg(all(any(target_os = "macos", target_os = "linux"), not(target_env = "musl")))]
#[test]
#[ignore = "builds OpenBSD 8.0 qcow2 image under Docker+QEMU if missing"]
fn openbsd_build_image() -> anyhow::Result<()> {
    host_suite::ensure_image()
}

#[cfg(all(any(target_os = "macos", target_os = "linux"), not(target_env = "musl")))]
#[test]
#[ignore = "requires Docker + cached OpenBSD 8.0 qcow2 image; run with `cargo test --test integration openbsd_qemu_integration -- --ignored --nocapture`"]
fn openbsd_qemu_integration() -> anyhow::Result<()> {
    host_suite::run_openbsd_qemu_integration()
}
