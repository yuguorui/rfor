#![allow(dead_code)]

pub mod forwarded_traffic;
pub mod local_traffic;
pub mod probes;
pub mod servers;

#[cfg(all(any(target_os = "macos", target_os = "linux"), not(target_env = "musl")))]
pub mod docker;
#[cfg(all(any(target_os = "macos", target_os = "linux"), not(target_env = "musl")))]
pub mod qemu;
#[cfg(all(any(target_os = "macos", target_os = "linux"), not(target_env = "musl")))]
pub mod ssh;

use std::path::PathBuf;

pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

pub fn cache_root() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg);
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    if cfg!(target_os = "macos") {
        PathBuf::from(home).join("Library/Caches")
    } else {
        PathBuf::from(home).join(".cache")
    }
}

#[cfg(all(any(target_os = "macos", target_os = "linux"), not(target_env = "musl")))]
mod host_support {
    use std::fs::{self, File};
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Mutex, OnceLock};
    use std::time::Duration;

    use anyhow::{anyhow, bail, Context, Result};

    use super::docker::{
        docker_build_target, docker_image_exists_locally, ensure_docker_available,
        ensure_docker_host_env, make_tree_user_writable, try_extract_ghcr_dir, try_pull_ghcr_image,
        TestContainer,
    };
    use super::{cache_root, qemu, repo_root};

    static CROSS_IMAGE_READY: Mutex<bool> = Mutex::new(false);
    static UNIQUE_SEQ: AtomicU64 = AtomicU64::new(1);

    pub fn unique_suffix() -> String {
        format!(
            "{}-{}",
            std::process::id(),
            UNIQUE_SEQ.fetch_add(1, Ordering::Relaxed)
        )
    }

    pub fn host_rt() -> &'static tokio::runtime::Runtime {
        static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
        RT.get_or_init(|| {
            // Initialize DOCKER_HOST before spawning the multi-threaded runtime worker pool.
            ensure_docker_host_env();
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("failed to build host orchestration tokio runtime")
        })
    }

    pub fn block_on_host<F: std::future::Future + Send>(fut: F) -> F::Output
    where
        F::Output: Send,
    {
        match tokio::runtime::Handle::try_current() {
            Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| host_rt().block_on(fut))
            }
            Ok(_) => std::thread::scope(|s| s.spawn(|| host_rt().block_on(fut)).join().unwrap()),
            Err(_) => host_rt().block_on(fut),
        }
    }

    pub fn is_offline_mode() -> bool {
        std::env::var("RFOR_OFFLINE").as_deref() == Ok("1")
    }

    pub fn ghcr_disabled() -> bool {
        is_offline_mode() || std::env::var("RFOR_NO_GHCR").as_deref() == Ok("1")
    }

    fn parse_github_owner_from_git_config(root: &Path) -> Option<String> {
        let git_entry = root.join(".git");
        let git_dir = if git_entry.is_dir() {
            git_entry
        } else if let Ok(text) = fs::read_to_string(&git_entry) {
            let rel = text.trim().strip_prefix("gitdir:")?.trim();
            let p = PathBuf::from(rel);
            if p.is_absolute() {
                p
            } else {
                root.join(p)
            }
        } else {
            return None;
        };

        let config = fs::read_to_string(git_dir.join("config")).ok()?;
        let mut in_origin = false;
        for line in config.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                in_origin = trimmed == "[remote \"origin\"]";
                continue;
            }
            if !in_origin {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == "url" {
                    let url = v.trim();
                    let rest = url
                        .split("github.com")
                        .nth(1)?
                        .trim_start_matches([':', '/']);
                    let owner = rest.split('/').next()?.trim();
                    if !owner.is_empty() {
                        return Some(owner.to_lowercase());
                    }
                }
            }
        }
        None
    }

    /// Resolve the GHCR image prefix (e.g. `ghcr.io/yuguorui`), honoring `RFOR_GHCR_PREFIX`,
    /// `GITHUB_REPOSITORY_OWNER`, or `.git/config` `[remote "origin"]`.
    pub fn ghcr_prefix() -> String {
        if let Ok(p) = std::env::var("RFOR_GHCR_PREFIX") {
            let trimmed = p.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                return trimmed.to_lowercase();
            }
        }
        if let Ok(owner) = std::env::var("GITHUB_REPOSITORY_OWNER") {
            let trimmed = owner.trim();
            if !trimmed.is_empty() {
                return format!("ghcr.io/{}", trimmed.to_lowercase());
            }
        }
        if let Some(owner) = parse_github_owner_from_git_config(&repo_root()) {
            return format!("ghcr.io/{owner}");
        }
        "ghcr.io/yuguorui".to_string()
    }

    pub fn has_host_cmd(bin: &str, version_arg: &str) -> bool {
        Command::new(bin)
            .arg(version_arg)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    pub fn sha256_file(path: &Path) -> Result<String> {
        use sha2::{Digest, Sha256};

        let mut f = File::open(path)
            .with_context(|| format!("failed to open {} for SHA-256", path.display()))?;
        let mut hasher = Sha256::new();
        std::io::copy(&mut f, &mut hasher)?;
        Ok(format!("{:x}", hasher.finalize()))
    }

    /// Download a file natively over HTTPS (`ureq` + `rustls`) with retries and optional SHA-256 check.
    pub fn download_verified_file(
        urls: &[&str],
        dst: &Path,
        expected_sha256: Option<&str>,
    ) -> Result<()> {
        if let Some(exp) = expected_sha256 {
            if dst.is_file()
                && sha256_file(dst)
                    .ok()
                    .is_some_and(|a| a.eq_ignore_ascii_case(exp))
            {
                return Ok(());
            }
        }
        if is_offline_mode() {
            bail!(
                "RFOR_OFFLINE=1 is set and required file is missing: {}",
                dst.display()
            );
        }

        let parent = dst
            .parent()
            .ok_or_else(|| anyhow!("invalid destination path {}", dst.display()))?;
        fs::create_dir_all(parent)?;
        let partial = parent.join(format!(
            "{}.partial.{}",
            dst.file_name().unwrap().to_string_lossy(),
            unique_suffix()
        ));
        let _ = fs::remove_file(&partial);

        let agent = ureq::AgentBuilder::new()
            .redirects(10)
            .timeout_connect(Duration::from_secs(30))
            .timeout_read(Duration::from_secs(120))
            .build();

        let mut downloaded = false;
        let mut last_err: Option<anyhow::Error> = None;
        'urls: for &url in urls {
            println!("=== Downloading {url} ===");
            for attempt in 1..=3 {
                let copy_res = agent.get(url).call().map_err(anyhow::Error::from).and_then(
                    |resp| {
                        let mut reader = resp.into_reader();
                        let mut out = File::create(&partial)?;
                        std::io::copy(&mut reader, &mut out)?;
                        out.flush()?;
                        Ok(())
                    },
                );
                match copy_res {
                    Ok(()) if partial.is_file() => {
                        downloaded = true;
                        break 'urls;
                    }
                    Ok(()) => {
                        last_err = Some(anyhow!("download produced no file for {url}"));
                    }
                    Err(e) => {
                        last_err = Some(e.context(format!("downloading {url} (attempt {attempt})")));
                    }
                }
                let _ = fs::remove_file(&partial);
                if attempt < 3 {
                    std::thread::sleep(Duration::from_secs(attempt));
                }
            }
        }
        if !downloaded {
            if let Some(err) = last_err {
                return Err(err.context(format!("failed to download {:?}", urls)));
            }
            bail!("failed to download {:?}", urls);
        }

        if let Some(exp) = expected_sha256 {
            let actual = sha256_file(&partial)?;
            if !actual.eq_ignore_ascii_case(exp) {
                let _ = fs::remove_file(&partial);
                bail!(
                    "SHA-256 mismatch for {}: expected {exp}, got {actual}",
                    dst.display()
                );
            }
        }
        fs::rename(&partial, dst)?;
        Ok(())
    }

    /// Decompress an `.xz` archive to `dst` natively in Rust (`lzma-rust2`).
    pub fn decompress_xz_file(src_xz: &Path, dst: &Path) -> Result<()> {
        let parent = dst
            .parent()
            .ok_or_else(|| anyhow!("invalid destination path {}", dst.display()))?;
        fs::create_dir_all(parent)?;
        let partial = parent.join(format!(
            "{}.partial.{}",
            dst.file_name().unwrap().to_string_lossy(),
            unique_suffix()
        ));
        let _ = fs::remove_file(&partial);

        let mut reader =
            lzma_rust2::XzReader::new(std::io::BufReader::new(File::open(src_xz)?), true);
        let res = File::create(&partial).and_then(|mut out| std::io::copy(&mut reader, &mut out));
        if let Err(err) = res {
            let _ = fs::remove_file(&partial);
            return Err(err).with_context(|| format!("failed to decompress {}", src_xz.display()));
        }
        fs::rename(&partial, dst)?;
        Ok(())
    }

    /// Extract entries matching `prefixes` (or all entries if empty) from a `.tar.gz` archive natively.
    /// Skips applying restrictive directory modes prematurely so read-only tar dirs never break
    /// child extraction or subsequent cleanup.
    pub fn extract_tar_gz_prefixes(
        src_tgz: &Path,
        dst_dir: &Path,
        prefixes: &[&str],
    ) -> Result<()> {
        fs::create_dir_all(dst_dir)?;
        let gz = flate2::read::GzDecoder::new(std::io::BufReader::new(File::open(src_tgz)?));
        let mut archive = tar::Archive::new(gz);
        for entry in archive.entries()? {
            let mut entry = entry?;
            let (match_ok, is_dir, rel) = {
                let path = entry.path()?;
                let clean = path.strip_prefix(".").unwrap_or(&path);
                let ok = prefixes.is_empty() || prefixes.iter().any(|p| clean.starts_with(p));
                (ok, entry.header().entry_type().is_dir(), clean.to_path_buf())
            };
            if !match_ok {
                continue;
            }
            if is_dir {
                fs::create_dir_all(dst_dir.join(&rel))?;
            } else {
                entry.unpack_in(dst_dir)?;
            }
        }
        make_tree_user_writable(dst_dir);
        Ok(())
    }

    pub fn pick_free_tcp_port() -> Result<u16> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")
            .context("failed to bind ephemeral localhost port")?;
        Ok(listener.local_addr()?.port())
    }

    pub fn copy_newest_test_dep(deps_dir: &Path, test_name: &str, out_path: &Path) -> Result<()> {
        let prefix = format!("{test_name}-");
        let mut newest: Option<(std::time::SystemTime, PathBuf)> = None;
        for entry in fs::read_dir(deps_dir)
            .with_context(|| format!("failed to read test artifact dir {}", deps_dir.display()))?
        {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() || path.extension().is_some() {
                continue;
            }
            let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !fname.starts_with(&prefix) {
                continue;
            }
            let mtime = entry
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            if newest.as_ref().map_or(true, |(best, _)| mtime > *best) {
                newest = Some((mtime, path));
            }
        }
        let (_, src) = newest.ok_or_else(|| {
            anyhow!(
                "compiled test binary '{test_name}-*' not found under {}",
                deps_dir.display()
            )
        })?;
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&src, out_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(out_path, fs::Permissions::from_mode(0o755));
        }
        Ok(())
    }

    pub fn force_docker_cross() -> bool {
        std::env::var("RFOR_CROSS_IN_DOCKER").as_deref() == Ok("1")
    }

    pub fn host_has_zigbuild() -> bool {
        if force_docker_cross() || !has_host_cmd("zig", "version") {
            return false;
        }
        Command::new("cargo")
            .args(["zigbuild", "--help"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    pub fn host_has_rust_src() -> bool {
        let Ok(out) = Command::new("rustc").args(["--print", "sysroot"]).output() else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let sysroot = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        sysroot.join("lib/rustlib/src/rust/library/Cargo.toml").is_file()
    }

    pub fn host_has_rust_target_std(triple: &str) -> bool {
        let Ok(out) = Command::new("rustc")
            .args(["--print", "target-libdir", "--target", triple])
            .output()
        else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let libdir = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        fs::read_dir(libdir)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok())
            .any(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with("libstd"))
            })
    }

    pub fn ensure_cross_builder_image() -> Result<String> {
        ensure_docker_available()?;
        let tag = std::env::var("RFOR_CROSS_DOCKER_IMAGE")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "rfor-cross-builder".to_string());
        let mut ready = CROSS_IMAGE_READY
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !*ready {
            let force_rebuild = std::env::var("RFOR_REBUILD_DOCKER").as_deref() == Ok("1")
                || std::env::var("RFOR_REBUILD_CROSS_DOCKER").as_deref() == Ok("1");
            if force_rebuild
                || (!docker_image_exists_locally(&tag)
                    && !try_pull_ghcr_image("rfor-cross-builder:v1", &tag))
            {
                println!("=== Building on-demand Docker cross-compiler image ({tag}) ===");
                docker_build_target(&tag, &repo_root().join("tests/qemu"), Some("cross-builder"))?;
            }
            *ready = true;
        }
        Ok(tag)
    }

    /// Cross-compile `rfor` (and optionally `--test <test_name>`) inside a `testcontainers`
    /// `rfor-cross-builder` container when the host lacks `cargo-zigbuild`, `zig`, `clang`, or `rust-src`.
    /// Mounts `/work` read-only and builds into a named volume `/target-cross` so no `root:root`
    /// build artifacts are ever written into the host workspace `./target/`.
    pub fn cross_build_in_docker(
        triple: &str,
        test_target: Option<(&str, &Path)>,
        use_build_std: bool,
        openbsd_sysroot: Option<&Path>,
        rfor_out: Option<&Path>,
    ) -> Result<()> {
        let builder_tag = ensure_cross_builder_image()?;
        let root = repo_root();

        let mut mounts = vec![(root, "/work".to_string(), true)];
        let mut env_pairs = vec![("RUSTC_BOOTSTRAP".to_string(), "1".to_string())];
        if let Some(sysroot) = openbsd_sysroot {
            let snake = triple.replace('-', "_");
            let upper = snake.to_ascii_uppercase();
            mounts.push((sysroot.to_path_buf(), "/openbsd-sysroot".to_string(), true));
            env_pairs.push((format!("CC_{snake}"), "clang".to_string()));
            env_pairs.push((
                format!("CFLAGS_{snake}"),
                format!("--target={triple} --sysroot=/openbsd-sysroot"),
            ));
            env_pairs.push((
                format!("CARGO_TARGET_{upper}_RUSTFLAGS"),
                "-L native=/tmp/openbsd-link".to_string(),
            ));
        }
        let env_refs: Vec<(&str, &str)> = env_pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        let container = TestContainer::start(
            &builder_tag,
            &mounts,
            &[
                ("rfor-cargo-registry", "/usr/local/cargo/registry"),
                ("rfor-zig-cache", "/root/.cache/zig"),
                ("rfor-docker-target", "/target-cross"),
            ],
            &[],
            &env_refs,
            &[],
            false,
            Some("/work"),
        )?;

        let (bin_std_flags, test_std_flags) = if use_build_std {
            (
                "-Z build-std=std,panic_abort",
                "-Z build-std=std,panic_unwind",
            )
        } else {
            ("", "")
        };
        let sysroot_prep = if openbsd_sysroot.is_some() {
            "mkdir -p /tmp/openbsd-link; \
for f in /openbsd-sysroot/usr/lib/libexecinfo.so.*; do [ -e \"$f\" ] && ln -sf \"$f\" /tmp/openbsd-link/libexecinfo.so; done; "
        } else {
            ""
        };
        let mut cmds = Vec::new();
        if rfor_out.is_some() {
            cmds.push(format!(
                "cargo zigbuild --target-dir /target-cross/bin \
  --config 'profile.release.lto=\"off\"' \
  --config 'profile.release.codegen-units=16' \
  {bin_std_flags} --target {triple} --release --bin rfor"
            ));
        }
        if let Some((test_name, _)) = test_target {
            cmds.push(format!(
                "cargo zigbuild --target-dir /target-cross/test \
  --config 'profile.release.panic=\"unwind\"' \
  --config 'profile.release.lto=\"off\"' \
  --config 'profile.release.codegen-units=16' \
  {test_std_flags} --target {triple} --release --test {test_name} && \
bin=$(ls -1t /target-cross/test/{triple}/release/deps/{test_name}-* | grep -v '\\.' | head -n 1) && \
cp \"$bin\" /tmp/built-test-bin"
            ));
        }
        let script = format!("set -eu; {sysroot_prep}{}", cmds.join(" && "));
        let ok = container.exec_status_inherit(&[], &["sh", "-c", &script])?;
        if !ok {
            bail!("container cross-build for {triple} failed");
        }

        if let Some(out) = rfor_out {
            container.download_file(&format!("/target-cross/bin/{triple}/release/rfor"), out)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(out, fs::Permissions::from_mode(0o755));
            }
        }
        if let Some((_, test_out)) = test_target {
            container.download_file("/tmp/built-test-bin", test_out)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(test_out, fs::Permissions::from_mode(0o755));
            }
        }
        Ok(())
    }

    pub fn run_cargo_fast_release(
        subcmd: &str,
        target_dir: Option<&Path>,
        extra_envs: &[(&str, &str)],
        extra_args: &[&str],
    ) -> Result<()> {
        let mut cmd = Command::new("cargo");
        cmd.current_dir(repo_root())
            .env("RUSTC_BOOTSTRAP", "1")
            .arg(subcmd);
        if let Some(dir) = target_dir {
            cmd.arg("--target-dir").arg(dir);
        }
        cmd.args([
            "--config",
            "profile.release.lto=\"off\"",
            "--config",
            "profile.release.codegen-units=16",
        ])
        .args(extra_args);
        for (k, v) in extra_envs {
            cmd.env(k, v);
        }
        let status = cmd
            .status()
            .with_context(|| format!("failed to run cargo {subcmd} {extra_args:?}"))?;
        if !status.success() {
            bail!("cargo {subcmd} {extra_args:?} failed");
        }
        Ok(())
    }

    /// Cross-build `rfor` and the unified `integration` test binary matching the Docker host architecture
    /// (`aarch64-unknown-freebsd` or `x86_64-unknown-freebsd`).
    pub fn ensure_freebsd_binaries(skip_build: bool) -> Result<(String, PathBuf, PathBuf)> {
        let arch = qemu::detect_docker_linux_arch()?;
        let triple = format!("{arch}-unknown-freebsd");
        let root = repo_root();
        let target_dir = root.join("target").join(&triple).join("release");
        let test_cross_root = root.join("target/test-cross");
        let test_deps_dir = test_cross_root.join(&triple).join("release/deps");
        let custom_rfor = std::env::var("RFOR_BIN")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let rfor_bin = custom_rfor
            .clone()
            .unwrap_or_else(|| target_dir.join("rfor"));
        let test_bin = target_dir.join("integration");

        let need_rfor = custom_rfor.is_none() && (!skip_build || !rfor_bin.is_file());
        let need_test = !skip_build || !test_bin.is_file();

        if need_rfor || need_test {
            println!("=== Cross-building FreeBSD ({triple}) rfor and integration ===");
            if host_has_zigbuild() && host_has_rust_src() {
                if need_rfor {
                    run_cargo_fast_release(
                        "zigbuild",
                        None,
                        &[],
                        &[
                            "-Z",
                            "build-std=std,panic_abort",
                            "--target",
                            &triple,
                            "--release",
                            "--bin",
                            "rfor",
                        ],
                    )?;
                }
                if need_test {
                    run_cargo_fast_release(
                        "zigbuild",
                        Some(&test_cross_root),
                        &[],
                        &[
                            "--config",
                            "profile.release.panic=\"unwind\"",
                            "-Z",
                            "build-std=std,panic_unwind",
                            "--target",
                            &triple,
                            "--release",
                            "--test",
                            "integration",
                        ],
                    )?;
                    copy_newest_test_dep(&test_deps_dir, "integration", &test_bin)?;
                }
            } else {
                cross_build_in_docker(
                    &triple,
                    need_test.then_some(("integration", test_bin.as_path())),
                    true,
                    None,
                    need_rfor.then_some(rfor_bin.as_path()),
                )?;
            }
        }
        if !rfor_bin.is_file() || !test_bin.is_file() {
            bail!(
                "FreeBSD binaries missing: {} / {}",
                rfor_bin.display(),
                test_bin.display()
            );
        }
        Ok((arch.to_string(), rfor_bin, test_bin))
    }

    fn ensure_openbsd_sysroot(arch: &str) -> Result<PathBuf> {
        let obsd_arch = if arch == "aarch64" { "arm64" } else { "amd64" };
        let sysroot = match std::env::var("OPENBSD_SYSROOT") {
            Ok(val) if !val.is_empty() => PathBuf::from(val),
            _ => {
                let candidate = cache_root().join(format!("rfor/openbsd-8.0-sysroot-{obsd_arch}"));
                if obsd_arch == "amd64" && !candidate.join("usr/lib/libc.a").is_file() {
                    let legacy_cache = cache_root().join("rfor/openbsd-8.0-sysroot");
                    let legacy_tmp = PathBuf::from("/tmp/openbsd-sysroot-80");
                    if legacy_cache.join("usr/lib/libc.a").is_file() {
                        legacy_cache
                    } else if legacy_tmp.join("usr/lib/libc.a").is_file() {
                        legacy_tmp
                    } else {
                        candidate
                    }
                } else {
                    candidate
                }
            }
        };
        if sysroot.join("usr/lib/libc.a").is_file() {
            return Ok(sysroot);
        }
        if try_extract_ghcr_dir("rfor-openbsd-sysroot:8.0", arch, "/sysroot", &sysroot)?
            && sysroot.join("usr/lib/libc.a").is_file()
        {
            return Ok(sysroot);
        }
        if is_offline_mode() || std::env::var("RFOR_SYSROOT_AUTO").as_deref() == Ok("0") {
            bail!(
                "missing OpenBSD 8.0 ({obsd_arch}) sysroot at {} (unset RFOR_OFFLINE / RFOR_SYSROOT_AUTO=0 to download automatically)",
                sysroot.display()
            );
        }

        println!("=== Provisioning OpenBSD 8.0 {obsd_arch} sysroot (base80.tgz + comp80.tgz) ===");
        let tmp_dir = cache_root().join(format!(
            "rfor/openbsd-8.0-sets-{obsd_arch}-{}",
            unique_suffix()
        ));
        fs::create_dir_all(&tmp_dir)?;
        let cdn = format!("https://cdn.openbsd.org/pub/OpenBSD/8.0/{obsd_arch}");
        let ftp = format!("https://ftp.openbsd.org/pub/OpenBSD/8.0/{obsd_arch}");
        let mirrors = [cdn.as_str(), ftp.as_str()];

        let sha_urls: Vec<String> = mirrors.iter().map(|m| format!("{m}/SHA256")).collect();
        let sha_refs: Vec<&str> = sha_urls.iter().map(String::as_str).collect();
        download_verified_file(&sha_refs, &tmp_dir.join("SHA256"), None)?;
        let sha_manifest = fs::read_to_string(tmp_dir.join("SHA256"))?;

        for file in ["base80.tgz", "comp80.tgz"] {
            let token = format!("({file})");
            let expected = sha_manifest
                .lines()
                .find_map(|line| {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.get(1) == Some(&token.as_str()) {
                        parts.get(3).copied()
                    } else {
                        None
                    }
                })
                .ok_or_else(|| anyhow!("missing SHA256 entry for {file}"))?;

            let urls: Vec<String> = mirrors.iter().map(|m| format!("{m}/{file}")).collect();
            let url_refs: Vec<&str> = urls.iter().map(String::as_str).collect();
            download_verified_file(&url_refs, &tmp_dir.join(file), Some(expected))?;
        }

        let partial_sysroot =
            PathBuf::from(format!("{}.partial.{}", sysroot.display(), unique_suffix()));
        let _ = fs::remove_dir_all(&partial_sysroot);
        fs::create_dir_all(&partial_sysroot)?;
        for file in ["base80.tgz", "comp80.tgz"] {
            if let Err(err) = extract_tar_gz_prefixes(
                &tmp_dir.join(file),
                &partial_sysroot,
                &["usr/include", "usr/lib"],
            ) {
                make_tree_user_writable(&partial_sysroot);
                let _ = fs::remove_dir_all(&partial_sysroot);
                let _ = fs::remove_dir_all(&tmp_dir);
                return Err(err);
            }
        }
        let _ = fs::remove_dir_all(&tmp_dir);
        if let Some(parent) = sysroot.parent() {
            fs::create_dir_all(parent)?;
        }
        make_tree_user_writable(&sysroot);
        let _ = fs::remove_dir_all(&sysroot);
        fs::rename(&partial_sysroot, &sysroot)?;
        Ok(sysroot)
    }

    /// Cross-build `rfor` matching the Docker host architecture (`aarch64-unknown-openbsd` or `x86_64-unknown-openbsd`).
    pub fn ensure_openbsd_rfor_binary(skip_build: bool) -> Result<(String, PathBuf)> {
        let arch = qemu::detect_docker_linux_arch()?;
        let triple = format!("{arch}-unknown-openbsd");
        let root = repo_root();
        let target_dir = root.join("target").join(&triple).join("release");
        let custom_rfor = std::env::var("RFOR_BIN")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let rfor_bin = custom_rfor
            .clone()
            .unwrap_or_else(|| target_dir.join("rfor"));

        if custom_rfor.is_none() && (!skip_build || !rfor_bin.is_file()) {
            let sysroot = ensure_openbsd_sysroot(arch)?;
            println!("=== Cross-building OpenBSD ({triple}) rfor binary ===");
            if host_has_zigbuild() && host_has_rust_src() && has_host_cmd("clang", "--version") {
                let link_dir = cache_root().join(format!("rfor/openbsd-link-{arch}"));
                fs::create_dir_all(&link_dir)?;
                if let Ok(entries) = fs::read_dir(sysroot.join("usr/lib")) {
                    for entry in entries.flatten() {
                        if let Some(name) = entry.file_name().to_str() {
                            if name.starts_with("libexecinfo.so.") {
                                let dst = link_dir.join("libexecinfo.so");
                                let _ = fs::remove_file(&dst);
                                #[cfg(unix)]
                                let _ = std::os::unix::fs::symlink(entry.path(), &dst);
                            }
                        }
                    }
                }
                let snake = triple.replace('-', "_");
                let upper = snake.to_ascii_uppercase();
                let cflags = format!("--target={triple} --sysroot={}", sysroot.display());
                let rustflags = format!("-L native={}", link_dir.display());
                let cc_key = format!("CC_{snake}");
                let cflags_key = format!("CFLAGS_{snake}");
                let rf_key = format!("CARGO_TARGET_{upper}_RUSTFLAGS");
                run_cargo_fast_release(
                    "zigbuild",
                    None,
                    &[
                        (&cc_key, "clang"),
                        (&cflags_key, &cflags),
                        (&rf_key, &rustflags),
                    ],
                    &[
                        "-Z",
                        "build-std=std,panic_abort",
                        "--target",
                        &triple,
                        "--release",
                        "--bin",
                        "rfor",
                    ],
                )?;
            } else {
                cross_build_in_docker(&triple, None, true, Some(&sysroot), Some(&rfor_bin))?;
            }
        }
        if !rfor_bin.is_file() {
            bail!("OpenBSD rfor binary missing: {}", rfor_bin.display());
        }
        stamp_openbsd_nobtcfi(&rfor_bin)?;
        Ok((arch.to_string(), rfor_bin))
    }

    /// Stamp `PT_OPENBSD_NOBTCFI` (`0x65a3dbe8`) into an OpenBSD ELF64 executable so OpenBSD 7.4+ / 8.0
    /// kernels on hardware with ARM64 `FEAT_BTI` (e.g. Apple Silicon under HVF) or x86_64 `IBT` do not
    /// send `SIGILL` to binaries linked by Zig without `-z nobtcfi`.
    fn stamp_openbsd_nobtcfi(elf_path: &Path) -> Result<()> {
        const PT_GNU_STACK: u32 = 0x6474_e551;
        const PT_OPENBSD_NOBTCFI: u32 = 0x65a3_dbe8;

        let gnu_stack_slot = {
            let mut f = File::open(elf_path)
                .with_context(|| format!("failed to open OpenBSD ELF {}", elf_path.display()))?;
            let mut hdr = [0u8; 64];
            f.read_exact(&mut hdr)?;
            if &hdr[0..4] != b"\x7fELF" || hdr[4] != 2 || hdr[5] != 1 {
                bail!("unexpected ELF64 LE header in {}", elf_path.display());
            }
            let e_phoff = u64::from_le_bytes(hdr[32..40].try_into().unwrap());
            let e_phentsize = u16::from_le_bytes(hdr[54..56].try_into().unwrap()) as u64;
            let e_phnum = u16::from_le_bytes(hdr[56..58].try_into().unwrap()) as u64;
            if e_phentsize < 56 {
                bail!("unexpected e_phentsize={e_phentsize} in {}", elf_path.display());
            }

            let mut slot: Option<u64> = None;
            for idx in 0..e_phnum {
                let off = e_phoff + idx * e_phentsize;
                f.seek(SeekFrom::Start(off))?;
                let mut ph = [0u8; 8];
                f.read_exact(&mut ph)?;
                let p_type = u32::from_le_bytes(ph[0..4].try_into().unwrap());
                if p_type == PT_OPENBSD_NOBTCFI {
                    return Ok(());
                }
                if p_type == PT_GNU_STACK && slot.is_none() {
                    slot = Some(off);
                }
            }
            slot
        };

        if let Some(off) = gnu_stack_slot {
            let mut f = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(elf_path)
                .with_context(|| {
                    format!("failed to open OpenBSD ELF {} for writing", elf_path.display())
                })?;
            let mut entry = [0u8; 56];
            entry[0..4].copy_from_slice(&PT_OPENBSD_NOBTCFI.to_le_bytes());
            f.seek(SeekFrom::Start(off))?;
            f.write_all(&entry)?;
            f.flush()?;
        }
        Ok(())
    }

    /// Build host `release` `rfor` and return `(rfor_bin, current_test_exe)`.
    #[cfg(target_os = "macos")]
    pub fn ensure_host_release_binaries(skip_build: bool) -> Result<(PathBuf, PathBuf)> {
        let root = repo_root();
        let rfor_bin = std::env::var("RFOR_BIN")
            .map(PathBuf::from)
            .unwrap_or_else(|_| root.join("target/release/rfor"));
        let self_test_bin =
            std::env::current_exe().context("failed to resolve current test binary")?;

        if !skip_build || !rfor_bin.is_file() {
            println!("=== Building host release rfor ===");
            let status = Command::new("cargo")
                .current_dir(&root)
                .args(["build", "--release", "--bin", "rfor"])
                .status()
                .context("failed to build host release rfor")?;
            if !status.success() {
                bail!("cargo build --release --bin rfor failed");
            }
        }
        Ok((rfor_bin, self_test_bin))
    }

    /// Patch `/etc/boot.conf` inside an OpenBSD ISO9660 image in place without moving the boot image.
    pub fn patch_openbsd_iso_boot_conf(src: &Path, dst: &Path) -> Result<()> {
        const SECTOR: u64 = 2048;
        const NEW_CONF: &[u8] = b"set image /8.0/amd64/bsd.rd\nset tty com0\n";

        fs::copy(src, dst)?;
        let mut image = fs::OpenOptions::new().read(true).write(true).open(dst)?;

        image.seek(SeekFrom::Start(16 * SECTOR))?;
        let mut pvd = [0u8; SECTOR as usize];
        image.read_exact(&mut pvd)?;
        if pvd[0] != 1 || &pvd[1..6] != b"CD001" {
            bail!("not an ISO9660 image: {}", dst.display());
        }

        let root = &pvd[156..190];
        let root_extent = u32::from_le_bytes([root[2], root[3], root[4], root[5]]) as u64;
        let root_size = u32::from_le_bytes([root[10], root[11], root[12], root[13]]) as usize;

        let read_dir_entries = |img: &mut File,
                                extent: u64,
                                size: usize|
         -> Result<Vec<(usize, u32, u32, Vec<u8>)>> {
            img.seek(SeekFrom::Start(extent * SECTOR))?;
            let mut data = vec![0u8; size];
            img.read_exact(&mut data)?;
            let mut out = Vec::new();
            let mut offset = 0usize;
            while offset < data.len() {
                let len = data[offset] as usize;
                if len == 0 {
                    offset = ((offset / (SECTOR as usize)) + 1) * (SECTOR as usize);
                    continue;
                }
                let ext = u32::from_le_bytes([
                    data[offset + 2],
                    data[offset + 3],
                    data[offset + 4],
                    data[offset + 5],
                ]);
                let sz = u32::from_le_bytes([
                    data[offset + 10],
                    data[offset + 11],
                    data[offset + 12],
                    data[offset + 13],
                ]);
                let name_len = data[offset + 32] as usize;
                let name = data[offset + 33..offset + 33 + name_len].to_vec();
                if name != [0] && name != [1] {
                    out.push((offset, ext, sz, name));
                }
                offset += len;
            }
            Ok(out)
        };

        let root_entries = read_dir_entries(&mut image, root_extent, root_size)?;
        let (_, etc_ext, etc_size, _) = root_entries
            .into_iter()
            .find(|(_, _, _, name)| name == b"ETC" || name == b"etc")
            .ok_or_else(|| anyhow!("ETC directory not found in ISO9660 image"))?;

        let etc_entries = read_dir_entries(&mut image, etc_ext as u64, etc_size as usize)?;
        let (rec_off, boot_ext, _) = etc_entries
            .into_iter()
            .find(|(_, _, _, name)| {
                name == b"BOOT.CONF;1" || name == b"BOOT.CONF" || name == b"boot.conf"
            })
            .map(|(o, e, s, _)| (o, e, s))
            .ok_or_else(|| anyhow!("etc/boot.conf not found in ISO9660 image"))?;

        image.seek(SeekFrom::Start((boot_ext as u64) * SECTOR))?;
        let mut sector_buf = [0u8; SECTOR as usize];
        sector_buf[..NEW_CONF.len()].copy_from_slice(NEW_CONF);
        image.write_all(&sector_buf)?;

        let new_len = NEW_CONF.len() as u32;
        let size_pos = (etc_ext as u64) * SECTOR + (rec_off as u64) + 10;
        image.seek(SeekFrom::Start(size_pos))?;
        image.write_all(&new_len.to_le_bytes())?;
        image.write_all(&new_len.to_be_bytes())?;
        image.flush()?;
        Ok(())
    }
}

#[cfg(all(any(target_os = "macos", target_os = "linux"), not(target_env = "musl")))]
pub use docker::{ensure_docker_available, try_extract_ghcr_file, TestContainer};
#[cfg(all(any(target_os = "macos", target_os = "linux"), not(target_env = "musl")))]
pub use host_support::*;
#[cfg(all(any(target_os = "macos", target_os = "linux"), not(target_env = "musl")))]
pub use ssh::ensure_ed25519_key;
#[cfg(target_os = "macos")]
pub use ssh::{host_scp_to, host_ssh, host_ssh_inherit, host_ssh_ok, wait_host_ssh};
