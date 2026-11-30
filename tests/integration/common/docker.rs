use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Once};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use bollard::container::{
    Config, CreateContainerOptions, DownloadFromContainerOptions, LogOutput,
    RemoveContainerOptions,
};
use bollard::exec::{CreateExecOptions, StartExecOptions, StartExecResults};
use bollard::image::{BuildImageOptions, CreateImageOptions, TagImageOptions};
use bollard::Docker;
use bytes::Bytes;
use futures::StreamExt;
use testcontainers::core::{AccessMode, IntoContainerPort, Mount};
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, GenericImage, ImageExt};
use tokio::io::AsyncWriteExt;

use super::{block_on_host, ghcr_disabled, ghcr_prefix, host_rt, unique_suffix};

static DOCKER_ENV_ONCE: Once = Once::new();

fn is_supported_docker_host_uri(host: &str) -> bool {
    host.starts_with("unix://")
        || host.starts_with("tcp://")
        || host.starts_with("http://")
        || host.starts_with("https://")
}

/// Ensure `DOCKER_HOST` is populated from `DOCKER_CONTEXT` / `~/.docker/config.json`
/// (`currentContext` -> `~/.docker/contexts/meta/*/meta.json`, e.g. Colima/OrbStack/Docker Desktop)
/// before falling back to `/var/run/docker.sock`.
///
/// Must be called from `host_rt()` initialization BEFORE spawning the multi-threaded Tokio worker
/// pool so `std::env::set_var` runs before background runtime threads are spawned.
pub fn ensure_docker_host_env() {
    DOCKER_ENV_ONCE.call_once(|| {
        if std::env::var_os("DOCKER_HOST").is_some() {
            return;
        }

        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            if let Some(host_uri) = resolve_docker_context_host(&home) {
                std::env::set_var("DOCKER_HOST", host_uri);
                return;
            }
            if Path::new("/var/run/docker.sock").exists() {
                return;
            }
            for rel in [
                ".colima/default/docker.sock",
                ".orbstack/run/docker.sock",
                ".docker/run/docker.sock",
                ".docker/desktop/docker.sock",
                ".rd/docker.sock",
            ] {
                let sock = home.join(rel);
                if sock.exists() {
                    std::env::set_var("DOCKER_HOST", format!("unix://{}", sock.display()));
                    return;
                }
            }
        }
    });
}

fn resolve_docker_context_host(home: &Path) -> Option<String> {
    let ctx_name = std::env::var("DOCKER_CONTEXT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            let cfg_bytes = fs::read(home.join(".docker/config.json")).ok()?;
            let cfg: serde_json::Value = serde_json::from_slice(&cfg_bytes).ok()?;
            cfg.get("currentContext")?.as_str().map(str::to_string)
        })?;
    if ctx_name.is_empty() || ctx_name == "default" {
        return None;
    }

    let meta_root = home.join(".docker/contexts/meta");
    for entry in fs::read_dir(meta_root).ok()?.flatten() {
        let meta_path = entry.path().join("meta.json");
        let Ok(bytes) = fs::read(&meta_path) else {
            continue;
        };
        let Ok(meta) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            continue;
        };
        if meta.get("Name").and_then(|v| v.as_str()) != Some(ctx_name.as_str()) {
            continue;
        }
        let Some(host) = meta
            .pointer("/Endpoints/docker/Host")
            .and_then(|v| v.as_str())
        else {
            continue;
        };
        if !is_supported_docker_host_uri(host) {
            continue;
        }
        if let Some(sock_path) = host.strip_prefix("unix://") {
            if !Path::new(sock_path).exists() {
                continue;
            }
        }
        return Some(host.to_string());
    }
    None
}

pub async fn docker_client() -> Result<Docker> {
    testcontainers::core::client::docker_client_instance()
        .await
        .context("failed to initialize Docker client via testcontainers")
}

pub fn ensure_docker_available() -> Result<()> {
    ensure_docker_host_env();
    block_on_host(async {
        let docker = docker_client().await?;
        docker
            .ping()
            .await
            .context("Docker is not available or daemon is not running")?;
        Ok(())
    })
}

/// Detect the Linux architecture inside the Docker daemon (`aarch64` or `x86_64`).
pub fn detect_docker_linux_arch() -> Result<&'static str> {
    block_on_host(async {
        let info = docker_client()
            .await?
            .info()
            .await
            .context("failed to query Docker daemon info")?;
        match info.architecture.as_deref().unwrap_or_default().trim() {
            "aarch64" | "arm64" => Ok("aarch64"),
            "x86_64" | "amd64" => Ok("x86_64"),
            other => bail!("unsupported Docker host architecture: {other}"),
        }
    })
}

pub fn docker_image_exists_locally(tag: &str) -> bool {
    block_on_host(async {
        let Ok(docker) = docker_client().await else {
            return false;
        };
        docker.inspect_image(tag).await.is_ok()
    })
}

pub fn docker_image_id(tag: &str) -> Result<String> {
    block_on_host(async {
        let inspect = docker_client()
            .await?
            .inspect_image(tag)
            .await
            .with_context(|| format!("failed to inspect Docker image {tag}"))?;
        Ok(inspect.id.unwrap_or_default())
    })
}

fn split_repo_tag(image: &str) -> (&str, &str) {
    if let Some((repo, _digest)) = image.split_once('@') {
        return (repo, "latest");
    }
    match image.rsplit_once(':') {
        Some((repo, tag)) if !tag.contains('/') => (repo, tag),
        _ => (image, "latest"),
    }
}

async fn pull_image_async(docker: &Docker, remote: &str, platform: Option<&str>) -> bool {
    let opts = CreateImageOptions {
        from_image: remote,
        platform: platform.unwrap_or(""),
        ..Default::default()
    };
    let mut stream = docker.create_image(Some(opts), None, None);
    while let Some(item) = stream.next().await {
        if item.is_err() {
            return false;
        }
    }
    true
}

/// Attempt to pull `<ghcr_prefix>/<repo_and_tag>` and tag it as `local_tag` via `bollard`.
pub fn try_pull_ghcr_image(repo_and_tag: &str, local_tag: &str) -> bool {
    if ghcr_disabled() {
        return false;
    }
    let remote = format!("{}/{repo_and_tag}", ghcr_prefix());
    println!("=== Checking prebuilt GHCR image {remote} ===");
    block_on_host(async {
        let Ok(docker) = docker_client().await else {
            return false;
        };
        if !pull_image_async(&docker, &remote, None).await {
            println!(
                "NOTE: {remote} not available; falling back to local build from official sources"
            );
            return false;
        }
        if remote != local_tag {
            let (repo, tag) = split_repo_tag(local_tag);
            let tag_opts = TagImageOptions { repo, tag };
            if docker.tag_image(&remote, Some(tag_opts)).await.is_err() {
                return false;
            }
        }
        true
    })
}

/// Build `context_dir` with `bollard` (`Dockerfile` at root of `context_dir`), optionally targeting `stage`.
pub fn docker_build_target(tag: &str, context_dir: &Path, target: Option<&str>) -> Result<()> {
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        builder.append_dir_all(".", context_dir).with_context(|| {
            format!(
                "failed to archive Docker build context {}",
                context_dir.display()
            )
        })?;
        builder.finish()?;
    }

    block_on_host(async {
        let docker = docker_client().await?;
        let opts = BuildImageOptions {
            dockerfile: "Dockerfile",
            t: tag,
            target: target.unwrap_or(""),
            rm: true,
            forcerm: true,
            ..Default::default()
        };
        let mut stream = docker.build_image(opts, None, Some(Bytes::from(tar_bytes)));
        while let Some(item) = stream.next().await {
            let info = item.with_context(|| format!("Docker build failed for {tag}"))?;
            if let Some(s) = info.stream {
                print!("{s}");
                let _ = io::stdout().flush();
            }
            if let Some(err) = info.error {
                bail!("Docker build {tag} error: {err}");
            }
        }
        Ok(())
    })
}

fn docker_oci_platform(arch: &str) -> &'static str {
    if arch == "aarch64" {
        "linux/arm64"
    } else {
        "linux/amd64"
    }
}

struct StreamReader {
    rx: mpsc::Receiver<io::Result<Bytes>>,
    cur: Bytes,
    pos: usize,
}

impl Read for StreamReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.cur.len() {
            match self.rx.recv() {
                Ok(Ok(chunk)) => {
                    self.cur = chunk;
                    self.pos = 0;
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(0),
            }
        }
        let n = buf.len().min(self.cur.len() - self.pos);
        buf[..n].copy_from_slice(&self.cur[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[cfg(unix)]
pub(crate) fn make_tree_user_writable(root: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(meta) = fs::symlink_metadata(root) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_dir() {
        let mode = meta.permissions().mode();
        if mode & 0o700 != 0o700 {
            let _ = fs::set_permissions(root, fs::Permissions::from_mode(mode | 0o700));
        }
        if let Ok(entries) = fs::read_dir(root) {
            for entry in entries.flatten() {
                make_tree_user_writable(&entry.path());
            }
        }
    }
}

#[cfg(not(unix))]
pub(crate) fn make_tree_user_writable(_root: &Path) {}

fn extract_from_container_id(
    cid: String,
    label: &str,
    src_in_container: &str,
    dst: &Path,
    is_dir: bool,
) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let partial = PathBuf::from(format!(
        "{}.extract.partial.{}",
        dst.display(),
        unique_suffix()
    ));
    let _ = fs::remove_dir_all(&partial);
    let _ = fs::remove_file(&partial);
    if is_dir {
        fs::create_dir_all(&partial)?;
    }

    let (tx, rx) = mpsc::sync_channel::<io::Result<Bytes>>(8);
    let src_owned = src_in_container.to_string();
    host_rt().spawn(async move {
        struct StreamGuard {
            tx: mpsc::SyncSender<io::Result<Bytes>>,
            finished: bool,
        }
        impl Drop for StreamGuard {
            fn drop(&mut self) {
                if !self.finished {
                    let _ = self.tx.send(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "container archive download task terminated abnormally",
                    )));
                }
            }
        }
        let mut guard = StreamGuard {
            tx,
            finished: false,
        };
        let docker = match docker_client().await {
            Ok(d) => d,
            Err(e) => {
                let _ = guard.tx.send(Err(io::Error::other(e.to_string())));
                guard.finished = true;
                return;
            }
        };
        let mut stream = docker.download_from_container(
            &cid,
            Some(DownloadFromContainerOptions {
                path: src_owned.as_str(),
            }),
        );
        while let Some(chunk) = stream.next().await {
            let mapped = chunk.map_err(|e| io::Error::other(e.to_string()));
            let is_err = mapped.is_err();
            if guard.tx.send(mapped).is_err() || is_err {
                guard.finished = true;
                return;
            }
        }
        guard.finished = true;
    });

    let reader = StreamReader {
        rx,
        cur: Bytes::new(),
        pos: 0,
    };
    let mut archive = tar::Archive::new(reader);

    let unpack_res = (|| -> Result<()> {
        if is_dir {
            // `Archive::unpack` properly resolves hard links inside `partial`, validates paths
            // against traversal, and defers directory permission restoration until children exist.
            archive.unpack(&partial)?;
            make_tree_user_writable(&partial);
        } else {
            let mut wrote = false;
            for entry in archive.entries()? {
                let mut entry = entry?;
                if entry.header().entry_type().is_file() {
                    let expected = entry.size();
                    let mut out = fs::File::create(&partial)?;
                    let copied = io::copy(&mut entry, &mut out)?;
                    out.flush()?;
                    if copied != expected {
                        bail!(
                            "truncated tar stream for {label}:{src_in_container}: expected {expected} bytes, got {copied}"
                        );
                    }
                    wrote = true;
                    break;
                }
            }
            if !wrote {
                bail!("no regular file found in archive {label}:{src_in_container}");
            }
        }
        Ok(())
    })();

    if let Err(err) = unpack_res {
        make_tree_user_writable(&partial);
        let _ = fs::remove_dir_all(&partial);
        let _ = fs::remove_file(&partial);
        return Err(err);
    }

    if is_dir {
        let top_name = Path::new(src_in_container.trim_end_matches('/'))
            .file_name()
            .ok_or_else(|| anyhow!("invalid container directory {src_in_container}"))?;
        let extracted_root = partial.join(top_name);
        let src_to_move = if extracted_root.is_dir() {
            extracted_root
        } else {
            partial.clone()
        };
        make_tree_user_writable(dst);
        let _ = fs::remove_dir_all(dst);
        fs::rename(&src_to_move, dst)?;
        let _ = fs::remove_dir_all(&partial);
    } else {
        fs::rename(&partial, dst)?;
    }
    Ok(())
}

/// Extract a single file or directory from an image (`src_in_image`) to `dst` using `bollard`'s
/// container archive stream + `tar::Archive`.
pub fn extract_from_image(
    image: &str,
    platform: Option<&str>,
    src_in_image: &str,
    dst: &Path,
    is_dir: bool,
) -> Result<()> {
    let cname = format!("rfor-extract-{}", unique_suffix());
    let cid = block_on_host(async {
        let docker = docker_client().await?;
        let create_opts = CreateContainerOptions {
            name: cname.as_str(),
            platform,
        };
        let cfg = Config {
            image: Some(image),
            cmd: Some(vec!["/nope"]),
            ..Default::default()
        };
        let created = docker
            .create_container(Some(create_opts), cfg)
            .await
            .with_context(|| format!("failed to create temporary container from {image}"))?;
        Ok::<String, anyhow::Error>(created.id)
    })?;

    struct TempContainerGuard(String);
    impl Drop for TempContainerGuard {
        fn drop(&mut self) {
            let id = self.0.clone();
            let (tx, rx) = mpsc::sync_channel(1);
            host_rt().spawn(async move {
                if let Ok(docker) = docker_client().await {
                    let _ = docker
                        .remove_container(
                            &id,
                            Some(RemoveContainerOptions {
                                force: true,
                                v: true,
                                ..Default::default()
                            }),
                        )
                        .await;
                }
                let _ = tx.send(());
            });
            let _ = rx.recv_timeout(Duration::from_secs(30));
        }
    }
    let _guard = TempContainerGuard(cid.clone());

    extract_from_container_id(cid, image, src_in_image, dst, is_dir)
}

fn try_extract_ghcr_artifact(
    repo_and_tag: &str,
    arch: &str,
    src_in_image: &str,
    dst: &Path,
    is_dir: bool,
) -> Result<bool> {
    if ghcr_disabled() {
        return Ok(false);
    }
    let platform = docker_oci_platform(arch);
    let remote = format!("{}/{repo_and_tag}", ghcr_prefix());
    println!("=== Checking prebuilt GHCR artifact {remote} ({platform}) ===");
    let pulled = block_on_host(async {
        let Ok(docker) = docker_client().await else {
            return false;
        };
        pull_image_async(&docker, &remote, Some(platform)).await
    });
    if !pulled {
        println!("NOTE: {remote} ({platform}) not available; falling back to official sources");
        return Ok(false);
    }
    if let Err(err) = extract_from_image(&remote, Some(platform), src_in_image, dst, is_dir) {
        eprintln!("NOTE: failed to extract {remote}:{src_in_image}, falling back to official sources: {err:#}");
        return Ok(false);
    }
    println!("PASS: extracted prebuilt {} from {remote}", dst.display());
    Ok(true)
}

pub fn try_extract_ghcr_file(
    repo_and_tag: &str,
    arch: &str,
    path_in_image: &str,
    dst: &Path,
) -> Result<bool> {
    try_extract_ghcr_artifact(repo_and_tag, arch, path_in_image, dst, false)
}

pub fn try_extract_ghcr_dir(
    repo_and_tag: &str,
    arch: &str,
    dir_in_image: &str,
    dst_dir: &Path,
) -> Result<bool> {
    try_extract_ghcr_artifact(repo_and_tag, arch, dir_in_image, dst_dir, true)
}

#[derive(Debug)]
pub struct ExecOutput {
    pub exit_code: i64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl ExecOutput {
    pub fn success(&self) -> bool {
        self.exit_code == 0
    }
}

pub struct InteractiveExec {
    exec_id: String,
    stdin_tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    pub stdout_rx: mpsc::Receiver<Vec<u8>>,
}

impl InteractiveExec {
    pub fn write_all(&self, data: &[u8]) -> Result<()> {
        self.stdin_tx
            .send(data.to_vec())
            .map_err(|_| anyhow!("interactive container exec stdin closed"))
    }

    pub fn is_running(&self) -> Result<bool> {
        let exec_id = self.exec_id.clone();
        block_on_host(async move {
            let inspect = docker_client()
                .await?
                .inspect_exec(&exec_id)
                .await
                .context("failed to inspect interactive container exec")?;
            Ok(inspect.running.unwrap_or(false))
        })
    }
}

/// Disposable `testcontainers` container running `sleep infinity` that automatically cleans up on drop.
pub struct TestContainer {
    id: String,
    inner: Option<ContainerAsync<GenericImage>>,
}

impl TestContainer {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        image: &str,
        mounts: &[(PathBuf, String, bool)],
        volume_mounts: &[(&str, &str)],
        copy_files: &[(&str, Vec<u8>)],
        envs: &[(&str, &str)],
        exposed_tcp_ports: &[u16],
        privileged: bool,
        working_dir: Option<&str>,
    ) -> Result<Self> {
        ensure_docker_host_env();
        let (name, tag) = split_repo_tag(image);
        let mut generic = GenericImage::new(name, tag).with_entrypoint("sleep");
        for &port in exposed_tcp_ports {
            generic = generic.with_exposed_port(port.tcp());
        }

        let mut req = generic.with_cmd(["infinity"]).with_privileged(privileged);
        for (src, dst, ro) in mounts {
            let mut m = Mount::bind_mount(src.to_string_lossy().into_owned(), dst.clone());
            if *ro {
                m = m.with_access_mode(AccessMode::ReadOnly);
            }
            req = req.with_mount(m);
        }
        for &(vol, dst) in volume_mounts {
            req = req.with_mount(Mount::volume_mount(vol, dst));
        }
        for (dst, bytes) in copy_files {
            req = req.with_copy_to(*dst, bytes.clone());
        }
        for &(k, v) in envs {
            req = req.with_env_var(k, v);
        }
        if let Some(wd) = working_dir {
            req = req.with_working_dir(wd);
        }

        let container = block_on_host(req.start())
            .with_context(|| format!("testcontainers failed to start {image}"))?;
        let id = container.id().to_string();
        Ok(Self {
            id,
            inner: Some(container),
        })
    }

    /// Return an IPv4-compatible host string matching `host_port()` (`get_host_port_ipv4`),
    /// mapping `localhost` -> `127.0.0.1` so dual-stack resolvers and QEMU `-netdev socket`
    /// never connect to `::1` for an IPv4-only published port.
    pub fn host_ip(&self) -> Result<String> {
        let c = self
            .inner
            .as_ref()
            .ok_or_else(|| anyhow!("container already dropped"))?;
        block_on_host(async {
            let host = c.get_host().await?;
            Ok(match host {
                url::Host::Domain(d) if d.eq_ignore_ascii_case("localhost") => {
                    "127.0.0.1".to_string()
                }
                url::Host::Ipv4(ip) => ip.to_string(),
                url::Host::Domain(d) => d,
                url::Host::Ipv6(ip) => ip.to_string(),
            })
        })
    }

    pub fn host_port(&self, internal_tcp_port: u16) -> Result<u16> {
        let c = self
            .inner
            .as_ref()
            .ok_or_else(|| anyhow!("container already dropped"))?;
        block_on_host(async {
            c.get_host_port_ipv4(internal_tcp_port)
                .await
                .with_context(|| {
                    format!(
                        "failed to resolve host port for container {}:{}",
                        self.id, internal_tcp_port
                    )
                })
        })
    }

    pub fn download_file(&self, container_path: &str, host_dst: &Path) -> Result<()> {
        extract_from_container_id(
            self.id.clone(),
            &self.id[..self.id.len().min(12)],
            container_path,
            host_dst,
            false,
        )
    }

    pub fn exec(&self, args: &[&str]) -> Result<ExecOutput> {
        self.exec_inner(&[], args, false)
    }

    pub fn exec_ok(&self, args: &[&str]) -> Result<String> {
        let out = self.exec(args)?;
        if !out.success() {
            bail!(
                "container exec {} '{}' failed (exit {}):\nstdout: {}\nstderr: {}",
                &self.id[..self.id.len().min(12)],
                args.join(" "),
                out.exit_code,
                String::from_utf8_lossy(&out.stdout).trim(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    pub fn exec_status_inherit(&self, envs: &[(&str, &str)], args: &[&str]) -> Result<bool> {
        Ok(self.exec_inner(envs, args, true)?.success())
    }

    pub fn exec_detached(&self, args: &[&str]) -> Result<()> {
        block_on_host(async {
            let docker = docker_client().await?;
            let exec = docker
                .create_exec(
                    &self.id,
                    CreateExecOptions {
                        attach_stdout: Some(false),
                        attach_stderr: Some(false),
                        cmd: Some(args.iter().map(|s| (*s).to_string()).collect()),
                        ..Default::default()
                    },
                )
                .await
                .with_context(|| format!("failed to create detached exec {:?}", args))?;
            docker
                .start_exec(
                    &exec.id,
                    Some(StartExecOptions {
                        detach: true,
                        ..Default::default()
                    }),
                )
                .await
                .with_context(|| format!("failed to start detached exec {:?}", args))?;
            Ok(())
        })
    }

    pub fn spawn_exec_interactive(&self, args: &[&str]) -> Result<InteractiveExec> {
        block_on_host(async {
            let docker = docker_client().await?;
            let exec = docker
                .create_exec(
                    &self.id,
                    CreateExecOptions {
                        attach_stdin: Some(true),
                        attach_stdout: Some(true),
                        attach_stderr: Some(true),
                        cmd: Some(args.iter().map(|s| (*s).to_string()).collect()),
                        ..Default::default()
                    },
                )
                .await
                .with_context(|| format!("failed to create interactive exec {:?}", args))?;

            let StartExecResults::Attached {
                mut output,
                mut input,
            } = docker.start_exec(&exec.id, None).await?
            else {
                bail!("unexpected detached result for interactive exec");
            };

            let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>();
            host_rt().spawn(async move {
                while let Some(Ok(msg)) = output.next().await {
                    let bytes = match msg {
                        LogOutput::StdOut { message }
                        | LogOutput::StdErr { message }
                        | LogOutput::Console { message } => message.to_vec(),
                        LogOutput::StdIn { .. } => continue,
                    };
                    if out_tx.send(bytes).is_err() {
                        break;
                    }
                }
            });

            let (in_tx, mut in_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
            host_rt().spawn(async move {
                while let Some(chunk) = in_rx.recv().await {
                    if input.write_all(&chunk).await.is_err() || input.flush().await.is_err() {
                        break;
                    }
                }
            });

            Ok(InteractiveExec {
                exec_id: exec.id,
                stdin_tx: in_tx,
                stdout_rx: out_rx,
            })
        })
    }

    fn exec_inner(
        &self,
        envs: &[(&str, &str)],
        args: &[&str],
        inherit: bool,
    ) -> Result<ExecOutput> {
        block_on_host(async {
            let docker = docker_client().await?;
            let env_vec: Option<Vec<String>> = (!envs.is_empty())
                .then(|| envs.iter().map(|(k, v)| format!("{k}={v}")).collect());
            let exec = docker
                .create_exec(
                    &self.id,
                    CreateExecOptions {
                        attach_stdout: Some(true),
                        attach_stderr: Some(true),
                        env: env_vec,
                        cmd: Some(args.iter().map(|s| (*s).to_string()).collect()),
                        ..Default::default()
                    },
                )
                .await
                .with_context(|| format!("failed to create container exec {:?}", args))?;

            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            if let StartExecResults::Attached { mut output, .. } =
                docker.start_exec(&exec.id, None).await?
            {
                while let Some(item) = output.next().await {
                    let msg = item.with_context(|| format!("exec stream error for {:?}", args))?;
                    match msg {
                        LogOutput::StdOut { message } | LogOutput::Console { message } => {
                            if inherit {
                                let _ = io::stdout().write_all(&message);
                                let _ = io::stdout().flush();
                            } else {
                                stdout.extend_from_slice(&message);
                            }
                        }
                        LogOutput::StdErr { message } => {
                            if inherit {
                                let _ = io::stderr().write_all(&message);
                                let _ = io::stderr().flush();
                            } else {
                                stderr.extend_from_slice(&message);
                            }
                        }
                        LogOutput::StdIn { .. } => {}
                    }
                }
            }

            let exit_code = loop {
                let inspect = docker.inspect_exec(&exec.id).await?;
                if !inspect.running.unwrap_or(false) {
                    break inspect.exit_code.unwrap_or(-1);
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            };

            Ok(ExecOutput {
                exit_code,
                stdout,
                stderr,
            })
        })
    }
}

impl Drop for TestContainer {
    fn drop(&mut self) {
        if let Some(container) = self.inner.take() {
            let (tx, rx) = mpsc::sync_channel(1);
            host_rt().spawn(async move {
                let _ = container.rm().await;
                let _ = tx.send(());
            });
            let _ = rx.recv_timeout(Duration::from_secs(30));
        }
    }
}
