use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use russh::client::{self, KeyboardInteractiveAuthResponse};
use russh::keys::{load_secret_key, PrivateKeyWithHashAlg};
use russh::{ChannelMsg, Disconnect};
use tokio::io::AsyncWriteExt;

use super::{block_on_host, unique_suffix};

struct AcceptAllHostKeys;

impl client::Handler for AcceptAllHostKeys {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKey,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

fn ssh_client_config() -> Arc<client::Config> {
    Arc::new(client::Config {
        inactivity_timeout: Some(Duration::from_secs(120)),
        keepalive_interval: Some(Duration::from_secs(15)),
        keepalive_max: 6,
        ..Default::default()
    })
}

#[derive(Debug)]
pub struct SshOutput {
    pub exit_status: u32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl SshOutput {
    pub fn success(&self) -> bool {
        self.exit_status == 0
    }
}

#[derive(Clone, Debug)]
pub struct SshEndpoint {
    pub user: String,
    pub host: String,
    pub port: u16,
    pub key: PathBuf,
}

impl SshEndpoint {
    pub fn new(user: impl Into<String>, host: impl Into<String>, port: u16, key: PathBuf) -> Self {
        Self {
            user: user.into(),
            host: host.into(),
            port,
            key,
        }
    }

    pub fn from_target(target: &str, port: u16, key: &Path) -> Self {
        let (user, host) = target.split_once('@').unwrap_or(("root", target));
        Self::new(user, host, port, key.to_path_buf())
    }

    pub fn exec(&self, remote_cmd: &str) -> Result<SshOutput> {
        block_on_host(self.exec_async(remote_cmd, false))
    }

    pub fn exec_ok(&self, remote_cmd: &str) -> Result<String> {
        let out = self.exec(remote_cmd)?;
        if !out.success() {
            bail!(
                "ssh {}@{}:{} '{}' failed (exit {}):\nstdout: {}\nstderr: {}",
                self.user,
                self.host,
                self.port,
                remote_cmd,
                out.exit_status,
                String::from_utf8_lossy(&out.stdout).trim(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    pub fn exec_inherit(&self, remote_cmd: &str) -> Result<bool> {
        Ok(block_on_host(self.exec_async(remote_cmd, true))?.success())
    }

    pub fn upload_file(&self, src: &Path, dst: &str, mode: u32) -> Result<()> {
        block_on_host(self.upload_file_async(src, dst, mode))
    }

    pub fn wait_ready(&self, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Ok(out) = self.exec("true") {
                if out.success() {
                    return Ok(());
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        bail!(
            "timed out waiting for SSH at {}@{}:{}",
            self.user,
            self.host,
            self.port
        )
    }

    async fn connect(&self) -> Result<client::Handle<AcceptAllHostKeys>> {
        let key_pair = load_secret_key(&self.key, None)
            .with_context(|| format!("failed to load SSH key {}", self.key.display()))?;
        let config = ssh_client_config();
        let addr = (self.host.as_str(), self.port);
        let mut session = tokio::time::timeout(
            Duration::from_secs(15),
            client::connect(config, addr, AcceptAllHostKeys),
        )
        .await
        .with_context(|| format!("SSH connect timed out to {}:{}", self.host, self.port))?
        .with_context(|| format!("SSH connect failed to {}:{}", self.host, self.port))?;

        let rsa_hash = session.best_supported_rsa_hash().await?.flatten();
        let auth = session
            .authenticate_publickey(
                &self.user,
                PrivateKeyWithHashAlg::new(Arc::new(key_pair), rsa_hash),
            )
            .await
            .with_context(|| {
                format!(
                    "SSH publickey auth error for {}@{}:{}",
                    self.user, self.host, self.port
                )
            })?;
        if !auth.success() {
            bail!(
                "SSH publickey authentication rejected for {}@{}:{}",
                self.user,
                self.host,
                self.port
            );
        }
        Ok(session)
    }

    async fn exec_async(&self, remote_cmd: &str, inherit: bool) -> Result<SshOutput> {
        let session = self.connect().await?;
        let mut ch = session.channel_open_session().await?;
        ch.exec(true, remote_cmd).await?;
        let out = collect_channel_output(&mut ch, inherit).await;
        let _ = session
            .disconnect(Disconnect::ByApplication, "", "en")
            .await;
        Ok(out)
    }

    async fn upload_file_async(&self, src: &Path, dst: &str, mode: u32) -> Result<()> {
        let session = self.connect().await?;
        let mut ch = session.channel_open_session().await?;
        let escaped = dst.replace('\'', "'\\''");
        let cmd = format!("cat > '{escaped}' && chmod {mode:o} '{escaped}'");
        ch.exec(true, cmd).await?;

        let mut writer = ch.make_writer();
        let send_fut = async move {
            let mut f = tokio::fs::File::open(src)
                .await
                .with_context(|| format!("failed to open local file {}", src.display()))?;
            tokio::io::copy(&mut f, &mut writer).await?;
            writer.shutdown().await?;
            Ok::<(), anyhow::Error>(())
        };
        let recv_fut = collect_channel_output(&mut ch, false);
        tokio::pin!(send_fut);
        tokio::pin!(recv_fut);

        // Race send vs channel close so a remote failure mid-upload on a file larger than
        // russh's 2 MiB window drops send_fut immediately instead of parking on window_size.
        let (send_res, out) = tokio::time::timeout(Duration::from_secs(120), async {
            tokio::select! {
                sres = &mut send_fut => {
                    let out = recv_fut.await;
                    (sres, out)
                }
                out = &mut recv_fut => {
                    (Ok(()), out)
                }
            }
        })
        .await
        .with_context(|| {
            format!(
                "SSH upload timed out for {} -> {}@{}:{}:{dst}",
                src.display(),
                self.user,
                self.host,
                self.port
            )
        })?;

        let _ = session
            .disconnect(Disconnect::ByApplication, "", "en")
            .await;
        send_res.with_context(|| {
            format!(
                "failed streaming {} to {}@{}:{}:{dst}",
                src.display(),
                self.user,
                self.host,
                self.port
            )
        })?;
        if !out.success() {
            bail!(
                "SSH upload {} -> {}@{}:{}:{dst} failed (exit {}): {}",
                src.display(),
                self.user,
                self.host,
                self.port,
                out.exit_status,
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }
}

async fn collect_channel_output(
    ch: &mut russh::Channel<client::Msg>,
    inherit: bool,
) -> SshOutput {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_status = None;

    while let Some(msg) = ch.wait().await {
        match msg {
            ChannelMsg::Data { data } => {
                if inherit {
                    let _ = std::io::stdout().write_all(&data);
                    let _ = std::io::stdout().flush();
                } else {
                    stdout.extend_from_slice(&data);
                }
            }
            ChannelMsg::ExtendedData { data, ext: 1 } => {
                if inherit {
                    let _ = std::io::stderr().write_all(&data);
                    let _ = std::io::stderr().flush();
                } else {
                    stderr.extend_from_slice(&data);
                }
            }
            ChannelMsg::ExitStatus { exit_status: code } => {
                exit_status = Some(code);
            }
            ChannelMsg::ExitSignal { .. } => {
                exit_status.get_or_insert(128);
            }
            ChannelMsg::Failure => {
                exit_status.get_or_insert(255);
                break;
            }
            _ => {}
        }
    }

    SshOutput {
        exit_status: exit_status.unwrap_or(255),
        stdout,
        stderr,
    }
}

/// Generate an OpenSSH Ed25519 keypair natively in Rust if missing, returning the `.pub` path.
/// Uses atomic temp-file creation (`0o600`) + `hard_link` so concurrent tests never overwrite
/// each other's keypair.
pub fn ensure_ed25519_key(key_path: &Path, comment: &str) -> Result<PathBuf> {
    let pub_path = PathBuf::from(format!("{}.pub", key_path.display()));
    if key_path.is_file() && pub_path.is_file() {
        return Ok(pub_path);
    }
    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let priv_key = russh::keys::PrivateKey::random(
        &mut russh::keys::key::safe_rng(),
        russh::keys::Algorithm::Ed25519,
    )
    .context("failed to generate Ed25519 SSH key")?;
    let priv_openssh = priv_key
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .context("failed to serialize Ed25519 private key")?;
    let mut pub_key = priv_key.public_key().clone();
    pub_key.set_comment(comment);
    let pub_openssh = pub_key
        .to_openssh()
        .context("failed to serialize Ed25519 public key")?;

    let suffix = unique_suffix();
    let tmp_key = PathBuf::from(format!("{}.tmp.{suffix}", key_path.display()));
    let tmp_pub = PathBuf::from(format!("{}.pub.tmp.{suffix}", key_path.display()));

    let mut open_opts = fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    {
        let mut f = open_opts.open(&tmp_key)?;
        f.write_all(priv_openssh.as_bytes())?;
        f.flush()?;
    }
    fs::write(&tmp_pub, format!("{pub_openssh}\n"))?;

    // If an orphaned private key exists without its .pub companion, replace it cleanly.
    if key_path.is_file() && !pub_path.is_file() {
        let _ = fs::remove_file(key_path);
    }

    match fs::hard_link(&tmp_key, key_path) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp_key);
            fs::rename(&tmp_pub, &pub_path)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp_key);
            let _ = fs::remove_file(&tmp_pub);
            let deadline = Instant::now() + Duration::from_secs(5);
            while !pub_path.is_file() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            if !pub_path.is_file() {
                bail!("SSH public key missing after concurrent creation: {}", pub_path.display());
            }
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_key);
            let _ = fs::remove_file(&tmp_pub);
            return Err(e.into());
        }
    }
    Ok(pub_path)
}

#[cfg(target_os = "macos")]
pub fn host_ssh(target: &str, port: u16, key: &Path, remote_cmd: &str) -> Result<SshOutput> {
    SshEndpoint::from_target(target, port, key).exec(remote_cmd)
}

#[cfg(target_os = "macos")]
pub fn host_ssh_ok(target: &str, port: u16, key: &Path, remote_cmd: &str) -> Result<String> {
    SshEndpoint::from_target(target, port, key).exec_ok(remote_cmd)
}

#[cfg(target_os = "macos")]
pub fn host_ssh_inherit(target: &str, port: u16, key: &Path, remote_cmd: &str) -> Result<bool> {
    SshEndpoint::from_target(target, port, key).exec_inherit(remote_cmd)
}

#[cfg(target_os = "macos")]
pub fn host_scp_to(target: &str, port: u16, key: &Path, src: &Path, dst: &str) -> Result<()> {
    SshEndpoint::from_target(target, port, key).upload_file(src, dst, 0o644)
}

#[cfg(target_os = "macos")]
pub fn wait_host_ssh(target: &str, port: u16, key: &Path, timeout: Duration) -> Result<()> {
    SshEndpoint::from_target(target, port, key).wait_ready(timeout)
}

/// Authenticate with password or keyboard-interactive (e.g. initial `tart` macOS VM setup) and run `remote_cmd`.
#[cfg(target_os = "macos")]
pub fn ssh_exec_with_password_ok(
    user: &str,
    host: &str,
    port: u16,
    password: &str,
    remote_cmd: &str,
) -> Result<String> {
    block_on_host(async {
        let config = ssh_client_config();
        let mut session = tokio::time::timeout(
            Duration::from_secs(30),
            client::connect(config, (host, port), AcceptAllHostKeys),
        )
        .await
        .with_context(|| format!("SSH connect timed out to {host}:{port}"))?
        .with_context(|| format!("SSH connect failed to {host}:{port}"))?;

        let mut authed = session.authenticate_password(user, password).await?.success();
        if !authed {
            let mut resp = session
                .authenticate_keyboard_interactive_start(user, None::<String>)
                .await?;
            for _ in 0..5 {
                match resp {
                    KeyboardInteractiveAuthResponse::Success => {
                        authed = true;
                        break;
                    }
                    KeyboardInteractiveAuthResponse::Failure { .. } => break,
                    KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                        let answers = prompts
                            .iter()
                            .map(|p| {
                                if p.prompt.is_empty() {
                                    String::new()
                                } else {
                                    password.to_string()
                                }
                            })
                            .collect();
                        resp = session
                            .authenticate_keyboard_interactive_respond(answers)
                            .await?;
                    }
                }
            }
        }
        if !authed {
            bail!("SSH password/keyboard-interactive authentication failed for {user}@{host}:{port}");
        }

        let mut ch = session.channel_open_session().await?;
        ch.exec(true, remote_cmd).await?;
        let out = collect_channel_output(&mut ch, false).await;
        let _ = session
            .disconnect(Disconnect::ByApplication, "", "en")
            .await;
        if !out.success() {
            bail!(
                "password ssh {user}@{host}:{port} failed (exit {}):\nstdout: {}\nstderr: {}",
                out.exit_status,
                String::from_utf8_lossy(&out.stdout).trim(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    })
}

/// Native `russh` bidirectional L3 wire bridge between two guest VMs (used by macOS `tart` forwarded tests).
#[cfg(target_os = "macos")]
pub fn run_ssh_wire_bridge(
    ssh_key: &Path,
    gw_target: &str,
    cl_target: &str,
    gw_cmd: &str,
    cl_cmd: &str,
    wire_magic: &[u8],
    ready_file: &Path,
) -> Result<()> {
    block_on_host(async {
        let gw_ep = SshEndpoint::from_target(gw_target, 22, ssh_key);
        let cl_ep = SshEndpoint::from_target(cl_target, 22, ssh_key);

        let gw_sess = gw_ep.connect().await?;
        let cl_sess = cl_ep.connect().await?;

        let mut gw_ch = gw_sess.channel_open_session().await?;
        let mut cl_ch = cl_sess.channel_open_session().await?;
        gw_ch.exec(true, gw_cmd).await?;
        cl_ch.exec(true, cl_cmd).await?;

        async fn handshake(
            label: &str,
            ch: &mut russh::Channel<client::Msg>,
            magic: &[u8],
        ) -> Result<(String, Vec<u8>)> {
            let mut stderr_buf = Vec::new();
            let mut stderr_history = String::new();
            let mut stdout_buf = Vec::with_capacity(64);
            let mut ifname: Option<String> = None;
            let mut leftover: Option<Vec<u8>> = None;

            while ifname.is_none() || leftover.is_none() {
                let msg = tokio::time::timeout(Duration::from_secs(15), ch.wait())
                    .await
                    .with_context(|| format!("timed out waiting for {label} wire handshake"))?
                    .ok_or_else(|| anyhow!("{label} SSH channel closed before wire handshake"))?;
                match msg {
                    ChannelMsg::ExtendedData { data, ext: 1 } if ifname.is_none() => {
                        stderr_buf.extend_from_slice(&data);
                        while let Some(nl) = stderr_buf.iter().position(|&b| b == b'\n') {
                            let line = String::from_utf8_lossy(&stderr_buf[..nl]).trim().to_string();
                            stderr_buf.drain(..=nl);
                            stderr_history.push_str(&line);
                            stderr_history.push('\n');
                            if let Some(name) = line.strip_prefix("READY ") {
                                if !name.is_empty() {
                                    ifname = Some(name.to_string());
                                    break;
                                }
                            }
                        }
                    }
                    ChannelMsg::Data { data } => {
                        if let Some(rem) = &mut leftover {
                            rem.extend_from_slice(&data);
                        } else {
                            stdout_buf.extend_from_slice(&data);
                            if stdout_buf.len() > 4096 {
                                bail!("{label} did not emit wire magic within 4096 bytes");
                            }
                            if let Some(pos) = stdout_buf
                                .windows(magic.len())
                                .position(|w| w == magic)
                            {
                                leftover = Some(stdout_buf[pos + magic.len()..].to_vec());
                            }
                        }
                    }
                    ChannelMsg::Eof
                    | ChannelMsg::Close
                    | ChannelMsg::Failure
                    | ChannelMsg::ExitStatus { .. } => {
                        bail!(
                            "{label} wire guest exited during handshake:\n{stderr_history}{}",
                            String::from_utf8_lossy(&stderr_buf).trim()
                        );
                    }
                    _ => {}
                }
            }
            Ok((ifname.unwrap(), leftover.unwrap()))
        }

        let ((gw_if, gw_rem), (cl_if, cl_rem)) = tokio::try_join!(
            handshake("gw", &mut gw_ch, wire_magic),
            handshake("client", &mut cl_ch, wire_magic),
        )?;

        let mut gw_tx = gw_ch.make_writer();
        let mut cl_tx = cl_ch.make_writer();
        if !gw_rem.is_empty() {
            cl_tx.write_all(&gw_rem).await?;
        }
        if !cl_rem.is_empty() {
            gw_tx.write_all(&cl_rem).await?;
        }

        let tmp_ready = PathBuf::from(format!("{}.tmp.{}", ready_file.display(), unique_suffix()));
        fs::write(&tmp_ready, format!("gw={gw_if} cl={cl_if}\n"))?;
        fs::rename(&tmp_ready, ready_file)?;

        let gw_to_cl = async move {
            while let Some(msg) = gw_ch.wait().await {
                match msg {
                    ChannelMsg::Data { data } => {
                        if cl_tx.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    ChannelMsg::Eof | ChannelMsg::Close | ChannelMsg::ExitStatus { .. } => break,
                    _ => {}
                }
            }
        };
        let cl_to_gw = async move {
            while let Some(msg) = cl_ch.wait().await {
                match msg {
                    ChannelMsg::Data { data } => {
                        if gw_tx.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    ChannelMsg::Eof | ChannelMsg::Close | ChannelMsg::ExitStatus { .. } => break,
                    _ => {}
                }
            }
        };
        tokio::select! {
            _ = gw_to_cl => {}
            _ = cl_to_gw => {}
        }
        Ok(())
    })
}
