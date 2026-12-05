#![allow(dead_code)]

use ipnet::{IpNet, Ipv6Net, PrefixLenError};
use std::net::{IpAddr, SocketAddr};
use tokio::net::TcpStream;

use anyhow::Result;

use crate::rules::RouteContext;
use crate::get_settings;
use crate::stats::TCP_STATS;


#[cfg(target_os = "linux")]
use std::io;
use tokio::io::AsyncWriteExt;
use tracing;

use std::convert::TryInto;

pub fn vec_to_array<T, const N: usize>(v: Vec<T>) -> Option<[T; N]> {
    v.try_into().ok()
}

pub trait ToV6Net {
    fn to_ipv6_net(&self) -> Result<Ipv6Net, PrefixLenError>;
}

impl ToV6Net for IpAddr {
    fn to_ipv6_net(&self) -> Result<Ipv6Net, PrefixLenError> {
        match self {
            IpAddr::V4(v4) => Ipv6Net::new(v4.to_ipv6_mapped(), 128),
            IpAddr::V6(v6) => Ipv6Net::new(v6.to_owned(), 128),
        }
    }
}

impl ToV6Net for IpNet {
    fn to_ipv6_net(&self) -> Result<Ipv6Net, PrefixLenError> {
        match self {
            IpNet::V4(v4) => Ipv6Net::new(v4.addr().to_ipv6_mapped(), 128 - 32 + v4.prefix_len()),
            IpNet::V6(v6) => Ok(v6.to_owned()),
        }
    }
}

pub trait ToV6SockAddr {
    fn to_ipv6_sockaddr(&self) -> SocketAddr;
}

impl ToV6SockAddr for SocketAddr {
    fn to_ipv6_sockaddr(&self) -> SocketAddr {
        match self {
            SocketAddr::V4(v4) => {
                SocketAddr::new(std::net::IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
            }
            e @ SocketAddr::V6(_) => *e,
        }
    }
}

pub fn is_valid_domain(domain: &str) -> bool {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 || !trimmed.contains('.') {
        return false;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if unbracketed.parse::<IpAddr>().is_ok() {
        return false;
    }
    trimmed.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

pub fn to_io_err(sock_err: fast_socks5::SocksError) -> std::io::Error {
    match sock_err {
        fast_socks5::SocksError::Io(io_err) => {
            return io_err;
        }
        other_err => {
            return std::io::Error::new(std::io::ErrorKind::Other, other_err.to_string());
        }
    };
}

pub async fn transfer_tcp(in_sock: &mut TcpStream, rt_context: RouteContext) -> Result<()> {
    transfer_tcp_with_initial_data(in_sock, rt_context, Vec::new()).await
}

const TCP_RELAY_BUF_SIZE: usize = 64 * 1024;

async fn connect_resolved_outbound_and_write_initial(
    outbound: crate::rules::ResolvedOutbound,
    rt_context: &RouteContext,
    debug: bool,
    disable_ipv6: bool,
    route_dur: std::time::Duration,
    initial_data: &[u8],
) -> Result<Option<TcpStream>> {
    let is_drop = matches!(outbound.target(), crate::rules::OutboundTarget::Drop);

    let mut out_sock = match crate::rules::RouteTable::connect_tcp_outbound(
        outbound,
        rt_context,
        debug,
        disable_ipv6,
        route_dur,
    )
    .await
    {
        Ok(sock) => sock,
        Err(_) if is_drop => return Ok(None),
        Err(err) => return Err(err.into()),
    };

    let _ = out_sock.set_nodelay(true);
    setup_tcp_keepalive(&out_sock);
    if !initial_data.is_empty() {
        out_sock.write_all(initial_data).await?;
    }
    Ok(Some(out_sock))
}

async fn connect_outbound_and_write_initial(
    rt_context: &RouteContext,
    initial_data: &[u8],
) -> Result<Option<TcpStream>> {
    // Resolve route synchronously and drop the global SETTINGS read lock
    // before performing any async DNS, TCP connect, or SOCKS5 handshake.
    let (outbound, debug, disable_ipv6, route_dur) = {
        let settings = get_settings().read().await;
        let (outbound, dur) = settings.routetable.resolve_tcp_outbound(rt_context)?;
        (outbound, settings.debug, settings.disable_ipv6, dur)
    };
    connect_resolved_outbound_and_write_initial(
        outbound,
        rt_context,
        debug,
        disable_ipv6,
        route_dur,
        initial_data,
    )
    .await
}

struct TcpSessionStatsGuard {
    bytes: u64,
}

impl TcpSessionStatsGuard {
    fn start(initial_bytes: u64) -> Self {
        TCP_STATS.session_start();
        Self {
            bytes: initial_bytes,
        }
    }

    fn set_bytes(&mut self, bytes: u64) {
        self.bytes = bytes;
    }
}

impl Drop for TcpSessionStatsGuard {
    fn drop(&mut self) {
        TCP_STATS.session_end(self.bytes);
    }
}

pub async fn transfer_tcp_with_initial_data(
    in_sock: &mut TcpStream,
    rt_context: RouteContext,
    initial_data: Vec<u8>,
) -> Result<()> {
    let Some(mut out_sock) =
        connect_outbound_and_write_initial(&rt_context, &initial_data).await?
    else {
        return Ok(());
    };

    let _ = in_sock.set_nodelay(true);
    setup_tcp_keepalive(in_sock);

    let initial_bytes = initial_data.len() as u64;
    drop(initial_data);

    let mut stats_guard = TcpSessionStatsGuard::start(initial_bytes);

    // Use zero-copy splice on Linux, fallback to larger-buffer tokio copy on other platforms
    #[cfg(target_os = "linux")]
    let bytes_transferred = match _copy_bidirectional(in_sock, &mut out_sock).await {
        Ok(bytes) => bytes,
        Err(e) => e.bytes,
    };

    #[cfg(not(target_os = "linux"))]
    let bytes_transferred = match tokio::io::copy_bidirectional_with_sizes(
        in_sock,
        &mut out_sock,
        TCP_RELAY_BUF_SIZE,
        TCP_RELAY_BUF_SIZE,
    )
    .await
    {
        Ok((from_client, from_server)) => from_client + from_server,
        Err(_) => 0,
    };

    stats_guard.set_bytes(initial_bytes + bytes_transferred);

    Ok(())
}

/// Relay a generic async stream (such as a macOS `NEAppProxyTCPFlow`) to a
/// pre-resolved outbound without repeating route lookup or holding `SETTINGS`.
pub async fn transfer_stream_with_outbound<S>(
    in_sock: &mut S,
    rt_context: RouteContext,
    initial_data: Vec<u8>,
    outbound: crate::rules::ResolvedOutbound,
    debug: bool,
    disable_ipv6: bool,
    route_dur: std::time::Duration,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let Some(mut out_sock) = connect_resolved_outbound_and_write_initial(
        outbound,
        &rt_context,
        debug,
        disable_ipv6,
        route_dur,
        &initial_data,
    )
    .await?
    else {
        return Ok(());
    };

    let initial_bytes = initial_data.len() as u64;
    drop(initial_data);

    let mut stats_guard = TcpSessionStatsGuard::start(initial_bytes);

    let copy_res = tokio::io::copy_bidirectional_with_sizes(
        in_sock,
        &mut out_sock,
        TCP_RELAY_BUF_SIZE,
        TCP_RELAY_BUF_SIZE,
    )
    .await;

    match copy_res {
        Ok((from_client, from_server)) => {
            stats_guard.set_bytes(initial_bytes + from_client + from_server);
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

/// Relay a generic async stream (such as a macOS `NEAppProxyTCPFlow` stream) to the
/// routed outbound socket, flushing any sniffed `initial_data` first.
pub async fn transfer_stream_with_initial_data<S>(
    in_sock: &mut S,
    rt_context: RouteContext,
    initial_data: Vec<u8>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (outbound, debug, disable_ipv6, route_dur) = {
        let settings = get_settings().read().await;
        let (outbound, dur) = settings.routetable.resolve_tcp_outbound(&rt_context)?;
        (outbound, settings.debug, settings.disable_ipv6, dur)
    };
    transfer_stream_with_outbound(
        in_sock,
        rt_context,
        initial_data,
        outbound,
        debug,
        disable_ipv6,
        route_dur,
    )
    .await
}

/// Error type for bidirectional copy that includes bytes transferred before the error
#[cfg(target_os = "linux")]
struct CopyError {
    #[allow(dead_code)]
    source: std::io::Error,
    bytes: u64,
}

/*
 * _copy_bidirectional is a zero-copy implementation of io::copy_bidirectional.
 *
 * It uses a pipe to transfer data between the two sockets. The original implementation comes from
 * [midori](https://github.com/zephyrchien/midori/blob/master/src/io/zero_copy.rs),
 * but removed the unsafe code.
 *
 * This is Linux-specific due to the use of splice() system call.
 *
 * Returns Ok(bytes) on success, Err(CopyError) on failure. CopyError contains
 * both the original error and the bytes transferred before the error occurred.
 */
#[cfg(target_os = "linux")]
async fn _copy_bidirectional(inbound: &mut TcpStream, outbound: &mut TcpStream) -> Result<u64, CopyError> {
    use tokio::io::Interest;
    use tokio::net::tcp::{ReadHalf, WriteHalf};
    use std::os::unix::io::AsRawFd;
    use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    const PIPE_BUF_SIZE: usize = 512 * 1024;

    struct Pipe(OwnedFd, OwnedFd);

    impl Pipe {
        fn create() -> io::Result<Self> {
            match nix::unistd::pipe2(nix::fcntl::OFlag::O_NONBLOCK) {
                Ok((fd1, fd2)) => Ok(Pipe(fd1, fd2)),
                Err(err) => Err(err.into()),
            }
        }
    }

    #[inline]
    fn splice_n<Fd1: AsFd, Fd2: AsFd>(r: Fd1, w: Fd2, n: usize, has_more_data: bool) -> std::io::Result<usize> {
        let flags = nix::fcntl::SpliceFFlags::SPLICE_F_NONBLOCK
            | if has_more_data {
                nix::fcntl::SpliceFFlags::SPLICE_F_MORE
            } else {
                nix::fcntl::SpliceFFlags::empty()
            };

        match nix::fcntl::splice(r, None, w, None, n, flags) {
            Err(err) => Err(err.into()),
            Ok(ret) => Ok(ret),
        }
    }

    async fn zero_copy(r: ReadHalf<'_>, mut w: WriteHalf<'_>, total_bytes: Arc<AtomicU64>) -> io::Result<()> {
        // create pipe
        let pipe = Pipe::create()?;
        let (ref rpipe, ref wpipe) = (pipe.0, pipe.1);
        // rw ref
        let rx = r.as_ref();
        let wx = w.as_ref();
        // rw raw fd
        let rfd = rx.as_raw_fd();
        let wfd = wx.as_raw_fd();

        loop {
            // SAFETY: The raw fd is valid for the duration of the async_io closure
            // since rx is borrowed for the entire call
            let mut n = rx.async_io(Interest::READABLE, || {
                let borrowed_rfd = unsafe { BorrowedFd::borrow_raw(rfd) };
                splice_n(borrowed_rfd, wpipe, PIPE_BUF_SIZE, false)
            }).await?;

            if n == 0 {
                let _ = w.shutdown().await;
                return Ok(());
            }

            total_bytes.fetch_add(n as u64, Ordering::Relaxed);

            while n > 0 {
                // SAFETY: The raw fd is valid for the duration of the async_io closure
                // since wx is borrowed for the entire call
                n -= wx.async_io(Interest::WRITABLE, || {
                    let borrowed_wfd = unsafe { BorrowedFd::borrow_raw(wfd) };
                    splice_n(rpipe, borrowed_wfd, n, false)
                }).await?;
            }
        }
    }

    let (ri, wi) = inbound.split();
    let (ro, wo) = outbound.split();

    // Shared counter for total bytes transferred
    let total_bytes = Arc::new(AtomicU64::new(0));
    let total_bytes_clone = Arc::clone(&total_bytes);

    let client_to_server = async {
        zero_copy(ri, wo, total_bytes.clone()).await?;
        Ok::<(), std::io::Error>(())
    };

    let server_to_client = async {
        zero_copy(ro, wi, total_bytes_clone).await?;
        Ok::<(), std::io::Error>(())
    };

    // Use try_join to terminate both directions when one fails (proper proxy behavior)
    let result = tokio::try_join!(client_to_server, server_to_client);
    let bytes = total_bytes.load(Ordering::Relaxed);

    match result {
        Ok(_) => Ok(bytes),
        Err(e) => Err(CopyError { source: e, bytes }),
    }
}

#[cfg(unix)]
pub fn geteuid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

#[cfg(not(unix))]
pub fn geteuid() -> u32 {
    // On non-Unix platforms, return 0 (simulating root) as there's no euid concept
    0
}

#[cfg(unix)]
pub async fn wait_for_shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};

    match (signal(SignalKind::interrupt()), signal(SignalKind::terminate())) {
        (Ok(mut sigint), Ok(mut sigterm)) => {
            let signal_name = tokio::select! {
                _ = sigint.recv() => "SIGINT",
                _ = sigterm.recv() => "SIGTERM",
            };
            tracing::info!("Received {}, shutting down...", signal_name);
        }
        _ => {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("Received Ctrl+C, shutting down...");
        }
    }
}

#[cfg(not(unix))]
pub async fn wait_for_shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("Received Ctrl+C, shutting down...");
}

fn setup_tcp_keepalive(sock: &TcpStream) {
    use socket2::SockRef;
    let sock_ref = SockRef::from(sock);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(std::time::Duration::from_secs(60));
    #[cfg(not(target_os = "openbsd"))]
    let keepalive = keepalive.with_interval(std::time::Duration::from_secs(10));
    if let Err(e) = sock_ref.set_tcp_keepalive(&keepalive) {
        tracing::warn!("Failed to set TCP keepalive: {}", e);
    }
}

pub async fn rfor_bind_addr() -> String {
    match crate::get_settings().read().await.disable_ipv6 {
        false => "[::]:0".to_owned(),
        true => "0.0.0.0:0".to_owned(),
    }
}