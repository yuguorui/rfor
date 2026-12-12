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

/// Default per-session UDP socket buffer target (1 MiB) to absorb QUIC/UDP bursts
/// without kernel receive/send queue drops.
pub const UDP_SESSION_SOCKBUF_BYTES: usize = 1024 * 1024;

/// Larger UDP socket buffer target (2 MiB) for shared transparent UDP listeners.
pub const UDP_LISTENER_SOCKBUF_BYTES: usize = 2 * 1024 * 1024;

/// Best-effort raise `SO_RCVBUF` and `SO_SNDBUF` on a UDP socket up to `target_bytes`,
/// stepping down gracefully if the OS limit (`kern.ipc.maxsockbuf` / `rmem_max`) rejects
/// larger values. Never shrinks a buffer that is already larger than `target_bytes`.
pub fn tune_udp_socket_buffers(sock: &socket2::SockRef<'_>, target_bytes: usize) {
    let candidates = [
        target_bytes,
        target_bytes / 2,
        512 * 1024,
        256 * 1024,
    ];
    let cur_rcv = sock.recv_buffer_size().unwrap_or(0);
    for &size in &candidates {
        if size <= cur_rcv {
            break;
        }
        if sock.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    let cur_snd = sock.send_buffer_size().unwrap_or(0);
    for &size in &candidates {
        if size <= cur_snd {
            break;
        }
        if sock.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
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

/// Default per-direction buffer size (8 KiB) for native non-blocking `TcpStream` relays.
#[cfg_attr(target_os = "linux", allow(dead_code))]
const DEFAULT_TCP_RELAY_BUF_SIZE: usize = 8 * 1024;

/// Larger per-direction buffer size (64 KiB) for macOS `NEAppProxyTCPFlow` bridges,
/// amortizing single-in-flight GCD + XNU `flow_divert` completion round-trips.
const NE_TCP_RELAY_BUF_SIZE: usize = 64 * 1024;

/// Maximum idle duration after one side of a TCP relay reaches EOF (`FIN`) while the
/// remaining half-open direction transfers zero bytes. Prevents permanent `FIN_WAIT_2`
/// socket/FD leaks when a peer lingers in `CLOSE_WAIT` past firewall/NAT state expiry.
pub(crate) const TCP_HALF_CLOSE_IDLE_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(120);

struct CopyBidirectionalError {
    source: std::io::Error,
    a_to_b_bytes: u64,
    b_to_a_bytes: u64,
}

impl CopyBidirectionalError {
    fn total_bytes(&self) -> u64 {
        self.a_to_b_bytes + self.b_to_a_bytes
    }
}

struct RelayCopyBuffer {
    read_done: bool,
    need_flush: bool,
    pos: usize,
    cap: usize,
    amt: u64,
    buf: Box<[u8]>,
}

impl RelayCopyBuffer {
    fn with_capacity(size: usize) -> Self {
        Self {
            read_done: false,
            need_flush: false,
            pos: 0,
            cap: 0,
            amt: 0,
            buf: vec![0u8; size].into_boxed_slice(),
        }
    }

    fn poll_copy<R, W>(
        &mut self,
        cx: &mut std::task::Context<'_>,
        mut reader: std::pin::Pin<&mut R>,
        mut writer: std::pin::Pin<&mut W>,
        activity: &mut bool,
    ) -> std::task::Poll<std::io::Result<u64>>
    where
        R: tokio::io::AsyncRead + ?Sized,
        W: tokio::io::AsyncWrite + ?Sized,
    {
        use std::task::Poll;

        loop {
            if self.pos == self.cap && !self.read_done {
                let poll_res = {
                    let mut rbuf = tokio::io::ReadBuf::new(&mut self.buf);
                    reader
                        .as_mut()
                        .poll_read(cx, &mut rbuf)
                        .map_ok(|()| rbuf.filled().len())
                };
                match poll_res {
                    Poll::Ready(Ok(0)) => {
                        self.read_done = true;
                    }
                    Poll::Ready(Ok(n)) => {
                        self.pos = 0;
                        self.cap = n;
                        *activity = true;
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => {
                        if self.need_flush {
                            match writer.as_mut().poll_flush(cx) {
                                Poll::Ready(Ok(())) => self.need_flush = false,
                                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                                Poll::Pending => {}
                            }
                        }
                        return Poll::Pending;
                    }
                }
            }

            while self.pos < self.cap {
                match writer
                    .as_mut()
                    .poll_write(cx, &self.buf[self.pos..self.cap])
                {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "write zero byte into writer",
                        )));
                    }
                    Poll::Ready(Ok(i)) => {
                        self.pos += i;
                        self.amt += i as u64;
                        self.need_flush = true;
                        *activity = true;
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            if self.pos == self.cap && self.read_done {
                match writer.as_mut().poll_flush(cx) {
                    Poll::Ready(Ok(())) => {
                        self.need_flush = false;
                        return Poll::Ready(Ok(self.amt));
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
    }
}

enum RelayTransferState {
    Running(RelayCopyBuffer),
    ShuttingDown(u64),
    Done(u64),
}

impl RelayTransferState {
    fn transferred_bytes(&self) -> u64 {
        match self {
            RelayTransferState::Running(buf) => buf.amt,
            RelayTransferState::ShuttingDown(count) | RelayTransferState::Done(count) => *count,
        }
    }

    fn has_reached_eof(&self) -> bool {
        match self {
            RelayTransferState::Running(buf) => buf.read_done,
            RelayTransferState::ShuttingDown(_) | RelayTransferState::Done(_) => true,
        }
    }
}

fn poll_one_direction<R, W>(
    cx: &mut std::task::Context<'_>,
    state: &mut RelayTransferState,
    r: &mut R,
    w: &mut W,
    activity: &mut bool,
) -> std::task::Poll<std::io::Result<u64>>
where
    R: tokio::io::AsyncRead + Unpin + ?Sized,
    W: tokio::io::AsyncWrite + Unpin + ?Sized,
{
    use std::pin::Pin;
    use std::task::Poll;

    loop {
        match state {
            RelayTransferState::Running(buf) => {
                match buf.poll_copy(cx, Pin::new(&mut *r), Pin::new(&mut *w), activity) {
                    Poll::Ready(Ok(count)) => {
                        *activity = true;
                        *state = RelayTransferState::ShuttingDown(count);
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            RelayTransferState::ShuttingDown(count) => match Pin::new(&mut *w).poll_shutdown(cx) {
                Poll::Ready(Ok(())) => {
                    *activity = true;
                    *state = RelayTransferState::Done(*count);
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            },
            RelayTransferState::Done(count) => return Poll::Ready(Ok(*count)),
        }
    }
}

struct HalfCloseIdleTimer {
    last_activity: tokio::time::Instant,
    sleep: std::pin::Pin<Box<tokio::time::Sleep>>,
}

struct CopyBidirectionalWithHalfClose<'a, A: ?Sized, B: ?Sized> {
    a: &'a mut A,
    b: &'a mut B,
    a_to_b: RelayTransferState,
    b_to_a: RelayTransferState,
    half_close_timeout: std::time::Duration,
    half_close_timer: Option<HalfCloseIdleTimer>,
}

impl<A, B> std::future::Future for CopyBidirectionalWithHalfClose<'_, A, B>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
{
    type Output = std::result::Result<(u64, u64), CopyBidirectionalError>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        use std::task::Poll;

        let this = &mut *self;
        let mut a_to_b_activity = false;
        let mut b_to_a_activity = false;

        let a_to_b = match poll_one_direction(
            cx,
            &mut this.a_to_b,
            &mut *this.a,
            &mut *this.b,
            &mut a_to_b_activity,
        ) {
            Poll::Ready(Ok(n)) => Poll::Ready(n),
            Poll::Ready(Err(source)) => {
                return Poll::Ready(Err(CopyBidirectionalError {
                    source,
                    a_to_b_bytes: this.a_to_b.transferred_bytes(),
                    b_to_a_bytes: this.b_to_a.transferred_bytes(),
                }));
            }
            Poll::Pending => Poll::Pending,
        };

        let b_to_a = match poll_one_direction(
            cx,
            &mut this.b_to_a,
            &mut *this.b,
            &mut *this.a,
            &mut b_to_a_activity,
        ) {
            Poll::Ready(Ok(n)) => Poll::Ready(n),
            Poll::Ready(Err(source)) => {
                return Poll::Ready(Err(CopyBidirectionalError {
                    source,
                    a_to_b_bytes: this.a_to_b.transferred_bytes(),
                    b_to_a_bytes: this.b_to_a.transferred_bytes(),
                }));
            }
            Poll::Pending => Poll::Pending,
        };

        if let (Poll::Ready(a_bytes), Poll::Ready(b_bytes)) = (a_to_b, b_to_a) {
            return Poll::Ready(Ok((a_bytes, b_bytes)));
        }

        // Only allocate and arm the idle timer once one direction has reached EOF.
        if this.a_to_b.has_reached_eof() || this.b_to_a.has_reached_eof() {
            let activity = a_to_b_activity || b_to_a_activity;
            let timeout = this.half_close_timeout;
            let timer = match this.half_close_timer.as_mut() {
                Some(timer) => {
                    if activity {
                        timer.last_activity = tokio::time::Instant::now();
                    }
                    timer
                }
                None => {
                    let now = tokio::time::Instant::now();
                    this.half_close_timer.insert(HalfCloseIdleTimer {
                        last_activity: now,
                        sleep: Box::pin(tokio::time::sleep_until(now + timeout)),
                    })
                }
            };

            loop {
                match timer.sleep.as_mut().poll(cx) {
                    Poll::Pending => break,
                    Poll::Ready(()) => {
                        let deadline = timer.last_activity + timeout;
                        if tokio::time::Instant::now() >= deadline {
                            let a_bytes = this.a_to_b.transferred_bytes();
                            let b_bytes = this.b_to_a.transferred_bytes();
                            tracing::debug!(
                                "Closing half-closed TCP relay after {:?} idle (a->b={} B, b->a={} B)",
                                timeout,
                                a_bytes,
                                b_bytes
                            );
                            return Poll::Ready(Ok((a_bytes, b_bytes)));
                        }
                        timer.sleep.as_mut().reset(deadline);
                    }
                }
            }
        }

        Poll::Pending
    }
}

async fn copy_bidirectional_with_half_close_timeout<A, B>(
    a: &mut A,
    b: &mut B,
    a_to_b_buf_size: usize,
    b_to_a_buf_size: usize,
    half_close_timeout: std::time::Duration,
) -> std::result::Result<(u64, u64), CopyBidirectionalError>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
{
    CopyBidirectionalWithHalfClose {
        a,
        b,
        a_to_b: RelayTransferState::Running(RelayCopyBuffer::with_capacity(a_to_b_buf_size)),
        b_to_a: RelayTransferState::Running(RelayCopyBuffer::with_capacity(b_to_a_buf_size)),
        half_close_timeout,
        half_close_timer: None,
    }
    .await
}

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

    // Use zero-copy splice on Linux, fallback to 8 KiB tokio copy on other platforms
    #[cfg(target_os = "linux")]
    let bytes_transferred =
        match _copy_bidirectional(in_sock, &mut out_sock, TCP_HALF_CLOSE_IDLE_TIMEOUT).await {
        Ok(bytes) => bytes,
        Err(e) => e.bytes,
    };

    #[cfg(not(target_os = "linux"))]
    let bytes_transferred = match copy_bidirectional_with_half_close_timeout(
        in_sock,
        &mut out_sock,
        DEFAULT_TCP_RELAY_BUF_SIZE,
        DEFAULT_TCP_RELAY_BUF_SIZE,
        TCP_HALF_CLOSE_IDLE_TIMEOUT,
    )
    .await
    {
        Ok((from_client, from_server)) => from_client + from_server,
        Err(e) => e.total_bytes(),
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

    let copy_res = copy_bidirectional_with_half_close_timeout(
        in_sock,
        &mut out_sock,
        NE_TCP_RELAY_BUF_SIZE,
        NE_TCP_RELAY_BUF_SIZE,
        TCP_HALF_CLOSE_IDLE_TIMEOUT,
    )
    .await;

    match copy_res {
        Ok((from_client, from_server)) => {
            stats_guard.set_bytes(initial_bytes + from_client + from_server);
            Ok(())
        }
        Err(err) => {
            stats_guard.set_bytes(initial_bytes + err.total_bytes());
            Err(err.source.into())
        }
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
async fn _copy_bidirectional(
    inbound: &mut TcpStream,
    outbound: &mut TcpStream,
    half_close_timeout: std::time::Duration,
) -> Result<u64, CopyError> {
    use tokio::io::Interest;
    use tokio::net::tcp::{ReadHalf, WriteHalf};
    use std::os::unix::io::AsRawFd;
    use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    const PIPE_BUF_SIZE: usize = 512 * 1024;

    struct ZeroCopyState {
        total_bytes: AtomicU64,
        half_closed: AtomicBool,
        last_active_nanos: AtomicU64,
    }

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

    #[inline]
    fn elapsed_nanos(start: tokio::time::Instant) -> u64 {
        start.elapsed().as_nanos().min(u64::MAX as u128) as u64
    }

    async fn zero_copy(
        r: ReadHalf<'_>,
        mut w: WriteHalf<'_>,
        start: tokio::time::Instant,
        state: &ZeroCopyState,
    ) -> io::Result<()> {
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
            let mut n = rx
                .async_io(Interest::READABLE, || {
                    let borrowed_rfd = unsafe { BorrowedFd::borrow_raw(rfd) };
                    splice_n(borrowed_rfd, wpipe, PIPE_BUF_SIZE, false)
                })
                .await?;

            if n == 0 {
                let _ = w.shutdown().await;
                return Ok(());
            }

            if state.half_closed.load(Ordering::Relaxed) {
                state
                    .last_active_nanos
                    .store(elapsed_nanos(start), Ordering::Relaxed);
            }

            while n > 0 {
                // SAFETY: The raw fd is valid for the duration of the async_io closure
                // since wx is borrowed for the entire call
                let written = wx
                    .async_io(Interest::WRITABLE, || {
                        let borrowed_wfd = unsafe { BorrowedFd::borrow_raw(wfd) };
                        splice_n(rpipe, borrowed_wfd, n, false)
                    })
                    .await?;
                if written == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero byte into writer",
                    ));
                }
                n -= written;
                state
                    .total_bytes
                    .fetch_add(written as u64, Ordering::Relaxed);
                if state.half_closed.load(Ordering::Relaxed) {
                    state
                        .last_active_nanos
                        .store(elapsed_nanos(start), Ordering::Relaxed);
                }
            }
        }
    }

    async fn await_half_closed<F>(
        mut remaining: std::pin::Pin<&mut F>,
        start: tokio::time::Instant,
        state: &ZeroCopyState,
        half_close_timeout: std::time::Duration,
    ) -> io::Result<()>
    where
        F: std::future::Future<Output = io::Result<()>>,
    {
        let sleep = tokio::time::sleep(half_close_timeout);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                biased;
                res = &mut remaining => return res,
                _ = &mut sleep => {
                    let last_ns = state.last_active_nanos.load(Ordering::Relaxed);
                    let deadline = start + std::time::Duration::from_nanos(last_ns) + half_close_timeout;
                    if tokio::time::Instant::now() >= deadline {
                        tracing::debug!(
                            "Closing half-closed TCP relay after {:?} idle (total={} B)",
                            half_close_timeout,
                            state.total_bytes.load(Ordering::Relaxed)
                        );
                        return Ok(());
                    }
                    sleep.as_mut().reset(deadline);
                }
            }
        }
    }

    let (ri, wi) = inbound.split();
    let (ro, wo) = outbound.split();

    let start = tokio::time::Instant::now();
    let state = ZeroCopyState {
        total_bytes: AtomicU64::new(0),
        half_closed: AtomicBool::new(false),
        last_active_nanos: AtomicU64::new(0),
    };

    let client_to_server = zero_copy(ri, wo, start, &state);
    let server_to_client = zero_copy(ro, wi, start, &state);

    tokio::pin!(client_to_server);
    tokio::pin!(server_to_client);

    enum Remaining {
        ClientToServer,
        ServerToClient,
    }

    let remaining = tokio::select! {
        res = &mut client_to_server => match res {
            Ok(()) => Remaining::ServerToClient,
            Err(source) => {
                return Err(CopyError {
                    source,
                    bytes: state.total_bytes.load(Ordering::Relaxed),
                });
            }
        },
        res = &mut server_to_client => match res {
            Ok(()) => Remaining::ClientToServer,
            Err(source) => {
                return Err(CopyError {
                    source,
                    bytes: state.total_bytes.load(Ordering::Relaxed),
                });
            }
        },
    };

    state
        .last_active_nanos
        .store(elapsed_nanos(start), Ordering::Relaxed);
    state.half_closed.store(true, Ordering::Release);

    let result = match remaining {
        Remaining::ClientToServer => {
            await_half_closed(client_to_server, start, &state, half_close_timeout).await
        }
        Remaining::ServerToClient => {
            await_half_closed(server_to_client, start, &state, half_close_timeout).await
        }
    };
    let bytes = state.total_bytes.load(Ordering::Relaxed);

    match result {
        Ok(()) => Ok(bytes),
        Err(source) => Err(CopyError { source, bytes }),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn normal_bidirectional_eof_closes_immediately() {
        let (mut client, mut relay_in) = tokio::io::duplex(256 * 1024);
        let (mut relay_out, mut server) = tokio::io::duplex(256 * 1024);

        let req = vec![0x41u8; 40 * 1024]; // Multiple 8 KiB buffer fills
        let resp = vec![0x5Au8; 70 * 1024];
        let req_expected = req.clone();
        let resp_expected = resp.clone();

        let client_task = tokio::spawn(async move {
            client.write_all(&req).await.unwrap();
            client.shutdown().await.unwrap();
            let mut got = Vec::new();
            client.read_to_end(&mut got).await.unwrap();
            got
        });

        let server_task = tokio::spawn(async move {
            let mut got = Vec::new();
            server.read_to_end(&mut got).await.unwrap();
            server.write_all(&resp).await.unwrap();
            server.shutdown().await.unwrap();
            got
        });

        let (c2s, s2c) = copy_bidirectional_with_half_close_timeout(
            &mut relay_in,
            &mut relay_out,
            DEFAULT_TCP_RELAY_BUF_SIZE,
            DEFAULT_TCP_RELAY_BUF_SIZE,
            TCP_HALF_CLOSE_IDLE_TIMEOUT,
        )
        .await
        .unwrap_or_else(|e| panic!("unexpected relay error: {}", e.source));

        drop(relay_in);
        drop(relay_out);

        assert_eq!(c2s, req_expected.len() as u64);
        assert_eq!(s2c, resp_expected.len() as u64);
        assert_eq!(server_task.await.unwrap(), req_expected);
        assert_eq!(client_task.await.unwrap(), resp_expected);
    }

    #[tokio::test]
    async fn half_close_idle_timeout_reclaims_stalled_peer() {
        assert_eq!(TCP_HALF_CLOSE_IDLE_TIMEOUT, Duration::from_secs(120));
        assert_eq!(DEFAULT_TCP_RELAY_BUF_SIZE, 8 * 1024);
        assert_eq!(NE_TCP_RELAY_BUF_SIZE, 64 * 1024);

        let (mut client, mut relay_in) = tokio::io::duplex(16 * 1024);
        let (mut relay_out, mut server) = tokio::io::duplex(16 * 1024);

        let idle_timeout = Duration::from_millis(120);
        let relay_task = tokio::spawn(async move {
            copy_bidirectional_with_half_close_timeout(
                &mut relay_in,
                &mut relay_out,
                DEFAULT_TCP_RELAY_BUF_SIZE,
                DEFAULT_TCP_RELAY_BUF_SIZE,
                idle_timeout,
            )
            .await
            .map_err(|e| e.source)
        });

        client.write_all(b"ping").await.unwrap();
        let mut req_buf = [0u8; 4];
        server.read_exact(&mut req_buf).await.unwrap();
        assert_eq!(&req_buf, b"ping");

        // Server sends response + FIN, while client lingers in CLOSE_WAIT without closing.
        server.write_all(b"pong-close-notify").await.unwrap();
        server.shutdown().await.unwrap();

        let mut resp_buf = [0u8; 17];
        client.read_exact(&mut resp_buf).await.unwrap();
        assert_eq!(&resp_buf, b"pong-close-notify");

        // Before idle_timeout expires, relay must still be waiting for client FIN.
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            !relay_task.is_finished(),
            "relay prematurely closed before half-close idle timeout"
        );

        // Passing idle_timeout must reclaim the half-closed relay cleanly.
        let (c2s, s2c) = tokio::time::timeout(Duration::from_secs(2), relay_task)
            .await
            .expect("half-closed relay did not close on idle timeout")
            .unwrap()
            .unwrap();
        assert_eq!(c2s, 4);
        assert_eq!(s2c, 17);
        drop(client);
    }

    #[tokio::test]
    async fn active_half_closed_stream_survives_past_idle_timeout() {
        let (mut client, mut relay_in) = tokio::io::duplex(64 * 1024);
        let (mut relay_out, mut server) = tokio::io::duplex(64 * 1024);

        let idle_timeout = Duration::from_millis(100);
        let relay_task = tokio::spawn(async move {
            copy_bidirectional_with_half_close_timeout(
                &mut relay_in,
                &mut relay_out,
                DEFAULT_TCP_RELAY_BUF_SIZE,
                DEFAULT_TCP_RELAY_BUF_SIZE,
                idle_timeout,
            )
            .await
            .map_err(|e| e.source)
        });

        // Client sends request and immediately half-closes write side at t = 0.
        client.write_all(b"stream-request").await.unwrap();
        client.shutdown().await.unwrap();

        let mut got_req = Vec::new();
        server.read_to_end(&mut got_req).await.unwrap();
        assert_eq!(got_req, b"stream-request");

        // Server drips 6 chunks separated by 40ms each (240ms total > 2 * 100ms idle_timeout).
        let mut received = Vec::new();
        for idx in 0..6u8 {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let chunk = [b'A' + idx; 1024];
            server.write_all(&chunk).await.unwrap();
            let mut buf = [0u8; 1024];
            client.read_exact(&mut buf).await.unwrap();
            received.extend_from_slice(&buf);
            assert!(
                !relay_task.is_finished(),
                "active half-closed stream was killed at step {idx}"
            );
        }

        server.shutdown().await.unwrap();
        let (c2s, s2c) = tokio::time::timeout(Duration::from_secs(2), relay_task)
            .await
            .expect("half-closed stream did not finish after second EOF")
            .unwrap()
            .unwrap();
        assert_eq!(c2s, b"stream-request".len() as u64);
        assert_eq!(s2c, 6 * 1024);
        assert_eq!(received.len(), 6 * 1024);
    }

    #[tokio::test]
    async fn real_tcp_sockets_close_stalled_fin_wait_2_after_half_close_timeout() {
        use tokio::net::TcpListener;

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();

        let origin = tokio::spawn(async move {
            let (mut sock, _) = origin_listener.accept().await.unwrap();
            let mut buf = [0u8; 2];
            sock.read_exact(&mut buf).await.unwrap();
            sock.write_all(b"ok").await.unwrap();
            sock.shutdown().await.unwrap();
            // Keep origin socket alive in FIN_WAIT_2 until EOF after relay drops out_sock.
            let mut tail = Vec::new();
            let _ = sock.read_to_end(&mut tail).await;
        });

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let (mut relay_in, _) = proxy_listener.accept().await.unwrap();
        let mut relay_out = TcpStream::connect(origin_addr).await.unwrap();

        let relay = tokio::spawn(async move {
            let short_timeout = Duration::from_millis(60);
            #[cfg(target_os = "linux")]
            let res = _copy_bidirectional(&mut relay_in, &mut relay_out, short_timeout)
                .await
                .map_err(|e| e.source)?;
            #[cfg(not(target_os = "linux"))]
            let res = copy_bidirectional_with_half_close_timeout(
                &mut relay_in,
                &mut relay_out,
                DEFAULT_TCP_RELAY_BUF_SIZE,
                DEFAULT_TCP_RELAY_BUF_SIZE,
                short_timeout,
            )
            .await
            .map(|(a, b)| a + b)
            .map_err(|e| e.source)?;
            Ok::<u64, std::io::Error>(res)
        });

        client.write_all(b"hi").await.unwrap();
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ok");

        // Client intentionally stays open in CLOSE_WAIT without calling shutdown()/drop().
        let total = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("relay hung in FIN_WAIT_2 past half-close idle timeout")
            .unwrap()
            .unwrap();
        assert_eq!(total, 4);

        origin.await.unwrap();
        drop(client);
    }
}
