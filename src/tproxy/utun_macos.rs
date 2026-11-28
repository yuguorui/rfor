//! macOS `utun` interface management, native Routing Socket / `sysctl`
//! control plane, `SystemConfiguration` (`SCDynamicStore`) network monitoring,
//! and forwarded-only PF `route-to` rules.
//!
//! Two interception modes share a single `utun` data plane:
//! - `local-traffic: true`: configures `utun` via native ioctls and installs
//!   `utun`-bound split-default routes (`0.0.0.0/1`, `128.0.0.0/1`, and `::/1`,
//!   `8000::/1` when IPv6 egress exists) plus per-family `RTF_IFSCOPE` egress
//!   default routes via `PF_ROUTE` (`RTM_ADD` / `RTM_DELETE`), with no kernel
//!   bypass or gateway host routes. Private/reserved CIDRs and `bypass-cidrs`
//!   are bypassed in userspace directly over the physical egress interface via
//!   `IP_BOUND_IF`/`IPV6_BOUND_IF`. When the `utun` descriptor closes
//!   (including on `kill -9` or crash), XNU automatically destroys `utun` and
//!   removes all split-default routes so traffic fails open immediately, while
//!   any leftover `RTF_IFSCOPE` egress default is idempotently reconciled on
//!   restart without requiring an on-disk state file.
//! - `local-traffic: false`: leaves host routes untouched and installs a
//!   `route-to (<utunX> ...)` rule inside PF anchor `rfor/<chain>`, capturing
//!   only forwarded packets arriving on non-loopback interfaces.

use anyhow::{anyhow, Context, Result};
use ipnet::{Ipv4Net, Ipv6Net};
use iprange::IpRange;
use nix::libc;
use std::ffi::{c_void, CStr};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::{Command, Output, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::Duration;
use tokio::sync::mpsc;

use crate::settings::BypassCidrs;

pub const UTUN_MTU: u16 = 1500;
const UTUN_V4_LOCAL_ADDR: Ipv4Addr = Ipv4Addr::new(198, 19, 254, 1);
const UTUN_V4_PEER: &str = "198.19.254.2";
const UTUN_V4_PEER_ADDR: Ipv4Addr = Ipv4Addr::new(198, 19, 254, 2);
const UTUN_V6_LOCAL_ADDR: Ipv6Addr = Ipv6Addr::new(0xfd72, 0x666f, 0x7200, 0, 0, 0, 0, 1);
const UTUN_V6_PEER: &str = "fd72:666f:7200::2";

const ANCHOR_PARENT: &str = "rfor";
const PF_ROUTE_RCVBUF_BYTES: libc::c_int = 256 * 1024;

const AF_SYSTEM: libc::c_int = 32;
const SYSPROTO_CONTROL: libc::c_int = 2;
const AF_SYS_CONTROL: u16 = 2;
const UTUN_OPT_IFNAME: libc::c_int = 2;
const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";
// _IOWR('N', 3, struct ctl_info) where sizeof(struct ctl_info) == 100
const CTLIOCGINFO: libc::c_ulong = 0xc0644e03;

const IP_BOUND_IF: libc::c_int = 25;
const IPV6_BOUND_IF: libc::c_int = 125;

// macOS network interface ioctl request codes (verified against MacOSX.sdk).
const SIOCSIFFLAGS: libc::c_ulong = 0x8020_6910;
const SIOCGIFFLAGS: libc::c_ulong = 0xc020_6911;
const SIOCSIFMTU: libc::c_ulong = 0x8020_6934;
const SIOCAIFADDR: libc::c_ulong = 0x8040_691a;
const SIOCAIFADDR_IN6: libc::c_ulong = 0x8080_691a;
const ND6_INFINITE_LIFETIME: u32 = 0xffff_ffff;

// macOS XNU routing socket & sysctl constants (verified against MacOSX.sdk).
const RTM_VERSION: u8 = 5;
const RTM_ADD: u8 = 0x1;
const RTM_DELETE: u8 = 0x2;
const RTM_CHANGE: u8 = 0x3;
const RTM_GET: u8 = 0x4;
const RTF_UP: i32 = 0x1;
const RTF_GATEWAY: i32 = 0x2;
const RTF_HOST: i32 = 0x4;
const RTF_REJECT: i32 = 0x8;
const RTF_STATIC: i32 = 0x800;
const RTF_BLACKHOLE: i32 = 0x1000;
const RTF_IFSCOPE: i32 = 0x0100_0000;
const RTF_DEAD: i32 = 0x2000_0000;
const RTA_DST: i32 = 0x1;
const RTA_GATEWAY: i32 = 0x2;
const RTA_NETMASK: i32 = 0x4;
const RTA_IFP: i32 = 0x10;
const RTAX_DST: usize = 0;
const RTAX_GATEWAY: usize = 1;
const RTAX_NETMASK: usize = 2;
const RTAX_IFP: usize = 4;
const RTAX_MAX: usize = 8;
const NET_RT_DUMP2: libc::c_int = 7;

static RTM_SEQ_COUNTER: AtomicI32 = AtomicI32::new(1);

fn next_rtm_seq() -> i32 {
    RTM_SEQ_COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// Default private and reserved IPv4 ranges bypassed in userspace for `local-traffic: true`.
const LOCAL_USERSPACE_BYPASS_V4: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "198.19.254.0/30",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
];

/// Default private and reserved IPv6 ranges bypassed in userspace for `local-traffic: true`.
const LOCAL_USERSPACE_BYPASS_V6: &[&str] = &[
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

const RESERVED_PF_V4: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
];

const RESERVED_PF_V6: &[&str] = &[
    "::/128",
    "::1/128",
    "100::/64",
    "2002::/16",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
    "::ffff:0:0/96",
    "::ffff:0:0:0/96",
];

/// Compiled CIDR matcher for userspace destination bypass in `local-traffic: true`.
#[derive(Debug, Clone, Default)]
pub(crate) struct BypassFilter {
    v4: IpRange<Ipv4Net>,
    v6: IpRange<Ipv6Net>,
}

impl BypassFilter {
    /// Empty filter (matches nothing; used when kernel PF already filters bypass CIDRs).
    pub(crate) fn empty() -> Self {
        Self::default()
    }

    /// Build the userspace bypass filter for `local-traffic: true` from built-in
    /// private/reserved CIDRs plus user-configured `traffic-intercept.bypass-cidrs`.
    pub(crate) fn for_local(bypass_cidrs: &BypassCidrs) -> Self {
        let mut v4 = IpRange::new();
        for raw in LOCAL_USERSPACE_BYPASS_V4
            .iter()
            .copied()
            .chain(bypass_cidrs.v4.iter().map(String::as_str))
        {
            if let Ok(net) = raw.parse::<Ipv4Net>() {
                v4.add(net.trunc());
            }
        }
        v4.simplify();

        let mut v6 = IpRange::new();
        for raw in LOCAL_USERSPACE_BYPASS_V6
            .iter()
            .copied()
            .chain(bypass_cidrs.v6.iter().map(String::as_str))
        {
            if let Ok(net) = raw.parse::<Ipv6Net>() {
                v6.add(net.trunc());
            }
        }
        v6.simplify();

        Self { v4, v6 }
    }

    /// Return `true` if `ip` should bypass `RouteTable` evaluation and go directly
    /// out the physical egress interface.
    pub(crate) fn matches(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.v4.contains(&v4),
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    self.v4.contains(&mapped)
                } else {
                    self.v6.contains(&v6)
                }
            }
        }
    }
}

#[repr(C)]
struct CtlInfo {
    ctl_id: u32,
    ctl_name: [u8; 96],
}

#[repr(C)]
struct SockaddrCtl {
    sc_len: u8,
    sc_family: u8,
    ss_sysaddr: u16,
    sc_id: u32,
    sc_unit: u32,
    sc_reserved: [u32; 5],
}

#[repr(C)]
struct IfReqMtu {
    ifr_name: [libc::c_char; libc::IFNAMSIZ],
    ifr_mtu: libc::c_int,
    _pad: [u8; 12],
}

#[repr(C)]
struct IfReqFlags {
    ifr_name: [libc::c_char; libc::IFNAMSIZ],
    ifr_flags: libc::c_short,
    _pad: [u8; 14],
}

#[repr(C)]
struct InAliasReq {
    ifra_name: [libc::c_char; libc::IFNAMSIZ],
    ifra_addr: libc::sockaddr_in,
    ifra_dstaddr: libc::sockaddr_in,
    ifra_mask: libc::sockaddr_in,
}

#[repr(C)]
struct In6AddrLifetime {
    ia6t_expire: libc::time_t,
    ia6t_preferred: libc::time_t,
    ia6t_vltime: u32,
    ia6t_pltime: u32,
}

#[repr(C)]
struct In6AliasReq {
    ifra_name: [libc::c_char; libc::IFNAMSIZ],
    ifra_addr: libc::sockaddr_in6,
    ifra_dstaddr: libc::sockaddr_in6,
    ifra_prefixmask: libc::sockaddr_in6,
    ifra_flags: libc::c_int,
    ifra_lifetime: In6AddrLifetime,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RtMetrics {
    rmx_locks: u32,
    rmx_mtu: u32,
    rmx_hopcount: u32,
    rmx_expire: i32,
    rmx_recvpipe: u32,
    rmx_sendpipe: u32,
    rmx_ssthresh: u32,
    rmx_rtt: u32,
    rmx_rttvar: u32,
    rmx_pksent: u32,
    rmx_filler: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RtMsgHdr {
    rtm_msglen: u16,
    rtm_version: u8,
    rtm_type: u8,
    rtm_index: u16,
    rtm_flags: i32,
    rtm_addrs: i32,
    rtm_pid: libc::pid_t,
    rtm_seq: i32,
    rtm_errno: i32,
    rtm_use: i32,
    rtm_inits: u32,
    rtm_rmx: RtMetrics,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RtMsgHdr2 {
    rtm_msglen: u16,
    rtm_version: u8,
    rtm_type: u8,
    rtm_index: u16,
    rtm_flags: i32,
    rtm_addrs: i32,
    rtm_refcnt: i32,
    rtm_parentflags: i32,
    rtm_reserved: i32,
    rtm_use: i32,
    rtm_inits: u32,
    rtm_rmx: RtMetrics,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SockaddrDl {
    sdl_len: u8,
    sdl_family: u8,
    sdl_index: u16,
    sdl_type: u8,
    sdl_nlen: u8,
    sdl_alen: u8,
    sdl_slen: u8,
    sdl_data: [u8; 12],
}

/// Routes managed via the `PF_ROUTE` socket in `local-traffic: true` mode:
/// - `utun`-bound split-default routes (`0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1`)
///   which XNU removes automatically when `utun` closes.
/// - Per-family interface-scoped default routes (`RTF_IFSCOPE`) on the physical
///   egress interface, required by XNU so outbound sockets bound with
///   `IP_BOUND_IF`/`IPV6_BOUND_IF` resolve a route while split-default routes
///   point at `utun`. No kernel bypass or gateway host routes are installed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum InstalledRoute {
    InetInterface {
        net: Ipv4Net,
        iface: String,
        ifindex: u32,
    },
    Inet6Interface {
        net: Ipv6Net,
        iface: String,
        ifindex: u32,
    },
    InetScopedDefault {
        ifindex: u32,
        gateway: Ipv4Addr,
    },
    Inet6ScopedDefault {
        ifindex: u32,
        gateway: Ipv6Addr,
    },
}

#[derive(Debug, Default)]
struct ActiveState {
    local_traffic: bool,
    utun_name: String,
    egress: Option<EgressInfo>,
    egress_v4_ifindex: Option<u32>,
    egress_v6_ifindex: Option<u32>,
    installed_routes: Vec<InstalledRoute>,
    pf_anchor: Option<String>,
    pf_token: Option<String>,
    pf_tables: Option<(Vec<String>, Vec<String>)>,
}

static ACTIVE_STATE: RwLock<Option<ActiveState>> = RwLock::new(None);
static ROUTE_OP_LOCK: Mutex<()> = Mutex::new(());

/// Return the egress interface index to bind outbound sockets onto when
/// `local-traffic: true` split-default routes are active.
pub(crate) fn egress_ifindex(is_ipv4: bool) -> Option<u32> {
    let guard = ACTIVE_STATE
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let state = guard.as_ref()?;
    if !state.local_traffic {
        return None;
    }
    if is_ipv4 {
        state.egress_v4_ifindex
    } else {
        state.egress_v6_ifindex
    }
}

/// Return both IPv4 and IPv6 egress interface indices currently configured for `local-traffic: true`.
pub(crate) fn current_egress_ifindices() -> (Option<u32>, Option<u32>) {
    let guard = ACTIVE_STATE
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Some(state) = guard.as_ref() else {
        return (None, None);
    };
    if !state.local_traffic {
        return (None, None);
    }
    (state.egress_v4_ifindex, state.egress_v6_ifindex)
}

/// Pin outbound sockets to `iface_name` via `IP_BOUND_IF`/`IPV6_BOUND_IF`
/// when running without `utun` (for example, a local upstream SOCKS5
/// instance running alongside `local-traffic: true` split-default routes).
pub(crate) fn configure_manual_egress(iface_name: &str) -> Result<()> {
    let ifindex = nix::net::if_::if_nametoindex(iface_name)
        .with_context(|| format!("failed to resolve egress interface '{}'", iface_name))?;
    let state = ActiveState {
        local_traffic: true,
        utun_name: String::new(),
        egress: None,
        egress_v4_ifindex: Some(ifindex),
        egress_v6_ifindex: Some(ifindex),
        installed_routes: Vec::new(),
        pf_anchor: None,
        pf_token: None,
        pf_tables: None,
    };
    *ACTIVE_STATE
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(state);
    Ok(())
}

/// Bind a socket to `ifindex` via `IP_BOUND_IF` or `IPV6_BOUND_IF` so packets
/// bypass the `utun` split-default routes.
pub(crate) fn bind_socket_to_ifindex(
    sockfd: i32,
    is_ipv4: bool,
    ifindex: u32,
) -> std::io::Result<()> {
    let (level, option) = if is_ipv4 {
        (libc::IPPROTO_IP, IP_BOUND_IF)
    } else {
        (libc::IPPROTO_IPV6, IPV6_BOUND_IF)
    };
    let ret = unsafe {
        libc::setsockopt(
            sockfd,
            level,
            option,
            &ifindex as *const u32 as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn parse_utun_unit(name: &str) -> Result<u32> {
    let suffix = name
        .strip_prefix("utun")
        .ok_or_else(|| anyhow!("invalid utun-name '{}': expected format utun<N>", name))?;
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return Err(anyhow!(
            "invalid utun-name '{}': expected format utun<N>",
            name
        ));
    }
    let unit: u32 = suffix
        .parse()
        .with_context(|| format!("invalid utun unit number in '{}'", name))?;
    unit.checked_add(1)
        .ok_or_else(|| anyhow!("utun unit number overflow in '{}'", name))
}

pub(crate) fn set_nonblocking_cloexec(fd: i32) -> std::io::Result<()> {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd_flags = libc::fcntl(fd, libc::F_GETFD);
        if fd_flags < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn open_utun(requested_name: Option<&str>) -> Result<(OwnedFd, String)> {
    let sc_unit = match requested_name {
        Some(name) => parse_utun_unit(name)?,
        None => 0,
    };

    let raw_fd = unsafe { libc::socket(AF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to create AF_SYSTEM utun socket");
    }
    // Wrap immediately so Drop closes the descriptor on any error below.
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut info = CtlInfo {
        ctl_id: 0,
        ctl_name: [0; 96],
    };
    info.ctl_name[..UTUN_CONTROL_NAME.len()].copy_from_slice(UTUN_CONTROL_NAME);

    let ioctl_ret = unsafe { libc::ioctl(owned_fd.as_raw_fd(), CTLIOCGINFO, &mut info) };
    if ioctl_ret < 0 {
        return Err(std::io::Error::last_os_error())
            .context("CTLIOCGINFO failed for com.apple.net.utun_control");
    }

    let addr = SockaddrCtl {
        sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
        sc_family: AF_SYSTEM as u8,
        ss_sysaddr: AF_SYS_CONTROL,
        sc_id: info.ctl_id,
        sc_unit,
        sc_reserved: [0; 5],
    };

    let conn_ret = unsafe {
        libc::connect(
            owned_fd.as_raw_fd(),
            &addr as *const SockaddrCtl as *const libc::sockaddr,
            std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
        )
    };
    if conn_ret < 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to connect utun control socket");
    }

    let mut ifname_buf = [0u8; 64];
    let mut ifname_len = ifname_buf.len() as libc::socklen_t;
    let opt_ret = unsafe {
        libc::getsockopt(
            owned_fd.as_raw_fd(),
            SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            ifname_buf.as_mut_ptr() as *mut libc::c_void,
            &mut ifname_len,
        )
    };
    if opt_ret < 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to query utun interface name (UTUN_OPT_IFNAME)");
    }

    let used_len = (ifname_len as usize).min(ifname_buf.len());
    let ifname = CStr::from_bytes_until_nul(&ifname_buf[..used_len])
        .ok()
        .and_then(|s| s.to_str().ok())
        .map(str::to_owned)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("kernel returned invalid utun interface name"))?;

    set_nonblocking_cloexec(owned_fd.as_raw_fd()).context("failed to configure utun fd flags")?;

    Ok((owned_fd, ifname))
}

fn encode_ifname(name: &str) -> Result<[libc::c_char; libc::IFNAMSIZ]> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ {
        return Err(anyhow!("invalid interface name '{}'", name));
    }
    let mut buf = [0 as libc::c_char; libc::IFNAMSIZ];
    for (dst, &b) in buf.iter_mut().zip(bytes.iter()) {
        *dst = b as libc::c_char;
    }
    Ok(buf)
}

fn make_sockaddr_in(ip: Ipv4Addr) -> libc::sockaddr_in {
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
    sa.sin_family = libc::AF_INET as libc::sa_family_t;
    sa.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(ip.octets()),
    };
    sa
}

fn make_sockaddr_in6(ip: Ipv6Addr) -> libc::sockaddr_in6 {
    let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    sa.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
    sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    sa.sin6_addr = libc::in6_addr {
        s6_addr: ip.octets(),
    };
    sa
}

fn make_sockaddr_dl(iface: &str, ifindex: u32) -> Result<SockaddrDl> {
    let bytes = iface.as_bytes();
    if bytes.len() > 12 {
        return Err(anyhow!(
            "interface name '{}' exceeds sockaddr_dl sdl_data capacity",
            iface
        ));
    }
    let mut sdl = SockaddrDl {
        sdl_len: std::mem::size_of::<SockaddrDl>() as u8,
        sdl_family: libc::AF_LINK as u8,
        sdl_index: u16::try_from(ifindex)
            .with_context(|| format!("ifindex {} out of u16 range", ifindex))?,
        sdl_type: 0,
        sdl_nlen: bytes.len() as u8,
        sdl_alen: 0,
        sdl_slen: 0,
        sdl_data: [0; 12],
    };
    sdl.sdl_data[..bytes.len()].copy_from_slice(bytes);
    Ok(sdl)
}

fn open_ioctl_socket(family: libc::c_int) -> Result<OwnedFd> {
    let raw_fd = unsafe { libc::socket(family, libc::SOCK_DGRAM, 0) };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error()).context("failed to open ioctl control socket");
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

fn configure_utun_interface(utun_name: &str, disable_ipv6: bool) -> Result<()> {
    let ifname = encode_ifname(utun_name)?;
    let fd4 = open_ioctl_socket(libc::AF_INET)?;

    let mut alias4 = InAliasReq {
        ifra_name: ifname,
        ifra_addr: make_sockaddr_in(UTUN_V4_LOCAL_ADDR),
        ifra_dstaddr: make_sockaddr_in(UTUN_V4_PEER_ADDR),
        ifra_mask: make_sockaddr_in(Ipv4Addr::new(255, 255, 255, 255)),
    };
    if unsafe { libc::ioctl(fd4.as_raw_fd(), SIOCAIFADDR, &mut alias4) } < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("SIOCAIFADDR failed on {}", utun_name));
    }

    let mut mtu_req = IfReqMtu {
        ifr_name: ifname,
        ifr_mtu: UTUN_MTU as libc::c_int,
        _pad: [0; 12],
    };
    if unsafe { libc::ioctl(fd4.as_raw_fd(), SIOCSIFMTU, &mut mtu_req) } < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("SIOCSIFMTU failed on {}", utun_name));
    }

    let mut flags_req = IfReqFlags {
        ifr_name: ifname,
        ifr_flags: 0,
        _pad: [0; 14],
    };
    if unsafe { libc::ioctl(fd4.as_raw_fd(), SIOCGIFFLAGS, &mut flags_req) } < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("SIOCGIFFLAGS failed on {}", utun_name));
    }
    flags_req.ifr_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    if unsafe { libc::ioctl(fd4.as_raw_fd(), SIOCSIFFLAGS, &mut flags_req) } < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("SIOCSIFFLAGS failed on {}", utun_name));
    }

    if !disable_ipv6 {
        let fd6 = open_ioctl_socket(libc::AF_INET6)?;
        let mut alias6 = In6AliasReq {
            ifra_name: ifname,
            ifra_addr: make_sockaddr_in6(UTUN_V6_LOCAL_ADDR),
            ifra_dstaddr: unsafe { std::mem::zeroed() },
            ifra_prefixmask: make_sockaddr_in6(Ipv6Addr::new(
                0xffff, 0xffff, 0xffff, 0xffff, 0, 0, 0, 0,
            )),
            ifra_flags: 0,
            ifra_lifetime: In6AddrLifetime {
                ia6t_expire: 0,
                ia6t_preferred: 0,
                ia6t_vltime: ND6_INFINITE_LIFETIME,
                ia6t_pltime: ND6_INFINITE_LIFETIME,
            },
        };
        if unsafe { libc::ioctl(fd6.as_raw_fd(), SIOCAIFADDR_IN6, &mut alias6) } < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("SIOCAIFADDR_IN6 failed on {}", utun_name));
        }
    }

    Ok(())
}

// XNU routing socket messages align appended sockaddrs to 4 bytes (`sizeof(uint32_t)`).
fn rt_roundup(sa_len: usize) -> usize {
    if sa_len == 0 {
        4
    } else {
        (sa_len + 3) & !3
    }
}

fn push_struct_padded<T: Copy>(buf: &mut Vec<u8>, value: &T, sa_len: usize) {
    let raw = unsafe { std::slice::from_raw_parts((value as *const T).cast::<u8>(), sa_len) };
    buf.extend_from_slice(raw);
    let padded = rt_roundup(sa_len);
    if padded > sa_len {
        buf.resize(buf.len() + (padded - sa_len), 0);
    }
}

fn make_sockaddr_in6_xnu_gateway(ip: Ipv6Addr, ifindex: u32) -> libc::sockaddr_in6 {
    let mut octets = ip.octets();
    // XNU expects the interface scope ID embedded in bytes 2..4 (big-endian)
    // of link-local IPv6 addresses passed over PF_ROUTE.
    if octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80 {
        let scope = (ifindex as u16).to_be_bytes();
        octets[2] = scope[0];
        octets[3] = scope[1];
    }
    make_sockaddr_in6(Ipv6Addr::from(octets))
}

fn parse_v6_gateway_addr(raw: &str) -> Option<Ipv6Addr> {
    let stripped = raw.split('%').next().unwrap_or(raw);
    stripped.parse::<Ipv6Addr>().ok()
}

fn build_rtm_route_message(route: &InstalledRoute, op: u8, pid: i32, seq: i32) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(256);
    let hdr_len = std::mem::size_of::<RtMsgHdr>();
    buf.resize(hdr_len, 0);

    let (ifindex, flags, addrs) = match route {
        InstalledRoute::InetInterface {
            net,
            iface,
            ifindex,
        } => {
            let include_gateway = op == RTM_ADD;
            let dst = make_sockaddr_in(net.network());
            let mask = make_sockaddr_in(net.netmask());
            push_struct_padded(&mut buf, &dst, std::mem::size_of::<libc::sockaddr_in>());
            if include_gateway {
                let gw = make_sockaddr_dl(iface, *ifindex)?;
                push_struct_padded(&mut buf, &gw, std::mem::size_of::<SockaddrDl>());
            }
            push_struct_padded(&mut buf, &mask, std::mem::size_of::<libc::sockaddr_in>());
            (
                *ifindex,
                RTF_UP | RTF_STATIC,
                if include_gateway {
                    RTA_DST | RTA_GATEWAY | RTA_NETMASK
                } else {
                    RTA_DST | RTA_NETMASK
                },
            )
        }
        InstalledRoute::Inet6Interface {
            net,
            iface,
            ifindex,
        } => {
            let include_gateway = op == RTM_ADD;
            let dst = make_sockaddr_in6(net.network());
            let mask = make_sockaddr_in6(net.netmask());
            push_struct_padded(&mut buf, &dst, std::mem::size_of::<libc::sockaddr_in6>());
            if include_gateway {
                let gw = make_sockaddr_dl(iface, *ifindex)?;
                push_struct_padded(&mut buf, &gw, std::mem::size_of::<SockaddrDl>());
            }
            push_struct_padded(&mut buf, &mask, std::mem::size_of::<libc::sockaddr_in6>());
            (
                *ifindex,
                RTF_UP | RTF_STATIC,
                if include_gateway {
                    RTA_DST | RTA_GATEWAY | RTA_NETMASK
                } else {
                    RTA_DST | RTA_NETMASK
                },
            )
        }
        InstalledRoute::InetScopedDefault { ifindex, gateway } => {
            let dst = make_sockaddr_in(Ipv4Addr::UNSPECIFIED);
            let gw = make_sockaddr_in(*gateway);
            let mask = make_sockaddr_in(Ipv4Addr::UNSPECIFIED);
            push_struct_padded(&mut buf, &dst, std::mem::size_of::<libc::sockaddr_in>());
            push_struct_padded(&mut buf, &gw, std::mem::size_of::<libc::sockaddr_in>());
            push_struct_padded(&mut buf, &mask, std::mem::size_of::<libc::sockaddr_in>());
            (
                *ifindex,
                RTF_UP | RTF_GATEWAY | RTF_STATIC | RTF_IFSCOPE,
                RTA_DST | RTA_GATEWAY | RTA_NETMASK,
            )
        }
        InstalledRoute::Inet6ScopedDefault { ifindex, gateway } => {
            let dst = make_sockaddr_in6(Ipv6Addr::UNSPECIFIED);
            let gw = make_sockaddr_in6_xnu_gateway(*gateway, *ifindex);
            let mask = make_sockaddr_in6(Ipv6Addr::UNSPECIFIED);
            push_struct_padded(&mut buf, &dst, std::mem::size_of::<libc::sockaddr_in6>());
            push_struct_padded(&mut buf, &gw, std::mem::size_of::<libc::sockaddr_in6>());
            push_struct_padded(&mut buf, &mask, std::mem::size_of::<libc::sockaddr_in6>());
            (
                *ifindex,
                RTF_UP | RTF_GATEWAY | RTF_STATIC | RTF_IFSCOPE,
                RTA_DST | RTA_GATEWAY | RTA_NETMASK,
            )
        }
    };

    let hdr = RtMsgHdr {
        rtm_msglen: u16::try_from(buf.len()).context("routing message length overflow")?,
        rtm_version: RTM_VERSION,
        rtm_type: op,
        rtm_index: u16::try_from(ifindex).unwrap_or(0),
        rtm_flags: flags,
        rtm_addrs: addrs,
        rtm_pid: pid,
        rtm_seq: seq,
        rtm_errno: 0,
        rtm_use: 0,
        rtm_inits: 0,
        rtm_rmx: RtMetrics::default(),
    };
    let hdr_bytes = unsafe { std::slice::from_raw_parts((&hdr as *const RtMsgHdr).cast::<u8>(), hdr_len) };
    buf[..hdr_len].copy_from_slice(hdr_bytes);
    Ok(buf)
}

fn open_pf_route_blocking_socket(loopback: bool) -> Result<OwnedFd> {
    let raw_fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error()).context("failed to open PF_ROUTE socket");
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let val: libc::c_int = if loopback { 1 } else { 0 };
    let _ = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_USELOOPBACK,
            (&val as *const libc::c_int).cast(),
            std::mem::size_of_val(&val) as libc::socklen_t,
        )
    };
    let tv = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    let _ = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            std::mem::size_of_val(&tv) as libc::socklen_t,
        )
    };
    Ok(fd)
}

fn send_rtm_route_op(route: &InstalledRoute, op: u8) -> std::io::Result<()> {
    let fd = open_pf_route_blocking_socket(false)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
    let pid = std::process::id() as libc::pid_t;
    let seq = next_rtm_seq();
    let msg = build_rtm_route_message(route, op, pid, seq)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;

    loop {
        let written = unsafe { libc::write(fd.as_raw_fd(), msg.as_ptr().cast(), msg.len()) };
        if written < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if written as usize != msg.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "short write on PF_ROUTE socket",
            ));
        }
        return Ok(());
    }
}

fn build_rtm_get_message(dst: IpAddr, pid: i32, seq: i32) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(256);
    let hdr_len = std::mem::size_of::<RtMsgHdr>();
    buf.resize(hdr_len, 0);

    match dst {
        IpAddr::V4(v4) => {
            let sa = make_sockaddr_in(v4);
            push_struct_padded(&mut buf, &sa, std::mem::size_of::<libc::sockaddr_in>());
        }
        IpAddr::V6(v6) => {
            let sa = make_sockaddr_in6(v6);
            push_struct_padded(&mut buf, &sa, std::mem::size_of::<libc::sockaddr_in6>());
        }
    }

    let ifp = SockaddrDl {
        sdl_len: std::mem::size_of::<SockaddrDl>() as u8,
        sdl_family: libc::AF_LINK as u8,
        ..Default::default()
    };
    push_struct_padded(&mut buf, &ifp, std::mem::size_of::<SockaddrDl>());

    let hdr = RtMsgHdr {
        rtm_msglen: u16::try_from(buf.len()).context("RTM_GET length overflow")?,
        rtm_version: RTM_VERSION,
        rtm_type: RTM_GET,
        rtm_index: 0,
        rtm_flags: RTF_UP | RTF_HOST,
        rtm_addrs: RTA_DST | RTA_IFP,
        rtm_pid: pid,
        rtm_seq: seq,
        rtm_errno: 0,
        rtm_use: 0,
        rtm_inits: 0,
        rtm_rmx: RtMetrics::default(),
    };
    let hdr_bytes = unsafe { std::slice::from_raw_parts((&hdr as *const RtMsgHdr).cast::<u8>(), hdr_len) };
    buf[..hdr_len].copy_from_slice(hdr_bytes);
    Ok(buf)
}

fn parse_rt_sockaddrs(body: &[u8], addrs_mask: i32) -> [Option<&[u8]>; RTAX_MAX] {
    let mut out = [None; RTAX_MAX];
    let mut off = 0usize;
    for (idx, slot) in out.iter_mut().enumerate() {
        if (addrs_mask & (1 << idx)) == 0 {
            continue;
        }
        if off >= body.len() {
            break;
        }
        let sa_len = body[off] as usize;
        let step = rt_roundup(sa_len);
        if off + step > body.len() {
            break;
        }
        *slot = Some(&body[off..off + step]);
        off += step;
    }
    out
}

fn route_lookup_ifindex(dst: IpAddr) -> Option<u32> {
    let fd = open_pf_route_blocking_socket(true).ok()?;
    let pid = std::process::id() as libc::pid_t;
    let seq = next_rtm_seq();
    let req = build_rtm_get_message(dst, pid, seq).ok()?;

    let written = unsafe { libc::write(fd.as_raw_fd(), req.as_ptr().cast(), req.len()) };
    if written < 0 || written as usize != req.len() {
        return None;
    }

    let hdr_len = std::mem::size_of::<RtMsgHdr>();
    let mut buf = [0u8; 2048];
    for _ in 0..32 {
        let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        let n = n as usize;
        if n < hdr_len {
            continue;
        }
        let hdr = unsafe { ptr::read_unaligned(buf.as_ptr().cast::<RtMsgHdr>()) };
        if hdr.rtm_version != RTM_VERSION
            || hdr.rtm_type != RTM_GET
            || hdr.rtm_pid != pid
            || hdr.rtm_seq != seq
        {
            continue;
        }
        if hdr.rtm_errno != 0 {
            return None;
        }
        if hdr.rtm_index != 0 {
            return Some(hdr.rtm_index as u32);
        }
        let msg_end = (hdr.rtm_msglen as usize).min(n);
        if msg_end > hdr_len {
            let addrs = parse_rt_sockaddrs(&buf[hdr_len..msg_end], hdr.rtm_addrs);
            if let Some(ifp_slice) = addrs[RTAX_IFP] {
                if ifp_slice.len() >= std::mem::size_of::<SockaddrDl>()
                    && ifp_slice[1] == libc::AF_LINK as u8
                {
                    let sdl = unsafe { ptr::read_unaligned(ifp_slice.as_ptr().cast::<SockaddrDl>()) };
                    if sdl.sdl_index != 0 {
                        return Some(sdl.sdl_index as u32);
                    }
                }
            }
        }
        return None;
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EgressInfo {
    v4_ifname: String,
    v4_ifindex: u32,
    v4_gateway: Option<String>,
    v6_ifname: Option<String>,
    v6_ifindex: Option<u32>,
    v6_gateway: Option<String>,
}

fn is_usable_v4_gateway(gw: &str) -> bool {
    gw.parse::<Ipv4Addr>().is_ok()
}

fn is_usable_v6_gateway(gw: &str) -> bool {
    !gw.is_empty() && !gw.starts_with("link#")
}

fn interface_is_online_v4(ifname: &str) -> bool {
    use nix::net::if_::InterfaceFlags;
    use nix::sys::socket::{AddressFamily, SockaddrLike};

    let Ok(addrs) = nix::ifaddrs::getifaddrs() else {
        return false;
    };
    for interface in addrs {
        if interface.interface_name != ifname {
            continue;
        }
        if !interface
            .flags
            .contains(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING)
        {
            continue;
        }
        let Some(address) = interface.address else {
            continue;
        };
        if address.family() == Some(AddressFamily::Inet) {
            if let Some(addr) = address.as_sockaddr_in() {
                let ip = addr.ip();
                if !ip.is_unspecified()
                    && !ip.is_link_local()
                    && (!ip.is_loopback() || ifname == "lo0")
                {
                    return true;
                }
            }
        }
    }
    false
}

fn interface_is_online_v6(ifname: &str) -> bool {
    use nix::net::if_::InterfaceFlags;
    use nix::sys::socket::{AddressFamily, SockaddrLike};

    let Ok(addrs) = nix::ifaddrs::getifaddrs() else {
        return false;
    };
    for interface in addrs {
        if interface.interface_name != ifname {
            continue;
        }
        if !interface
            .flags
            .contains(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING)
        {
            continue;
        }
        let Some(address) = interface.address else {
            continue;
        };
        if address.family() == Some(AddressFamily::Inet6) {
            if let Some(addr) = address.as_sockaddr_in6() {
                let ip = addr.ip();
                let is_link_local = (ip.segments()[0] & 0xffc0) == 0xfe80;
                if !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !is_link_local
                    && (!ip.is_loopback() || ifname == "lo0")
                {
                    return true;
                }
            }
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DefaultRouteEntry {
    gateway: String,
    iface: String,
    ifindex: u32,
    is_ifscope: bool,
}

fn ifindex_to_name(ifindex: u32) -> Option<String> {
    if ifindex == 0 {
        return None;
    }
    let mut buf = [0 as libc::c_char; libc::IFNAMSIZ];
    let ptr = unsafe { libc::if_indextoname(ifindex, buf.as_mut_ptr()) };
    if ptr.is_null() {
        return None;
    }
    let cstr = unsafe { CStr::from_ptr(buf.as_ptr()) };
    cstr.to_str().ok().map(str::to_owned)
}

fn is_zero_netmask(mask: Option<&[u8]>, family: libc::c_int) -> bool {
    let Some(bytes) = mask else {
        return true;
    };
    if bytes.is_empty() {
        return true;
    }
    let sa_len = bytes[0] as usize;
    if sa_len == 0 {
        return true;
    }
    let usable = sa_len.min(bytes.len());
    match family {
        libc::AF_INET => {
            if usable <= 4 {
                true
            } else {
                bytes[4..usable.min(8)].iter().all(|&b| b == 0)
            }
        }
        libc::AF_INET6 => {
            if usable <= 8 {
                true
            } else {
                bytes[8..usable.min(24)].iter().all(|&b| b == 0)
            }
        }
        _ => false,
    }
}

fn decode_ipv6_from_xnu_sockaddr(sa: &[u8], iface: &str) -> Option<String> {
    if sa.len() < std::mem::size_of::<libc::sockaddr_in6>() || sa[1] != libc::AF_INET6 as u8 {
        return None;
    }
    let sin6 = unsafe { ptr::read_unaligned(sa.as_ptr().cast::<libc::sockaddr_in6>()) };
    let mut octets = sin6.sin6_addr.s6_addr;
    // XNU embeds the interface scope ID into bytes 2..4 of link-local IPv6
    // addresses inside kernel routing tables (e.g. fe80:0007::1).
    let is_link_local = octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80;
    if is_link_local {
        octets[2] = 0;
        octets[3] = 0;
        let addr = Ipv6Addr::from(octets);
        if addr == Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0) {
            return None;
        }
        Some(format!("{}%{}", addr, iface))
    } else {
        let addr = Ipv6Addr::from(octets);
        if addr.is_unspecified() {
            None
        } else {
            Some(addr.to_string())
        }
    }
}

fn parse_rt_dump2_default_routes(
    buf: &[u8],
    family: libc::c_int,
    resolve_ifname: impl Fn(u32) -> Option<String>,
) -> Vec<DefaultRouteEntry> {
    let hdr_len = std::mem::size_of::<RtMsgHdr2>();
    let mut out = Vec::new();
    let mut off = 0usize;

    while off + hdr_len <= buf.len() {
        let hdr = unsafe { ptr::read_unaligned(buf.as_ptr().add(off).cast::<RtMsgHdr2>()) };
        let msglen = hdr.rtm_msglen as usize;
        if msglen < hdr_len || off + msglen > buf.len() {
            break;
        }
        let body = &buf[off + hdr_len..off + msglen];
        off += msglen;

        if hdr.rtm_version != RTM_VERSION {
            continue;
        }
        if (hdr.rtm_flags & RTF_UP) == 0
            || (hdr.rtm_flags & (RTF_REJECT | RTF_BLACKHOLE | RTF_DEAD)) != 0
        {
            continue;
        }
        if (hdr.rtm_flags & RTF_HOST) != 0 {
            continue;
        }

        let addrs = parse_rt_sockaddrs(body, hdr.rtm_addrs);
        let Some(dst) = addrs[RTAX_DST] else {
            continue;
        };
        if !is_zero_netmask(addrs[RTAX_NETMASK], family) {
            continue;
        }

        let is_default_dst = match family {
            libc::AF_INET => {
                dst.len() >= std::mem::size_of::<libc::sockaddr_in>()
                    && dst[1] == libc::AF_INET as u8
                    && {
                        let sin =
                            unsafe { ptr::read_unaligned(dst.as_ptr().cast::<libc::sockaddr_in>()) };
                        sin.sin_addr.s_addr == 0
                    }
            }
            libc::AF_INET6 => {
                dst.len() >= std::mem::size_of::<libc::sockaddr_in6>()
                    && dst[1] == libc::AF_INET6 as u8
                    && {
                        let sin6 = unsafe {
                            ptr::read_unaligned(dst.as_ptr().cast::<libc::sockaddr_in6>())
                        };
                        sin6.sin6_addr.s6_addr == [0u8; 16]
                    }
            }
            _ => false,
        };
        if !is_default_dst {
            continue;
        }

        let ifindex = hdr.rtm_index as u32;
        let Some(iface) = resolve_ifname(ifindex) else {
            continue;
        };
        let Some(gw_slice) = addrs[RTAX_GATEWAY] else {
            continue;
        };
        let gateway = match family {
            libc::AF_INET => {
                if gw_slice.len() < std::mem::size_of::<libc::sockaddr_in>()
                    || gw_slice[1] != libc::AF_INET as u8
                {
                    continue;
                }
                let sin =
                    unsafe { ptr::read_unaligned(gw_slice.as_ptr().cast::<libc::sockaddr_in>()) };
                Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes()).to_string()
            }
            libc::AF_INET6 => match decode_ipv6_from_xnu_sockaddr(gw_slice, &iface) {
                Some(gw) => gw,
                None => continue,
            },
            _ => continue,
        };

        out.push(DefaultRouteEntry {
            gateway,
            iface,
            ifindex,
            is_ifscope: (hdr.rtm_flags & RTF_IFSCOPE) != 0,
        });
    }

    out
}

fn list_default_routes_sysctl(family: libc::c_int) -> Result<Vec<DefaultRouteEntry>> {
    let mut mib: [libc::c_int; 6] = [libc::CTL_NET, libc::PF_ROUTE, 0, family, NET_RT_DUMP2, 0];
    for _ in 0..3 {
        let mut needed: libc::size_t = 0;
        let ret = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                ptr::null_mut(),
                &mut needed,
                ptr::null_mut(),
                0,
            )
        };
        if ret < 0 {
            return Err(std::io::Error::last_os_error())
                .context("sysctl(NET_RT_DUMP2) size query failed");
        }
        if needed == 0 {
            return Ok(Vec::new());
        }
        let alloc_len = needed.saturating_add(needed / 4).saturating_add(4096);
        let mut buf = vec![0u8; alloc_len];
        let mut actual_len = alloc_len;
        let ret = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                buf.as_mut_ptr().cast(),
                &mut actual_len,
                ptr::null_mut(),
                0,
            )
        };
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOMEM) {
                continue;
            }
            return Err(err).context("sysctl(NET_RT_DUMP2) dump failed");
        }
        buf.truncate(actual_len);
        return Ok(parse_rt_dump2_default_routes(&buf, family, ifindex_to_name));
    }
    Err(anyhow!(
        "sysctl(NET_RT_DUMP2) repeatedly returned ENOMEM while dumping routing table"
    ))
}

fn select_default_route<'a, F>(
    entries: &'a [DefaultRouteEntry],
    override_if: Option<&str>,
    utun_name: &str,
    is_usable_gw: fn(&str) -> bool,
    iface_online: F,
) -> Option<&'a DefaultRouteEntry>
where
    F: Fn(&str) -> bool,
{
    match override_if {
        Some(ifname) => {
            // Prefer the unscoped global default on `ifname` so an unrelated or
            // stale `IFSCOPE` duplicate never shadows the active DHCP/RA gateway.
            entries
                .iter()
                .find(|e| {
                    !e.is_ifscope
                        && e.iface == ifname
                        && is_usable_gw(&e.gateway)
                        && iface_online(&e.iface)
                })
                .or_else(|| {
                    entries.iter().find(|e| {
                        e.is_ifscope
                            && e.iface == ifname
                            && is_usable_gw(&e.gateway)
                            && iface_online(&e.iface)
                    })
                })
        }
        None => entries.iter().find(|e| {
            !e.is_ifscope
                && e.iface != utun_name
                && is_usable_gw(&e.gateway)
                && iface_online(&e.iface)
        }),
    }
}

fn detect_egress_optional(
    override_if: Option<&str>,
    utun_name: &str,
    disable_ipv6: bool,
) -> Result<Option<EgressInfo>> {
    if let Some(ifname) = override_if {
        if ifname == utun_name {
            return Err(anyhow!(
                "egress interface '{}' cannot be the rfor utun device itself",
                ifname
            ));
        }
        if !interface_is_online_v4(ifname) {
            return Ok(None);
        }
    }

    let v4_entries = list_default_routes_sysctl(libc::AF_INET)?;
    let Some(v4_entry) = select_default_route(
        &v4_entries,
        override_if,
        utun_name,
        is_usable_v4_gateway,
        interface_is_online_v4,
    ) else {
        return Ok(None);
    };

    let v4_ifname = v4_entry.iface.clone();
    let v4_ifindex = v4_entry.ifindex;
    let v4_gateway = Some(v4_entry.gateway.clone());

    let (v6_ifname, v6_ifindex, v6_gateway) = if !disable_ipv6 {
        match list_default_routes_sysctl(libc::AF_INET6) {
            Ok(v6_entries) => match select_default_route(
                &v6_entries,
                override_if,
                utun_name,
                is_usable_v6_gateway,
                interface_is_online_v6,
            ) {
                Some(entry) => (
                    Some(entry.iface.clone()),
                    Some(entry.ifindex),
                    Some(entry.gateway.clone()),
                ),
                None => (None, None, None),
            },
            Err(err) => {
                tracing::debug!("IPv6 routing table dump failed: {:#}", err);
                (None, None, None)
            }
        }
    } else {
        (None, None, None)
    };

    Ok(Some(EgressInfo {
        v4_ifname,
        v4_ifindex,
        v4_gateway,
        v6_ifname,
        v6_ifindex,
        v6_gateway,
    }))
}

fn split_default_probe_ip(route: &InstalledRoute) -> Option<IpAddr> {
    match route {
        InstalledRoute::InetInterface { net, .. } => {
            if net.addr() == Ipv4Addr::new(0, 0, 0, 0) {
                Some(IpAddr::V4(Ipv4Addr::new(1, 0, 0, 0)))
            } else {
                Some(IpAddr::V4(Ipv4Addr::new(128, 0, 0, 1)))
            }
        }
        InstalledRoute::Inet6Interface { net, .. } => {
            if net.addr() == Ipv6Addr::UNSPECIFIED {
                Some(IpAddr::V6(Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 1)))
            } else {
                Some(IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 1)))
            }
        }
        InstalledRoute::InetScopedDefault { .. } | InstalledRoute::Inet6ScopedDefault { .. } => {
            None
        }
    }
}

fn ensure_split_default_route(
    route: InstalledRoute,
    utun_ifindex: u32,
    existing_owned: &[InstalledRoute],
    newly_added: &mut Vec<InstalledRoute>,
    desired_owned: &mut Vec<InstalledRoute>,
) -> Result<()> {
    let healthy = split_default_probe_ip(&route)
        .map(|ip| route_lookup_ifindex(ip) == Some(utun_ifindex))
        .unwrap_or(false);

    // Make-before-break: if our utun split-default route is already active and
    // healthy in the kernel, keep it in place across egress interface switches
    // so new connections never leak directly during the transition.
    if existing_owned.contains(&route) && healthy {
        desired_owned.push(route);
        return Ok(());
    }

    match send_rtm_route_op(&route, RTM_ADD) {
        Ok(()) => {
            newly_added.push(route.clone());
            desired_owned.push(route);
            Ok(())
        }
        Err(err) if err.raw_os_error() == Some(libc::EEXIST) && healthy => {
            desired_owned.push(route);
            Ok(())
        }
        Err(err) => Err(err).with_context(|| format!("RTM_ADD failed for {:?}", route)),
    }
}

fn delete_routes(routes: &[InstalledRoute]) {
    for route in routes.iter().rev() {
        if let Err(err) = send_rtm_route_op(route, RTM_DELETE) {
            if err.raw_os_error() != Some(libc::ESRCH) {
                tracing::warn!("RTM_DELETE failed for {:?}: {}", route, err);
            }
        }
    }
}

fn ensure_local_split_default_routes(
    utun_name: &str,
    egress: &EgressInfo,
    existing_owned: &[InstalledRoute],
    newly_added: &mut Vec<InstalledRoute>,
    desired_owned: &mut Vec<InstalledRoute>,
) -> Result<()> {
    let utun_ifindex = nix::net::if_::if_nametoindex(utun_name)
        .with_context(|| format!("failed to resolve utun interface index for '{}'", utun_name))?;

    for net in [
        Ipv4Net::new(Ipv4Addr::new(0, 0, 0, 0), 1).expect("valid 0.0.0.0/1"),
        Ipv4Net::new(Ipv4Addr::new(128, 0, 0, 0), 1).expect("valid 128.0.0.0/1"),
    ] {
        ensure_split_default_route(
            InstalledRoute::InetInterface {
                net,
                iface: utun_name.to_owned(),
                ifindex: utun_ifindex,
            },
            utun_ifindex,
            existing_owned,
            newly_added,
            desired_owned,
        )?;
    }

    if egress.v6_ifindex.is_some() {
        for net in [
            Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 1).expect("valid ::/1"),
            Ipv6Net::new(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1).expect("valid 8000::/1"),
        ] {
            ensure_split_default_route(
                InstalledRoute::Inet6Interface {
                    net,
                    iface: utun_name.to_owned(),
                    ifindex: utun_ifindex,
                },
                utun_ifindex,
                existing_owned,
                newly_added,
                desired_owned,
            )?;
        }
    }

    Ok(())
}

/// Ensure a matching `RTF_IFSCOPE` default route exists on `iface` for `IP_BOUND_IF`.
///
/// Only scoped default routes whose gateway disagrees with the active default
/// gateway on `iface` (stale entries) are pruned; a pre-existing matching route
/// (e.g. maintained by `configd`) is left unowned unless already tracked in
/// `existing_owned`.
fn ensure_scoped_default_v4(
    existing_owned: &[InstalledRoute],
    newly_added: &mut Vec<InstalledRoute>,
    desired_owned: &mut Vec<InstalledRoute>,
    ifindex: u32,
    iface: &str,
    gateway: Ipv4Addr,
) -> Result<()> {
    let route = InstalledRoute::InetScopedDefault { ifindex, gateway };
    let gw_str = gateway.to_string();
    let existing = list_default_routes_sysctl(libc::AF_INET).unwrap_or_default();
    let mut has_matching = false;
    for entry in existing
        .into_iter()
        .filter(|e| e.is_ifscope && e.ifindex == ifindex)
    {
        if entry.gateway == gw_str {
            has_matching = true;
        } else if let Ok(stale_gw) = entry.gateway.parse::<Ipv4Addr>() {
            tracing::warn!(
                "deleting stale IPv4 scoped default route on {} ({} -> {})",
                iface,
                stale_gw,
                gateway
            );
            delete_routes(&[InstalledRoute::InetScopedDefault {
                ifindex,
                gateway: stale_gw,
            }]);
        }
    }
    if has_matching {
        if existing_owned.contains(&route) {
            desired_owned.push(route);
        }
        return Ok(());
    }
    match send_rtm_route_op(&route, RTM_ADD) {
        Ok(()) => {
            newly_added.push(route.clone());
            desired_owned.push(route);
            Ok(())
        }
        Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {
            if existing_owned.contains(&route) {
                desired_owned.push(route);
            }
            Ok(())
        }
        Err(err) => Err(err).with_context(|| {
            format!(
                "RTM_ADD failed for IPv4 scoped default on {} -> {}",
                iface, gateway
            )
        }),
    }
}

/// Ensure a matching `RTF_IFSCOPE` IPv6 default route exists on `iface` for `IPV6_BOUND_IF`.
fn ensure_scoped_default_v6(
    existing_owned: &[InstalledRoute],
    newly_added: &mut Vec<InstalledRoute>,
    desired_owned: &mut Vec<InstalledRoute>,
    ifindex: u32,
    iface: &str,
    gateway: Ipv6Addr,
) -> Result<()> {
    let route = InstalledRoute::Inet6ScopedDefault { ifindex, gateway };
    let existing = list_default_routes_sysctl(libc::AF_INET6).unwrap_or_default();
    let mut has_matching = false;
    for entry in existing
        .into_iter()
        .filter(|e| e.is_ifscope && e.ifindex == ifindex)
    {
        let Some(entry_gw) = parse_v6_gateway_addr(&entry.gateway) else {
            continue;
        };
        if entry_gw == gateway {
            has_matching = true;
        } else {
            tracing::warn!(
                "deleting stale IPv6 scoped default route on {} ({} -> {})",
                iface,
                entry_gw,
                gateway
            );
            delete_routes(&[InstalledRoute::Inet6ScopedDefault {
                ifindex,
                gateway: entry_gw,
            }]);
        }
    }
    if has_matching {
        if existing_owned.contains(&route) {
            desired_owned.push(route);
        }
        return Ok(());
    }
    match send_rtm_route_op(&route, RTM_ADD) {
        Ok(()) => {
            newly_added.push(route.clone());
            desired_owned.push(route);
            Ok(())
        }
        Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {
            if existing_owned.contains(&route) {
                desired_owned.push(route);
            }
            Ok(())
        }
        Err(err) => Err(err).with_context(|| {
            format!(
                "RTM_ADD failed for IPv6 scoped default on {} -> {}",
                iface, gateway
            )
        }),
    }
}

/// Install or transition local `utun` split-default and `RTF_IFSCOPE` egress
/// routes using make-before-break ordering:
/// 1. Ensure `RTF_IFSCOPE` default route(s) for the target egress interface.
/// 2. Publish the new egress `ifindex` pair in `ACTIVE_STATE`.
/// 3. Preserve healthy `utun` split-default routes in place (adding any missing).
/// 4. Remove obsolete routes from `existing_owned` (e.g., old interface's scoped
///    default or removed IPv6 split-defaults).
fn activate_local_routes(
    utun_name: &str,
    egress: &EgressInfo,
    existing_owned: &[InstalledRoute],
) -> Result<Vec<InstalledRoute>> {
    let mut newly_added = Vec::new();
    let mut desired_owned = Vec::new();

    // Phase 1: ensure per-interface RTF_IFSCOPE default route(s) exist on the
    // target physical egress interface.
    if let Some(gw4) = egress
        .v4_gateway
        .as_deref()
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
    {
        if let Err(err) = ensure_scoped_default_v4(
            existing_owned,
            &mut newly_added,
            &mut desired_owned,
            egress.v4_ifindex,
            &egress.v4_ifname,
            gw4,
        ) {
            delete_routes(&newly_added);
            return Err(err);
        }
    }
    if let (Some(ifindex6), Some(ifname6), Some(gw6)) = (
        egress.v6_ifindex,
        egress.v6_ifname.as_deref(),
        egress.v6_gateway.as_deref().and_then(parse_v6_gateway_addr),
    ) {
        if let Err(err) = ensure_scoped_default_v6(
            existing_owned,
            &mut newly_added,
            &mut desired_owned,
            ifindex6,
            ifname6,
            gw6,
        ) {
            tracing::warn!("failed to install IPv6 scoped default route: {:#}", err);
        }
    }

    // Phase 2: publish target egress ifindices BEFORE touching split-default
    // routes so outbound sockets immediately bind to the new physical egress.
    {
        let mut guard = ACTIVE_STATE
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(state) = guard.as_mut() {
            if state.utun_name == utun_name {
                state.egress_v4_ifindex = Some(egress.v4_ifindex);
                state.egress_v6_ifindex = egress.v6_ifindex;
            }
        }
    }

    // Phase 3: preserve healthy utun split-default routes and add any missing ones.
    if let Err(err) = ensure_local_split_default_routes(
        utun_name,
        egress,
        existing_owned,
        &mut newly_added,
        &mut desired_owned,
    ) {
        delete_routes(&newly_added);
        delete_routes(existing_owned);
        let mut guard = ACTIVE_STATE
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(state) = guard.as_mut() {
            if state.utun_name == utun_name {
                state.egress = None;
                state.egress_v4_ifindex = None;
                state.egress_v6_ifindex = None;
                state.installed_routes.clear();
            }
        }
        return Err(err);
    }

    // Phase 4: remove obsolete routes (old egress scoped defaults or withdrawn v6 split-defaults).
    let obsolete: Vec<InstalledRoute> = existing_owned
        .iter()
        .filter(|r| !desired_owned.contains(r))
        .cloned()
        .collect();
    if !obsolete.is_empty() {
        delete_routes(&obsolete);
    }

    {
        let mut guard = ACTIVE_STATE
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(state) = guard.as_mut() {
            if state.utun_name == utun_name {
                state.egress = Some(egress.clone());
                state.egress_v4_ifindex = Some(egress.v4_ifindex);
                state.egress_v6_ifindex = egress.v6_ifindex;
                state.installed_routes = desired_owned.clone();
            }
        }
    }

    Ok(desired_owned)
}

const MAX_ANCHOR_PREFIX_LEN: usize = 24;

fn fnv1a64(parts: &[&str]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for &b in part.as_bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn sanitize_anchor_prefix(value: &str) -> String {
    let sanitized: String = value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(MAX_ANCHOR_PREFIX_LEN)
        .collect();
    if sanitized.is_empty() {
        "rfor".to_owned()
    } else {
        sanitized
    }
}

/// Derive a deterministic, collision-resistant PF sub-anchor name under `rfor/`.
///
/// Includes a hash over the full un-truncated `chain`, `ports`, and optional
/// configured `utun-name` so long chains or multiple forwarded instances with
/// disjoint ports never collide, while restarts with the same config remain
/// idempotent (even when the auto-assigned `utun` unit number changes).
fn anchor_name(chain: &str, ports: &str, utun_name_pref: Option<&str>) -> String {
    let prefix = sanitize_anchor_prefix(chain);
    let tag = fnv1a64(&[chain, ports, utun_name_pref.unwrap_or("")]) & 0xffff_ffff_ffff;
    format!("{ANCHOR_PARENT}/{prefix}_{tag:012x}")
}

fn validate_ports(ports: &str) -> Result<()> {
    if !ports
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, ',' | ':'))
    {
        return Err(anyhow!(
            "invalid traffic-intercept.ports value for macOS pf: {ports}"
        ));
    }
    Ok(())
}

fn local_addresses() -> Result<(Vec<String>, Vec<String>)> {
    use nix::sys::socket::{AddressFamily, SockaddrLike};

    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for interface in nix::ifaddrs::getifaddrs()? {
        if interface.interface_name == "lo0" {
            continue;
        }
        let Some(address) = interface.address else {
            continue;
        };
        match address.family() {
            Some(AddressFamily::Inet) => {
                if let Some(addr) = address.as_sockaddr_in() {
                    v4.push(format!("{}/32", addr.ip()));
                }
            }
            Some(AddressFamily::Inet6) => {
                if let Some(addr) = address.as_sockaddr_in6() {
                    let ip = addr.ip();
                    // Link-local (fe80::/10) is already covered by RESERVED_PF_V6
                    // and BSD getifaddrs embeds interface scope IDs in segment 1.
                    if (ip.segments()[0] & 0xffc0) == 0xfe80 {
                        continue;
                    }
                    v6.push(format!("{}/128", ip));
                }
            }
            _ => {}
        }
    }
    v4.sort();
    v4.dedup();
    v6.sort();
    v6.dedup();
    Ok((v4, v6))
}

fn pf_table(entries: impl IntoIterator<Item = String>) -> String {
    let entries: Vec<String> = entries.into_iter().collect();
    format!("{{ {} }}", entries.join(", "))
}

fn render_pf_rules(
    utun_name: &str,
    ports: &str,
    disable_ipv6: bool,
    udp_enable: bool,
    local_v4: &[String],
    local_v6: &[String],
    bypass_cidrs: &BypassCidrs,
) -> Result<String> {
    use std::fmt::Write as _;

    validate_ports(ports)?;

    let v4 = bypass_cidrs.merged_v4(RESERVED_PF_V4, local_v4);
    let v6 = bypass_cidrs.merged_v6(RESERVED_PF_V6, local_v6);

    let port_clause = if ports.trim().is_empty() {
        String::new()
    } else {
        format!(" port {{ {ports} }}")
    };

    let mut rules = String::new();
    writeln!(rules, "# rfor macOS forwarded PF anchor")?;
    writeln!(rules, "table <rfor_np4> {}", pf_table(v4))?;
    if !disable_ipv6 {
        writeln!(rules, "table <rfor_np6> {}", pf_table(v6))?;
    }
    // Reply packets injected by rfor back through utun must never be re-routed.
    writeln!(rules, "pass in quick on {utun_name} all no state")?;

    let mut protos = vec!["tcp"];
    if udp_enable {
        protos.push("udp");
    }

    for proto in &protos {
        writeln!(
            rules,
            "pass in quick on !lo0 route-to ({utun_name} {UTUN_V4_PEER}) inet proto {proto} from any to !<rfor_np4>{port_clause} no state"
        )?;
        if !disable_ipv6 {
            writeln!(
                rules,
                "pass in quick on !lo0 route-to ({utun_name} {UTUN_V6_PEER}) inet6 proto {proto} from any to !<rfor_np6>{port_clause} no state"
            )?;
        }
    }

    Ok(rules)
}

fn pfctl(args: &[&str], stdin: Option<&str>) -> Result<Output> {
    let mut command = Command::new("pfctl");
    command.args(args);
    if stdin.is_some() {
        command.stdin(Stdio::piped());
    }
    command.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = command
        .spawn()
        .context("failed to execute pfctl; is pf available?")?;
    if let Some(input) = stdin {
        use std::io::Write as _;
        child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("failed to open pfctl stdin"))?
            .write_all(input.as_bytes())
            .context("failed to write pf rules to pfctl")?;
    }
    child.wait_with_output().context("failed to wait for pfctl")
}

fn pfctl_error(args: &[&str], output: &Output) -> anyhow::Error {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let detail = if stderr.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    anyhow!("pfctl {} failed: {}", args.join(" "), detail)
}

fn ensure_anchor_reference(anchor: &str) -> Result<()> {
    let output = pfctl(&["-sr"], None)?;
    if !output.status.success() {
        return Err(pfctl_error(&["-sr"], &output));
    }

    let exact = format!("anchor \"{anchor}\"");
    let wildcard = format!("anchor \"{ANCHOR_PARENT}/*\"");
    let referenced = String::from_utf8_lossy(&output.stdout).lines().any(|line| {
        let normalized = line.split_whitespace().collect::<Vec<_>>().join(" ");
        normalized.starts_with(&exact) || normalized.starts_with(&wildcard)
    });
    if !referenced {
        return Err(anyhow!(
            "pf is not evaluating the rfor anchor; add 'anchor \"rfor/*\"' to /etc/pf.conf and reload pf with 'pfctl -f /etc/pf.conf'"
        ));
    }
    Ok(())
}

fn parse_pf_enable_token(output: &Output) -> Option<String> {
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for line in combined.lines() {
        let trimmed = line.trim();
        if let Some((_, rest)) = trimmed.split_once("Token") {
            if let Some((_, token)) = rest.split_once(':') {
                let token = token.trim();
                if !token.is_empty() {
                    return Some(token.to_owned());
                }
            }
        }
    }
    None
}

fn enable_pf_with_token() -> Result<String> {
    let output = pfctl(&["-E"], None)?;
    if !output.status.success() {
        return Err(pfctl_error(&["-E"], &output));
    }
    parse_pf_enable_token(&output).ok_or_else(|| {
        anyhow!(
            "pfctl -E did not return a reference token (stdout='{}', stderr='{}')",
            String::from_utf8_lossy(&output.stdout).trim(),
            String::from_utf8_lossy(&output.stderr).trim()
        )
    })
}

fn release_pf_token(token: &str) {
    let _ = pfctl(&["-X", token], None);
}

fn flush_anchor(anchor: &str) {
    let _ = pfctl(&["-a", anchor, "-F", "all"], None);
}

fn setup_forwarded_pf(
    utun_name: &str,
    utun_name_pref: Option<&str>,
    ports: &str,
    chain: &str,
    disable_ipv6: bool,
    udp_enable: bool,
    bypass_cidrs: &BypassCidrs,
) -> Result<(String, String, (Vec<String>, Vec<String>))> {
    let anchor = anchor_name(chain, ports, utun_name_pref);
    ensure_anchor_reference(&anchor)?;

    let (local_v4, local_v6) = local_addresses()?;
    let initial_v4 = bypass_cidrs.merged_v4(RESERVED_PF_V4, &local_v4);
    let initial_v6 = if disable_ipv6 {
        Vec::new()
    } else {
        bypass_cidrs.merged_v6(RESERVED_PF_V6, &local_v6)
    };
    let rules = render_pf_rules(
        utun_name,
        ports,
        disable_ipv6,
        udp_enable,
        &local_v4,
        &local_v6,
        bypass_cidrs,
    )?;

    let token = enable_pf_with_token()?;
    flush_anchor(&anchor);

    let load_res = (|| -> Result<()> {
        let load = pfctl(&["-a", &anchor, "-f", "-"], Some(&rules))?;
        if !load.status.success() {
            return Err(pfctl_error(&["-a", &anchor, "-f", "-"], &load));
        }

        let verify = pfctl(&["-a", &anchor, "-sr"], None)?;
        if !verify.status.success() {
            return Err(pfctl_error(&["-a", &anchor, "-sr"], &verify));
        }
        if String::from_utf8_lossy(&verify.stdout).trim().is_empty() {
            return Err(anyhow!("pf loaded no rules into anchor {anchor}"));
        }
        Ok(())
    })();

    if let Err(err) = load_res {
        flush_anchor(&anchor);
        release_pf_token(&token);
        return Err(err);
    }

    tracing::info!(
        "macOS forwarded PF anchor active: {} (utun={})",
        anchor,
        utun_name
    );

    Ok((anchor, token, (initial_v4, initial_v6)))
}

fn has_healthy_scoped_default_v4(ifindex: u32, expected_gw: Option<&str>) -> bool {
    let Some(gw) = expected_gw else {
        return true;
    };
    let Ok(entries) = list_default_routes_sysctl(libc::AF_INET) else {
        return false;
    };
    let mut matched = false;
    for entry in entries
        .into_iter()
        .filter(|e| e.is_ifscope && e.ifindex == ifindex)
    {
        if entry.gateway == gw {
            matched = true;
        } else {
            return false;
        }
    }
    matched
}

fn has_healthy_scoped_default_v6(ifindex: u32, expected_gw: Option<&str>) -> bool {
    let Some(gw) = expected_gw.and_then(parse_v6_gateway_addr) else {
        return true;
    };
    let Ok(entries) = list_default_routes_sysctl(libc::AF_INET6) else {
        return false;
    };
    let mut matched = false;
    for entry in entries
        .into_iter()
        .filter(|e| e.is_ifscope && e.ifindex == ifindex)
    {
        match parse_v6_gateway_addr(&entry.gateway) {
            Some(addr) if addr == gw => matched = true,
            Some(_) => return false,
            None => {}
        }
    }
    matched
}

fn local_routes_healthy(utun_name: &str, egress: &EgressInfo) -> bool {
    let Ok(utun_ifindex) = nix::net::if_::if_nametoindex(utun_name) else {
        return false;
    };

    if !has_healthy_scoped_default_v4(egress.v4_ifindex, egress.v4_gateway.as_deref())
        || route_lookup_ifindex(IpAddr::V4(Ipv4Addr::new(1, 0, 0, 0))) != Some(utun_ifindex)
        || route_lookup_ifindex(IpAddr::V4(Ipv4Addr::new(128, 0, 0, 1))) != Some(utun_ifindex)
    {
        return false;
    }

    if let Some(v6_ifindex) = egress.v6_ifindex {
        if !has_healthy_scoped_default_v6(v6_ifindex, egress.v6_gateway.as_deref())
            || route_lookup_ifindex(IpAddr::V6(Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 1)))
                != Some(utun_ifindex)
            || route_lookup_ifindex(IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 1)))
                != Some(utun_ifindex)
        {
            return false;
        }
    }

    true
}

fn reconcile_local_routes(
    utun_name: &str,
    override_if: Option<&str>,
    disable_ipv6: bool,
) -> (bool, (Option<u32>, Option<u32>)) {
    let _op_guard = ROUTE_OP_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let (active_match, cur_egress, cur_routes, cur_ifindices) = {
        let guard = ACTIVE_STATE
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(state) = guard.as_ref() else {
            return (false, (None, None));
        };
        if !state.local_traffic || state.utun_name != utun_name {
            return (false, (None, None));
        }
        (
            true,
            state.egress.clone(),
            state.installed_routes.clone(),
            (state.egress_v4_ifindex, state.egress_v6_ifindex),
        )
    };
    if !active_match {
        return (false, (None, None));
    }

    match detect_egress_optional(override_if, utun_name, disable_ipv6) {
        Ok(None) => {
            let changed = cur_egress.is_some() || !cur_routes.is_empty();
            if changed {
                tracing::warn!(
                    "physical IPv4 egress lost; withdrawing {} split-default routes until network recovers",
                    utun_name
                );
                delete_routes(&cur_routes);
                let mut guard = ACTIVE_STATE
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(state) = guard.as_mut() {
                    if state.utun_name == utun_name {
                        state.egress = None;
                        state.egress_v4_ifindex = None;
                        state.egress_v6_ifindex = None;
                        state.installed_routes.clear();
                    }
                }
            }
            (false, (None, None))
        }
        Ok(Some(new_egress)) => {
            if cur_egress.as_ref() == Some(&new_egress)
                && !cur_routes.is_empty()
                && local_routes_healthy(utun_name, &new_egress)
            {
                return (true, (Some(new_egress.v4_ifindex), new_egress.v6_ifindex));
            }

            // Make-before-break transition: keep healthy utun split-default
            // routes in place while installing the new egress scoped default
            // and publishing the new ifindex before deleting obsolete routes.
            match activate_local_routes(utun_name, &new_egress, &cur_routes) {
                Ok(_new_routes) => {
                    let ifindices = (Some(new_egress.v4_ifindex), new_egress.v6_ifindex);
                    tracing::info!(
                        "macOS utun routes reconciled: utun={}, egress_v4={} (gw={:?}), egress_v6={:?}",
                        utun_name,
                        new_egress.v4_ifname,
                        new_egress.v4_gateway,
                        new_egress.v6_ifname
                    );
                    (true, ifindices)
                }
                Err(err) => {
                    tracing::warn!("failed to reconcile macOS utun routes: {:#}", err);
                    if !cur_routes.is_empty() {
                        delete_routes(&cur_routes);
                        let mut guard = ACTIVE_STATE
                            .write()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        if let Some(state) = guard.as_mut() {
                            if state.utun_name == utun_name {
                                state.egress = None;
                                state.egress_v4_ifindex = None;
                                state.egress_v6_ifindex = None;
                                state.installed_routes.clear();
                            }
                        }
                    }
                    (false, (None, None))
                }
            }
        }
        Err(err) => {
            tracing::warn!(
                "failed to probe macOS egress during route reconcile: {:#}",
                err
            );
            (cur_egress.is_some(), cur_ifindices)
        }
    }
}

// ---------------------------------------------------------------------------
// SystemConfiguration (SCDynamicStore) native network change monitor
// ---------------------------------------------------------------------------

const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

#[repr(C)]
struct ScDynamicStoreContext {
    version: isize,
    info: *mut c_void,
    retain: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
    release: Option<unsafe extern "C" fn(*const c_void)>,
    copy_description: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    static kCFAllocatorDefault: *const c_void;
    static kCFTypeArrayCallBacks: c_void;
    fn CFRelease(cf: *const c_void);
    fn CFStringCreateWithBytes(
        alloc: *const c_void,
        bytes: *const u8,
        num_bytes: isize,
        encoding: u32,
        is_external_representation: u8,
    ) -> *const c_void;
    fn CFArrayCreate(
        alloc: *const c_void,
        values: *const *const c_void,
        num_values: isize,
        callbacks: *const c_void,
    ) -> *const c_void;
}

#[link(name = "SystemConfiguration", kind = "framework")]
extern "C" {
    fn SCDynamicStoreCreate(
        allocator: *const c_void,
        name: *const c_void,
        callout: Option<unsafe extern "C" fn(*const c_void, *const c_void, *mut c_void)>,
        context: *mut ScDynamicStoreContext,
    ) -> *const c_void;
    fn SCDynamicStoreSetNotificationKeys(
        store: *const c_void,
        keys: *const c_void,
        patterns: *const c_void,
    ) -> u8;
    fn SCDynamicStoreSetDispatchQueue(store: *const c_void, queue: *mut c_void) -> u8;
}

extern "C" {
    fn dispatch_queue_create(label: *const libc::c_char, attr: *const c_void) -> *mut c_void;
    fn dispatch_sync_f(
        queue: *mut c_void,
        context: *mut c_void,
        work: extern "C" fn(*mut c_void),
    );
    fn dispatch_release(object: *mut c_void);
}

unsafe extern "C" fn sc_dynamic_store_callback(
    _store: *const c_void,
    _changed_keys: *const c_void,
    info: *mut c_void,
) {
    if !info.is_null() {
        let tx = &*(info as *const mpsc::Sender<()>);
        let _ = tx.try_send(());
    }
}

extern "C" fn dispatch_noop_barrier(_ctx: *mut c_void) {}

fn cf_string(s: &str) -> Result<*const c_void> {
    let ptr = unsafe {
        CFStringCreateWithBytes(
            kCFAllocatorDefault,
            s.as_ptr(),
            s.len() as isize,
            CF_STRING_ENCODING_UTF8,
            0,
        )
    };
    if ptr.is_null() {
        Err(anyhow!("CFStringCreateWithBytes failed for '{}'", s))
    } else {
        Ok(ptr)
    }
}

fn cf_string_array(items: &[&str]) -> Result<*const c_void> {
    let mut strings = Vec::with_capacity(items.len());
    for item in items {
        match cf_string(item) {
            Ok(s) => strings.push(s),
            Err(err) => {
                for s in strings {
                    unsafe { CFRelease(s) };
                }
                return Err(err);
            }
        }
    }
    let array = unsafe {
        CFArrayCreate(
            kCFAllocatorDefault,
            strings.as_ptr(),
            strings.len() as isize,
            &kCFTypeArrayCallBacks as *const c_void,
        )
    };
    for s in strings {
        unsafe { CFRelease(s) };
    }
    if array.is_null() {
        Err(anyhow!("CFArrayCreate failed"))
    } else {
        Ok(array)
    }
}

struct ScDynamicStoreMonitor {
    store: *const c_void,
    queue: *mut c_void,
    ctx_ptr: *mut mpsc::Sender<()>,
}

// SAFETY: `store` and `queue` are thread-safe Apple ref-counted handles;
// `ctx_ptr` is only accessed on `queue` and freed after a `dispatch_sync_f`
// barrier following `SCDynamicStoreSetDispatchQueue(store, null)`.
unsafe impl Send for ScDynamicStoreMonitor {}

impl ScDynamicStoreMonitor {
    fn start() -> Result<(Self, mpsc::Receiver<()>)> {
        let (tx, rx) = mpsc::channel::<()>(16);
        let ctx_ptr = Box::into_raw(Box::new(tx));

        let name = match cf_string("rfor") {
            Ok(n) => n,
            Err(err) => {
                unsafe { drop(Box::from_raw(ctx_ptr)) };
                return Err(err);
            }
        };

        let mut sc_ctx = ScDynamicStoreContext {
            version: 0,
            info: ctx_ptr.cast(),
            retain: None,
            release: None,
            copy_description: None,
        };
        let store = unsafe {
            SCDynamicStoreCreate(
                kCFAllocatorDefault,
                name,
                Some(sc_dynamic_store_callback),
                &mut sc_ctx,
            )
        };
        unsafe { CFRelease(name) };
        if store.is_null() {
            unsafe { drop(Box::from_raw(ctx_ptr)) };
            return Err(anyhow!("SCDynamicStoreCreate returned null"));
        }

        let keys = match cf_string_array(&[
            "State:/Network/Global/IPv4",
            "State:/Network/Global/IPv6",
        ]) {
            Ok(arr) => arr,
            Err(err) => {
                unsafe {
                    CFRelease(store);
                    drop(Box::from_raw(ctx_ptr));
                }
                return Err(err);
            }
        };
        let patterns = match cf_string_array(&[
            "State:/Network/Interface/.*/IPv4",
            "State:/Network/Interface/.*/IPv6",
            "State:/Network/Interface/.*/Link",
        ]) {
            Ok(arr) => arr,
            Err(err) => {
                unsafe {
                    CFRelease(keys);
                    CFRelease(store);
                    drop(Box::from_raw(ctx_ptr));
                }
                return Err(err);
            }
        };

        let keys_ok = unsafe { SCDynamicStoreSetNotificationKeys(store, keys, patterns) };
        unsafe {
            CFRelease(keys);
            CFRelease(patterns);
        }
        if keys_ok == 0 {
            unsafe {
                CFRelease(store);
                drop(Box::from_raw(ctx_ptr));
            }
            return Err(anyhow!("SCDynamicStoreSetNotificationKeys failed"));
        }

        let queue =
            unsafe { dispatch_queue_create(c"rfor.scdynamicstore".as_ptr(), ptr::null()) };
        if queue.is_null() {
            unsafe {
                CFRelease(store);
                drop(Box::from_raw(ctx_ptr));
            }
            return Err(anyhow!("dispatch_queue_create failed"));
        }

        let attach_ok = unsafe { SCDynamicStoreSetDispatchQueue(store, queue) };
        if attach_ok == 0 {
            unsafe {
                dispatch_release(queue);
                CFRelease(store);
                drop(Box::from_raw(ctx_ptr));
            }
            return Err(anyhow!("SCDynamicStoreSetDispatchQueue failed"));
        }

        Ok((
            Self {
                store,
                queue,
                ctx_ptr,
            },
            rx,
        ))
    }
}

impl Drop for ScDynamicStoreMonitor {
    fn drop(&mut self) {
        unsafe {
            let _ = SCDynamicStoreSetDispatchQueue(self.store, ptr::null_mut());
            dispatch_sync_f(self.queue, ptr::null_mut(), dispatch_noop_barrier);
            CFRelease(self.store);
            dispatch_release(self.queue);
            drop(Box::from_raw(self.ctx_ptr));
        }
    }
}

// ---------------------------------------------------------------------------
// Complementary PF_ROUTE monitor for direct kernel routing table mutations
// ---------------------------------------------------------------------------

fn is_relevant_rtm_type(rtm_type: u8) -> bool {
    matches!(rtm_type, 0x1 | 0x2 | 0x3 | 0xc | 0xd | 0xe | 0x12)
}

/// Return `true` if a raw `PF_ROUTE` message represents an external routing or
/// interface/address mutation that warrants reconciliation.
///
/// Self-generated `RTM_ADD` / `RTM_DELETE` / `RTM_CHANGE` messages (identified
/// by `rtm_pid == self_pid`) are ignored so we never need to blindly flush
/// queued external events after reconciling.
fn is_external_relevant_rtm_msg(msg: &[u8], self_pid: libc::pid_t) -> bool {
    if msg.len() < 4 {
        return false;
    }
    let rtm_type = msg[3];
    if !is_relevant_rtm_type(rtm_type) {
        return false;
    }
    if matches!(rtm_type, RTM_ADD | RTM_DELETE | RTM_CHANGE)
        && msg.len() >= std::mem::size_of::<RtMsgHdr>()
    {
        // SAFETY: length verified above; read_unaligned avoids alignment assumptions.
        let hdr = unsafe { ptr::read_unaligned(msg.as_ptr().cast::<RtMsgHdr>()) };
        if hdr.rtm_pid == self_pid {
            return false;
        }
    }
    true
}

fn should_reconcile_on_pf_route_error(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(libc::ENOBUFS)
}

fn configure_pf_route_rcvbuf(fd: i32) -> std::io::Result<()> {
    let val = PF_ROUTE_RCVBUF_BYTES;
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&val as *const libc::c_int).cast(),
            std::mem::size_of_val(&val) as libc::socklen_t,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn open_pf_route_socket() -> Result<tokio::io::unix::AsyncFd<OwnedFd>> {
    let raw_fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error()).context("failed to open PF_ROUTE socket");
    }
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    if let Err(err) = configure_pf_route_rcvbuf(owned_fd.as_raw_fd()) {
        tracing::debug!("failed to enlarge PF_ROUTE SO_RCVBUF: {}", err);
    }
    set_nonblocking_cloexec(owned_fd.as_raw_fd())
        .context("failed to configure PF_ROUTE socket flags")?;
    // SAFETY: `owned_fd` remains open and uniquely owned by the returned `AsyncFd`.
    unsafe { tokio::io::unix::AsyncFd::register(owned_fd) }
        .context("failed to register PF_ROUTE socket with tokio")
}

fn drain_pf_route_ready(
    guard: &mut tokio::io::unix::AsyncFdReadyGuard<'_, OwnedFd>,
    buf: &mut [u8],
    self_pid: libc::pid_t,
) -> (bool, bool) {
    let mut relevant = false;
    for _ in 0..256 {
        match guard.try_io(|inner| {
            let ret = unsafe { libc::read(inner.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if ret < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(ret as usize)
            }
        }) {
            Ok(Ok(0)) => {
                guard.clear_ready();
                return (relevant, true);
            }
            Ok(Ok(n)) => {
                if is_external_relevant_rtm_msg(&buf[..n], self_pid) {
                    relevant = true;
                }
            }
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Ok(Err(e)) if should_reconcile_on_pf_route_error(&e) => {
                tracing::warn!("PF_ROUTE socket buffer overflow (ENOBUFS); forcing route reconcile");
                guard.clear_ready();
                return (true, true);
            }
            Ok(Err(e)) => {
                tracing::debug!("PF_ROUTE read failed: {}", e);
                guard.clear_ready();
                return (relevant, true);
            }
            Err(_would_block) => break,
        }
    }
    (relevant, false)
}

async fn wait_sc_event(sc_rx: &mut Option<mpsc::Receiver<()>>) -> bool {
    match sc_rx {
        Some(rx) => rx.recv().await.is_some(),
        None => std::future::pending::<bool>().await,
    }
}

async fn wait_pf_route_readable(
    rt_sock: Option<&tokio::io::unix::AsyncFd<OwnedFd>>,
) -> std::io::Result<tokio::io::unix::AsyncFdReadyGuard<'_, OwnedFd>> {
    match rt_sock {
        Some(sock) => sock.readable().await,
        None => std::future::pending().await,
    }
}

/// Monitor macOS network and routing changes via `SystemConfiguration`
/// (`SCDynamicStore`) plus a complementary `PF_ROUTE` socket, reconciling
/// `utun` split-default routes and egress interface bindings across offline
/// startups, disconnects, interface switches, sleep/wake transitions, and
/// direct routing table updates.
pub(crate) async fn route_monitor_loop(
    utun_name: String,
    override_if: Option<String>,
    disable_ipv6: bool,
    egress_tx: tokio::sync::watch::Sender<(Option<u32>, Option<u32>)>,
) -> Result<()> {
    let (_sc_monitor, mut sc_rx) = match ScDynamicStoreMonitor::start() {
        Ok((monitor, rx)) => {
            tracing::debug!("SystemConfiguration SCDynamicStore network monitor active");
            (Some(monitor), Some(rx))
        }
        Err(err) => {
            tracing::warn!(
                "SCDynamicStore network monitor unavailable ({:#}); relying on PF_ROUTE/polling",
                err
            );
            (None, None)
        }
    };

    let rt_sock = match open_pf_route_socket() {
        Ok(sock) => Some(sock),
        Err(err) => {
            tracing::warn!(
                "PF_ROUTE monitor unavailable ({:#}); relying on SCDynamicStore/polling",
                err
            );
            None
        }
    };

    let self_pid = unsafe { libc::getpid() };
    let mut buf = [0u8; 4096];
    let mut is_online = current_egress_ifindices().0.is_some();

    loop {
        if sc_rx.is_some() || rt_sock.is_some() {
            let poll_interval = if is_online {
                Duration::from_secs(30)
            } else {
                Duration::from_secs(5)
            };
            tokio::select! {
                sc_ok = wait_sc_event(&mut sc_rx) => {
                    if !sc_ok {
                        sc_rx = None;
                        continue;
                    }
                }
                res = wait_pf_route_readable(rt_sock.as_ref()) => {
                    let mut guard = match res {
                        Ok(g) => g,
                        Err(err) => {
                            tracing::warn!("PF_ROUTE wait readable failed: {:#}", err);
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            continue;
                        }
                    };
                    let (relevant, hit_err) = drain_pf_route_ready(&mut guard, &mut buf, self_pid);
                    drop(guard);
                    if hit_err {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    if !relevant {
                        continue;
                    }
                }
                _ = tokio::time::sleep(poll_interval) => {}
            }

            let debounce_deadline =
                tokio::time::Instant::now() + Duration::from_millis(350);
            loop {
                if tokio::time::Instant::now() >= debounce_deadline {
                    break;
                }
                tokio::select! {
                    _ = tokio::time::sleep_until(debounce_deadline) => break,
                    sc_ok = wait_sc_event(&mut sc_rx) => {
                        if !sc_ok {
                            sc_rx = None;
                        }
                    }
                    res = wait_pf_route_readable(rt_sock.as_ref()) => {
                        match res {
                            Ok(mut guard) => {
                                let (_rel, hit_err) =
                                    drain_pf_route_ready(&mut guard, &mut buf, self_pid);
                                drop(guard);
                                if hit_err {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        } else {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }

        let mon_utun = utun_name.clone();
        let mon_if = override_if.clone();
        let (online, ifindices) = tokio::task::spawn_blocking(move || {
            reconcile_local_routes(&mon_utun, mon_if.as_deref(), disable_ipv6)
        })
        .await
        .unwrap_or_else(|err| {
            tracing::warn!("route reconcile task failed: {}", err);
            (is_online, current_egress_ifindices())
        });

        // Do not discard pending SCDynamicStore or external PF_ROUTE events:
        // self-generated RTM_ADD/RTM_DELETE messages are filtered by rtm_pid
        // on the next read, while any external change arriving during reconcile
        // triggers a prompt follow-up reconcile.
        is_online = online;
        egress_tx.send_if_modified(|cur| {
            if *cur != ifindices {
                *cur = ifindices;
                true
            } else {
                false
            }
        });
    }
}

fn pf_table_replace(anchor: &str, table: &str, entries: &[String]) -> Result<()> {
    let mut body = entries.join("\n");
    if !body.is_empty() {
        body.push('\n');
    }
    let output = pfctl(&["-a", anchor, "-t", table, "-T", "replace", "-f", "-"], Some(&body))?;
    if !output.status.success() {
        return Err(pfctl_error(
            &["-a", anchor, "-t", table, "-T", "replace", "-f", "-"],
            &output,
        ));
    }
    Ok(())
}

fn refresh_forwarded_pf_tables(
    utun_name: &str,
    disable_ipv6: bool,
    bypass_cidrs: &BypassCidrs,
    last_tables: Option<&(Vec<String>, Vec<String>)>,
) -> Result<Option<(Vec<String>, Vec<String>)>> {
    let _op_guard = ROUTE_OP_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let anchor = {
        let guard = ACTIVE_STATE
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(state) = guard.as_ref() else {
            return Ok(None);
        };
        if state.local_traffic || state.utun_name != utun_name {
            return Ok(None);
        }
        match state.pf_anchor.clone() {
            Some(a) => a,
            None => return Ok(None),
        }
    };

    let (local_v4, local_v6) = local_addresses()?;
    let v4 = bypass_cidrs.merged_v4(RESERVED_PF_V4, &local_v4);
    let v6 = if disable_ipv6 {
        Vec::new()
    } else {
        bypass_cidrs.merged_v6(RESERVED_PF_V6, &local_v6)
    };

    if let Some((prev_v4, prev_v6)) = last_tables {
        if *prev_v4 == v4 && *prev_v6 == v6 {
            return Ok(None);
        }
    }

    pf_table_replace(&anchor, "rfor_np4", &v4)?;
    if !disable_ipv6 {
        pf_table_replace(&anchor, "rfor_np6", &v6)?;
    }

    {
        let mut guard = ACTIVE_STATE
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(state) = guard.as_mut() {
            if !state.local_traffic && state.utun_name == utun_name {
                state.pf_tables = Some((v4.clone(), v6.clone()));
            }
        }
    }

    tracing::info!(
        "macOS PF bypass tables refreshed for anchor {} (v4={}, v6={})",
        anchor,
        v4.len(),
        v6.len()
    );
    Ok(Some((v4, v6)))
}

/// Monitor macOS interface address changes via `SystemConfiguration`
/// (`SCDynamicStore`) plus `PF_ROUTE` and atomically refresh `<rfor_np4>` /
/// `<rfor_np6>` in `local-traffic: false` mode when DHCP renews or a VPN
/// interface appears/disappears after startup.
pub(crate) async fn pf_table_monitor_loop(
    utun_name: String,
    disable_ipv6: bool,
    bypass_cidrs: BypassCidrs,
) -> Result<()> {
    let (_sc_monitor, mut sc_rx) = match ScDynamicStoreMonitor::start() {
        Ok((monitor, rx)) => (Some(monitor), Some(rx)),
        Err(err) => {
            tracing::warn!(
                "SCDynamicStore monitor unavailable for PF table refresh ({:#}); relying on PF_ROUTE/polling",
                err
            );
            (None, None)
        }
    };

    let rt_sock = match open_pf_route_socket() {
        Ok(sock) => Some(sock),
        Err(err) => {
            tracing::warn!(
                "PF_ROUTE monitor unavailable for PF table refresh ({:#}); relying on SCDynamicStore/polling",
                err
            );
            None
        }
    };

    // Seed last_tables from the exact snapshot loaded by setup_forwarded_pf,
    // and run one immediate check to catch any address change between setup
    // and monitor registration.
    let mut last_tables: Option<(Vec<String>, Vec<String>)> = {
        let guard = ACTIVE_STATE
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .as_ref()
            .filter(|s| !s.local_traffic && s.utun_name == utun_name)
            .and_then(|s| s.pf_tables.clone())
    };

    let self_pid = unsafe { libc::getpid() };
    let mut buf = [0u8; 4096];
    let mut force_refresh = true;
    let mut last_refresh_failed = false;

    loop {
        if sc_rx.is_some() || rt_sock.is_some() {
            if force_refresh {
                force_refresh = false;
            } else {
                let poll_interval = if last_refresh_failed {
                    Duration::from_secs(5)
                } else {
                    Duration::from_secs(30)
                };
                tokio::select! {
                    sc_ok = wait_sc_event(&mut sc_rx) => {
                        if !sc_ok {
                            sc_rx = None;
                            continue;
                        }
                    }
                    res = wait_pf_route_readable(rt_sock.as_ref()) => {
                        let mut guard = match res {
                            Ok(g) => g,
                            Err(err) => {
                                tracing::warn!("PF_ROUTE wait readable failed (PF monitor): {:#}", err);
                                tokio::time::sleep(Duration::from_millis(200)).await;
                                continue;
                            }
                        };
                        let (relevant, hit_err) =
                            drain_pf_route_ready(&mut guard, &mut buf, self_pid);
                        drop(guard);
                        if hit_err {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                        if !relevant {
                            continue;
                        }
                    }
                    _ = tokio::time::sleep(poll_interval) => {}
                }

                let debounce_deadline =
                    tokio::time::Instant::now() + Duration::from_millis(350);
                loop {
                    if tokio::time::Instant::now() >= debounce_deadline {
                        break;
                    }
                    tokio::select! {
                        _ = tokio::time::sleep_until(debounce_deadline) => break,
                        sc_ok = wait_sc_event(&mut sc_rx) => {
                            if !sc_ok {
                                sc_rx = None;
                            }
                        }
                        res = wait_pf_route_readable(rt_sock.as_ref()) => {
                            match res {
                                Ok(mut guard) => {
                                    let (_rel, hit_err) =
                                        drain_pf_route_ready(&mut guard, &mut buf, self_pid);
                                    drop(guard);
                                    if hit_err {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    }
                }
            }
        } else if force_refresh {
            force_refresh = false;
        } else {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }

        let mon_utun = utun_name.clone();
        let mon_bypass = bypass_cidrs.clone();
        let prev = last_tables.clone();
        match tokio::task::spawn_blocking(move || {
            refresh_forwarded_pf_tables(&mon_utun, disable_ipv6, &mon_bypass, prev.as_ref())
        })
        .await
        {
            Ok(Ok(Some(updated))) => {
                last_tables = Some(updated);
                last_refresh_failed = false;
            }
            Ok(Ok(None)) => {
                last_refresh_failed = false;
            }
            Ok(Err(err)) => {
                last_refresh_failed = true;
                tracing::warn!("failed to refresh macOS PF bypass tables: {:#}", err);
            }
            Err(err) => {
                last_refresh_failed = true;
                tracing::warn!("macOS PF table refresh task panicked: {}", err);
            }
        }
    }
}

fn setup_sync(
    local_traffic: bool,
    ports: String,
    utun_name_pref: Option<String>,
    egress_interface: Option<String>,
    chain: String,
    disable_ipv6: bool,
    udp_enable: bool,
    bypass_cidrs: BypassCidrs,
) -> Result<(OwnedFd, String)> {
    if crate::utils::geteuid() != 0 {
        return Err(anyhow!(
            "must be root to create utun and configure macOS interception"
        ));
    }

    cleanup_sync()?;

    let (utun_fd, utun_name) = open_utun(utun_name_pref.as_deref())?;
    configure_utun_interface(&utun_name, disable_ipv6)?;

    if local_traffic {
        let _op_guard = ROUTE_OP_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *ACTIVE_STATE
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(ActiveState {
            local_traffic: true,
            utun_name: utun_name.clone(),
            egress: None,
            egress_v4_ifindex: None,
            egress_v6_ifindex: None,
            installed_routes: Vec::new(),
            pf_anchor: None,
            pf_token: None,
            pf_tables: None,
        });
        match detect_egress_optional(egress_interface.as_deref(), &utun_name, disable_ipv6) {
            Ok(Some(egress)) => {
                if let Err(err) = activate_local_routes(&utun_name, &egress, &[]) {
                    *ACTIVE_STATE
                        .write()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
                    return Err(err);
                }
            }
            Ok(None) => {
                tracing::warn!(
                    "no active physical IPv4 egress route at startup; keeping {} split-default routes inactive until network becomes available",
                    utun_name
                );
            }
            Err(err) => {
                *ACTIVE_STATE
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
                return Err(err);
            }
        }
    } else {
        let _op_guard = ROUTE_OP_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (anchor, token, initial_tables) = setup_forwarded_pf(
            &utun_name,
            utun_name_pref.as_deref(),
            &ports,
            &chain,
            disable_ipv6,
            udp_enable,
            &bypass_cidrs,
        )?;
        let state = ActiveState {
            local_traffic: false,
            utun_name: utun_name.clone(),
            egress: None,
            egress_v4_ifindex: None,
            egress_v6_ifindex: None,
            installed_routes: Vec::new(),
            pf_anchor: Some(anchor),
            pf_token: Some(token),
            pf_tables: Some(initial_tables),
        };
        *ACTIVE_STATE
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(state);
    }

    Ok((utun_fd, utun_name))
}

fn cleanup_sync() -> Result<()> {
    let _op_guard = ROUTE_OP_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let state = ACTIVE_STATE
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();

    let Some(state) = state else {
        return Ok(());
    };

    if crate::utils::geteuid() != 0 {
        return Ok(());
    }

    if let Some(anchor) = state.pf_anchor.as_deref() {
        flush_anchor(anchor);
    }
    if let Some(token) = state.pf_token.as_deref() {
        release_pf_token(token);
    }
    if !state.installed_routes.is_empty() {
        delete_routes(&state.installed_routes);
    }

    Ok(())
}

/// Create and configure `utun` along with either split-default + scoped egress
/// routes (`local_traffic: true`) or PF `route-to` anchor rules
/// (`local_traffic: false`).
///
/// Runs on Tokio's blocking pool so `ROUTE_OP_LOCK`, ioctl, `PF_ROUTE`,
/// `sysctl`, and `pfctl` calls never block async worker threads.
pub async fn setup(
    local_traffic: bool,
    ports: &str,
    utun_name_pref: Option<&str>,
    egress_interface: Option<&str>,
    chain: &str,
    disable_ipv6: bool,
    udp_enable: bool,
    bypass_cidrs: &BypassCidrs,
) -> Result<(OwnedFd, String)> {
    let ports = ports.to_owned();
    let utun_name_pref = utun_name_pref.map(str::to_owned);
    let egress_interface = egress_interface.map(str::to_owned);
    let chain = chain.to_owned();
    let bypass_cidrs = bypass_cidrs.clone();
    tokio::task::spawn_blocking(move || {
        setup_sync(
            local_traffic,
            ports,
            utun_name_pref,
            egress_interface,
            chain,
            disable_ipv6,
            udp_enable,
            bypass_cidrs,
        )
    })
    .await
    .context("macOS utun setup task panicked")?
}

/// Remove installed `utun` routes or PF anchor/reference token idempotently.
///
/// Runs on Tokio's blocking pool so `ROUTE_OP_LOCK` and kernel/PF teardown
/// never block async worker threads.
pub async fn cleanup() -> Result<()> {
    tokio::task::spawn_blocking(cleanup_sync)
        .await
        .context("macOS utun cleanup task panicked")?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_structs_match_xnu_abi_sizes() {
        assert_eq!(std::mem::size_of::<CtlInfo>(), 100);
        assert_eq!(std::mem::size_of::<SockaddrCtl>(), 32);
        assert_eq!(std::mem::size_of::<IfReqMtu>(), 32);
        assert_eq!(std::mem::size_of::<IfReqFlags>(), 32);
        assert_eq!(std::mem::size_of::<InAliasReq>(), 64);
        assert_eq!(std::mem::size_of::<In6AddrLifetime>(), 24);
        assert_eq!(std::mem::size_of::<In6AliasReq>(), 128);
        assert_eq!(std::mem::size_of::<RtMetrics>(), 56);
        assert_eq!(std::mem::size_of::<RtMsgHdr>(), 92);
        assert_eq!(std::mem::size_of::<RtMsgHdr2>(), 92);
        assert_eq!(std::mem::size_of::<SockaddrDl>(), 20);
    }

    #[test]
    fn parses_utun_unit_numbers() {
        assert_eq!(parse_utun_unit("utun0").unwrap(), 1);
        assert_eq!(parse_utun_unit("utun12").unwrap(), 13);
        assert!(parse_utun_unit("utun").is_err());
        assert!(parse_utun_unit("tun0").is_err());
        assert!(parse_utun_unit("utun-1").is_err());
    }

    #[test]
    fn builds_valid_rtm_add_delete_and_get_messages() {
        let v4 = InstalledRoute::InetInterface {
            net: Ipv4Net::new(Ipv4Addr::new(0, 0, 0, 0), 1).unwrap(),
            iface: "utun4".to_owned(),
            ifindex: 19,
        };
        let add4 = build_rtm_route_message(&v4, RTM_ADD, 1234, 7).unwrap();
        let hdr4 = unsafe { ptr::read_unaligned(add4.as_ptr().cast::<RtMsgHdr>()) };
        assert_eq!(hdr4.rtm_msglen as usize, add4.len());
        assert_eq!(hdr4.rtm_version, RTM_VERSION);
        assert_eq!(hdr4.rtm_type, RTM_ADD);
        assert_eq!(hdr4.rtm_index, 19);
        assert_eq!(hdr4.rtm_addrs, RTA_DST | RTA_GATEWAY | RTA_NETMASK);
        let addrs = parse_rt_sockaddrs(&add4[std::mem::size_of::<RtMsgHdr>()..], hdr4.rtm_addrs);
        assert!(addrs[RTAX_DST].is_some());
        assert!(addrs[RTAX_GATEWAY].is_some());
        assert!(addrs[RTAX_NETMASK].is_some());
        let sdl = unsafe {
            ptr::read_unaligned(addrs[RTAX_GATEWAY].unwrap().as_ptr().cast::<SockaddrDl>())
        };
        assert_eq!(sdl.sdl_family, libc::AF_LINK as u8);
        assert_eq!(sdl.sdl_index, 19);
        assert_eq!(&sdl.sdl_data[..sdl.sdl_nlen as usize], b"utun4");

        let del4 = build_rtm_route_message(&v4, RTM_DELETE, 1234, 8).unwrap();
        let del_hdr = unsafe { ptr::read_unaligned(del4.as_ptr().cast::<RtMsgHdr>()) };
        assert_eq!(del_hdr.rtm_type, RTM_DELETE);
        assert_eq!(del_hdr.rtm_addrs, RTA_DST | RTA_NETMASK);

        let v6 = InstalledRoute::Inet6Interface {
            net: Ipv6Net::new(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1).unwrap(),
            iface: "utun4".to_owned(),
            ifindex: 19,
        };
        let add6 = build_rtm_route_message(&v6, RTM_ADD, 1234, 9).unwrap();
        let hdr6 = unsafe { ptr::read_unaligned(add6.as_ptr().cast::<RtMsgHdr>()) };
        assert_eq!(hdr6.rtm_msglen as usize, add6.len());
        assert_eq!(hdr6.rtm_addrs, RTA_DST | RTA_GATEWAY | RTA_NETMASK);

        let get_v4 = build_rtm_get_message(IpAddr::V4(Ipv4Addr::new(1, 0, 0, 0)), 1234, 10).unwrap();
        let get_hdr = unsafe { ptr::read_unaligned(get_v4.as_ptr().cast::<RtMsgHdr>()) };
        assert_eq!(get_hdr.rtm_type, RTM_GET);
        assert_eq!(get_hdr.rtm_addrs, RTA_DST | RTA_IFP);
        assert_eq!(get_hdr.rtm_msglen as usize, get_v4.len());

        let scoped4 = InstalledRoute::InetScopedDefault {
            ifindex: 7,
            gateway: Ipv4Addr::new(192, 168, 64, 1),
        };
        let s4 = build_rtm_route_message(&scoped4, RTM_ADD, 1234, 11).unwrap();
        let s4_hdr = unsafe { ptr::read_unaligned(s4.as_ptr().cast::<RtMsgHdr>()) };
        assert_eq!(s4_hdr.rtm_index, 7);
        assert_eq!(s4_hdr.rtm_flags, RTF_UP | RTF_GATEWAY | RTF_STATIC | RTF_IFSCOPE);
        assert_eq!(s4_hdr.rtm_addrs, RTA_DST | RTA_GATEWAY | RTA_NETMASK);

        let scoped6 = InstalledRoute::Inet6ScopedDefault {
            ifindex: 7,
            gateway: "fe80::1".parse().unwrap(),
        };
        let s6 = build_rtm_route_message(&scoped6, RTM_ADD, 1234, 12).unwrap();
        let s6_hdr = unsafe { ptr::read_unaligned(s6.as_ptr().cast::<RtMsgHdr>()) };
        assert_eq!(s6_hdr.rtm_index, 7);
        assert_eq!(s6_hdr.rtm_flags, RTF_UP | RTF_GATEWAY | RTF_STATIC | RTF_IFSCOPE);
        let s6_addrs = parse_rt_sockaddrs(&s6[std::mem::size_of::<RtMsgHdr>()..], s6_hdr.rtm_addrs);
        let gw6_sa = unsafe {
            ptr::read_unaligned(s6_addrs[RTAX_GATEWAY].unwrap().as_ptr().cast::<libc::sockaddr_in6>())
        };
        assert_eq!(&gw6_sa.sin6_addr.s6_addr[2..4], &[0, 7]);
    }

    #[test]
    fn parses_rt_dump2_v4_and_v6_default_routes_with_ifscope_and_embedded_scope() {
        let mut dump4 = Vec::new();
        let append_v4 = |buf: &mut Vec<u8>,
                         dst: Ipv4Addr,
                         gw: Ipv4Addr,
                         mask_zero_len: bool,
                         flags: i32,
                         ifindex: u16| {
            let start = buf.len();
            let hdr_len = std::mem::size_of::<RtMsgHdr2>();
            buf.resize(start + hdr_len, 0);
            let dst_sa = make_sockaddr_in(dst);
            let gw_sa = make_sockaddr_in(gw);
            push_struct_padded(buf, &dst_sa, std::mem::size_of::<libc::sockaddr_in>());
            push_struct_padded(buf, &gw_sa, std::mem::size_of::<libc::sockaddr_in>());
            if mask_zero_len {
                // XNU compresses 0.0.0.0 netmask to a 0-length sockaddr (4 padded bytes).
                buf.extend_from_slice(&[0u8; 4]);
            } else {
                let mask_sa = make_sockaddr_in(Ipv4Addr::new(255, 255, 255, 0));
                push_struct_padded(buf, &mask_sa, std::mem::size_of::<libc::sockaddr_in>());
            }
            let msglen = (buf.len() - start) as u16;
            let hdr = RtMsgHdr2 {
                rtm_msglen: msglen,
                rtm_version: RTM_VERSION,
                rtm_type: RTM_GET,
                rtm_index: ifindex,
                rtm_flags: flags,
                rtm_addrs: RTA_DST | RTA_GATEWAY | RTA_NETMASK,
                ..Default::default()
            };
            let hdr_bytes = unsafe {
                std::slice::from_raw_parts((&hdr as *const RtMsgHdr2).cast::<u8>(), hdr_len)
            };
            buf[start..start + hdr_len].copy_from_slice(hdr_bytes);
        };

        // Stale IFSCOPE default first, real unscoped default second, non-default third, reject fourth.
        append_v4(
            &mut dump4,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::new(192, 168, 64, 254),
            true,
            RTF_UP | RTF_STATIC | RTF_IFSCOPE,
            7,
        );
        append_v4(
            &mut dump4,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::new(192, 168, 64, 1),
            true,
            RTF_UP | RTF_STATIC,
            7,
        );
        append_v4(
            &mut dump4,
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(192, 168, 64, 1),
            false,
            RTF_UP | RTF_STATIC,
            7,
        );
        append_v4(
            &mut dump4,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::new(10, 0, 0, 1),
            true,
            RTF_UP | RTF_REJECT,
            8,
        );

        let entries4 = parse_rt_dump2_default_routes(&dump4, libc::AF_INET, |idx| match idx {
            7 => Some("en0".to_owned()),
            8 => Some("en1".to_owned()),
            _ => None,
        });
        assert_eq!(entries4.len(), 2);
        assert!(entries4[0].is_ifscope);
        assert_eq!(entries4[0].gateway, "192.168.64.254");
        assert!(!entries4[1].is_ifscope);
        assert_eq!(entries4[1].gateway, "192.168.64.1");

        let picked_override =
            select_default_route(&entries4, Some("en0"), "utun4", is_usable_v4_gateway, |_| {
                true
            })
            .unwrap();
        assert_eq!(picked_override.gateway, "192.168.64.1");
        let picked_auto =
            select_default_route(&entries4, None, "utun4", is_usable_v4_gateway, |_| true)
                .unwrap();
        assert_eq!(picked_auto.gateway, "192.168.64.1");

        // Verify XNU embedded scope ID stripping for IPv6 link-local gateway.
        let mut dump6 = Vec::new();
        let hdr_len = std::mem::size_of::<RtMsgHdr2>();
        dump6.resize(hdr_len, 0);
        let dst6 = make_sockaddr_in6(Ipv6Addr::UNSPECIFIED);
        let gw6 = make_sockaddr_in6(Ipv6Addr::new(0xfe80, 0x0007, 0, 0, 0xbe24, 0x11ff, 0xfedd, 0x695d));
        push_struct_padded(&mut dump6, &dst6, std::mem::size_of::<libc::sockaddr_in6>());
        push_struct_padded(&mut dump6, &gw6, std::mem::size_of::<libc::sockaddr_in6>());
        dump6.extend_from_slice(&[0u8; 4]);
        let hdr6 = RtMsgHdr2 {
            rtm_msglen: dump6.len() as u16,
            rtm_version: RTM_VERSION,
            rtm_type: RTM_GET,
            rtm_index: 7,
            rtm_flags: RTF_UP,
            rtm_addrs: RTA_DST | RTA_GATEWAY | RTA_NETMASK,
            ..Default::default()
        };
        let hdr6_bytes = unsafe {
            std::slice::from_raw_parts((&hdr6 as *const RtMsgHdr2).cast::<u8>(), hdr_len)
        };
        dump6[..hdr_len].copy_from_slice(hdr6_bytes);

        let entries6 = parse_rt_dump2_default_routes(&dump6, libc::AF_INET6, |idx| {
            (idx == 7).then(|| "en0".to_owned())
        });
        assert_eq!(entries6.len(), 1);
        assert_eq!(entries6[0].gateway, "fe80::be24:11ff:fedd:695d%en0");
        assert_eq!(entries6[0].iface, "en0");
    }

    #[test]
    fn sysctl_net_rt_dump2_and_sc_dynamic_store_work_natively() {
        let v4 = list_default_routes_sysctl(libc::AF_INET).expect("sysctl IPv4 dump must succeed");
        let _v6 =
            list_default_routes_sysctl(libc::AF_INET6).expect("sysctl IPv6 dump must succeed");
        for entry in &v4 {
            assert!(is_usable_v4_gateway(&entry.gateway));
            assert!(!entry.iface.is_empty());
            assert!(entry.ifindex > 0);
        }

        let (monitor, _rx) =
            ScDynamicStoreMonitor::start().expect("SCDynamicStore monitor should initialize");
        drop(monitor);
    }

    #[test]
    fn parses_pf_enable_token_from_stdout_or_stderr() {
        use std::os::unix::process::ExitStatusExt;

        let output = Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: Vec::new(),
            stderr: b"pf enabled\nToken : 17492837162\n".to_vec(),
        };
        assert_eq!(parse_pf_enable_token(&output).as_deref(), Some("17492837162"));
    }

    #[test]
    fn anchor_name_is_bounded_safe_and_collision_resistant() {
        let a = anchor_name("rfor-proxy", "80,443", None);
        assert!(a.starts_with("rfor/rforproxy_"));
        assert!(a.len() < 64);

        let fallback = anchor_name("!!!", "80,443", None);
        assert!(fallback.starts_with("rfor/rfor_"));

        // Different ports under the same chain produce distinct anchors.
        let b = anchor_name("rfor-proxy", "8080,8443", None);
        assert_ne!(a, b);

        // Long chains sharing a >24-char prefix produce distinct anchors and stay bounded.
        let long_a = anchor_name("very-long-production-chain-name-instance-alpha", "80,443", None);
        let long_b = anchor_name("very-long-production-chain-name-instance-beta", "80,443", None);
        assert_ne!(long_a, long_b);
        assert!(long_a.len() < 64);
        assert!(long_b.len() < 64);

        // Explicit utun-name differentiates instances with identical chain and ports.
        let u8 = anchor_name("rfor-proxy", "80,443", Some("utun8"));
        let u9 = anchor_name("rfor-proxy", "80,443", Some("utun9"));
        assert_ne!(u8, u9);

        // Deterministic across restarts with identical config.
        assert_eq!(a, anchor_name("rfor-proxy", "80,443", None));
    }

    #[test]
    fn validates_pf_ports_against_injection() {
        assert!(validate_ports("").is_ok());
        assert!(validate_ports("80,443,8080:8090").is_ok());
        assert!(validate_ports("80; rm -rf /").is_err());
        assert!(validate_ports("80\npass all").is_err());
    }

    #[test]
    fn renders_pf_rules_for_forwarded_utun() {
        let bypass = BypassCidrs {
            v4: vec!["30.0.0.0/8".to_owned()],
            v6: vec!["2001:db8:cafe::/48".to_owned()],
        };
        let rules = render_pf_rules(
            "utun7",
            "80,443,53",
            false,
            true,
            &["192.168.64.2/32".to_owned()],
            &["fd00::2/128".to_owned()],
            &bypass,
        )
        .unwrap();

        assert!(rules.contains("pass in quick on utun7 all no state"));
        assert!(rules.contains("table <rfor_np4>"));
        assert!(rules.contains("table <rfor_np6>"));
        assert!(rules.contains("192.168.64.2/32"));
        assert!(rules.contains("30.0.0.0/8"));
        assert!(rules.contains("fd00::2/128"));
        assert!(rules.contains("2001:db8:cafe::/48"));
        assert!(rules.contains(
            "pass in quick on !lo0 route-to (utun7 198.19.254.2) inet proto tcp from any to !<rfor_np4> port { 80,443,53 } no state"
        ));
        assert!(rules.contains(
            "pass in quick on !lo0 route-to (utun7 198.19.254.2) inet proto udp from any to !<rfor_np4> port { 80,443,53 } no state"
        ));
        assert!(rules.contains(
            "pass in quick on !lo0 route-to (utun7 fd72:666f:7200::2) inet6 proto tcp from any to !<rfor_np6> port { 80,443,53 } no state"
        ));
        assert!(rules.contains(
            "pass in quick on !lo0 route-to (utun7 fd72:666f:7200::2) inet6 proto udp from any to !<rfor_np6> port { 80,443,53 } no state"
        ));
    }

    #[test]
    fn renders_pf_rules_without_ports_ipv6_or_udp() {
        let rules =
            render_pf_rules("utun3", "", true, false, &[], &[], &BypassCidrs::default()).unwrap();
        assert!(!rules.contains("inet6"));
        assert!(!rules.contains("proto udp"));
        assert!(!rules.contains("port {"));
        assert!(rules.contains(
            "pass in quick on !lo0 route-to (utun3 198.19.254.2) inet proto tcp from any to !<rfor_np4> no state"
        ));
    }

    #[test]
    fn userspace_bypass_filter_matches_defaults_custom_cidrs_and_mapped_ipv6() {
        let bypass = BypassCidrs {
            v4: vec!["1.0.0.1/32".to_owned(), "30.0.0.0/8".to_owned()],
            v6: vec!["2001:db8:cafe::/48".to_owned()],
        };
        let filter = BypassFilter::for_local(&bypass);

        assert!(filter.matches("10.1.2.3".parse().unwrap()));
        assert!(filter.matches("172.16.0.1".parse().unwrap()));
        assert!(filter.matches("192.168.1.50".parse().unwrap()));
        assert!(filter.matches("100.64.0.1".parse().unwrap()));
        assert!(filter.matches("127.0.0.1".parse().unwrap()));
        assert!(filter.matches("169.254.1.1".parse().unwrap()));
        assert!(filter.matches("198.19.254.1".parse().unwrap()));
        assert!(filter.matches("198.19.254.2".parse().unwrap()));
        assert!(!filter.matches("198.19.254.4".parse().unwrap()));
        assert!(filter.matches("1.0.0.1".parse().unwrap()));
        assert!(filter.matches("30.221.96.1".parse().unwrap()));
        assert!(filter.matches("::ffff:10.0.0.1".parse().unwrap()));
        assert!(filter.matches("::ffff:1.0.0.1".parse().unwrap()));
        assert!(!filter.matches("1.1.1.1".parse().unwrap()));
        assert!(!filter.matches("8.8.8.8".parse().unwrap()));

        assert!(filter.matches("fd12:3456::1".parse().unwrap()));
        assert!(filter.matches("fe80::1".parse().unwrap()));
        assert!(filter.matches("::1".parse().unwrap()));
        assert!(filter.matches("2001:db8:cafe::1".parse().unwrap()));
        assert!(!filter.matches("2606:4700:4700::1111".parse().unwrap()));

        let empty = BypassFilter::empty();
        assert!(!empty.matches("10.0.0.1".parse().unwrap()));
        assert!(!empty.matches("1.0.0.1".parse().unwrap()));
        assert!(!empty.matches("fd00::1".parse().unwrap()));
    }

    #[test]
    fn manual_egress_resolves_loopback_and_rejects_missing_interface() {
        struct ClearActiveState;
        impl Drop for ClearActiveState {
            fn drop(&mut self) {
                *ACTIVE_STATE
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
            }
        }
        let _guard = ClearActiveState;

        assert!(configure_manual_egress("rfor_nonexistent_if0").is_err());

        configure_manual_egress("lo0").expect("lo0 must resolve on macOS");
        let lo0_idx = nix::net::if_::if_nametoindex("lo0").unwrap();
        assert_eq!(egress_ifindex(true), Some(lo0_idx));
        assert_eq!(egress_ifindex(false), Some(lo0_idx));
        assert_eq!(current_egress_ifindices(), (Some(lo0_idx), Some(lo0_idx)));
    }

    #[test]
    fn relevant_rtm_types_filter_routing_and_interface_events() {
        for rtm in [0x1u8, 0x2, 0x3, 0xc, 0xd, 0xe, 0x12] {
            assert!(
                is_relevant_rtm_type(rtm),
                "expected rtm type {:#x} relevant",
                rtm
            );
        }
        for noise in [0x0u8, 0x4, 0x7, 0xa, 0x11, 0xff] {
            assert!(
                !is_relevant_rtm_type(noise),
                "expected rtm type {:#x} ignored",
                noise
            );
        }

        // Verify rtm_pid filtering suppresses our own RTM_ADD/DELETE/CHANGE
        // while keeping external route mutations and address/interface events.
        let make_rtm_bytes = |rtm_type: u8, pid: libc::pid_t| -> Vec<u8> {
            let hdr = RtMsgHdr {
                rtm_msglen: std::mem::size_of::<RtMsgHdr>() as u16,
                rtm_version: RTM_VERSION,
                rtm_type,
                rtm_pid: pid,
                ..Default::default()
            };
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    (&hdr as *const RtMsgHdr).cast::<u8>(),
                    std::mem::size_of::<RtMsgHdr>(),
                )
            };
            bytes.to_vec()
        };

        let self_pid = 4242;
        assert!(!is_external_relevant_rtm_msg(&make_rtm_bytes(RTM_ADD, self_pid), self_pid));
        assert!(!is_external_relevant_rtm_msg(&make_rtm_bytes(RTM_DELETE, self_pid), self_pid));
        assert!(!is_external_relevant_rtm_msg(&make_rtm_bytes(RTM_CHANGE, self_pid), self_pid));
        assert!(is_external_relevant_rtm_msg(&make_rtm_bytes(RTM_ADD, 9999), self_pid));
        assert!(is_external_relevant_rtm_msg(&make_rtm_bytes(RTM_DELETE, 0), self_pid));
        // Interface/address messages (RTM_NEWADDR=0xc) do not carry rtm_pid and must never be suppressed.
        assert!(is_external_relevant_rtm_msg(&make_rtm_bytes(0xc, self_pid), self_pid));
        assert!(is_external_relevant_rtm_msg(&[0, 0, RTM_VERSION, 0xc], self_pid));
    }

    #[test]
    fn usable_gateway_filters_link_layer_and_invalid_strings() {
        assert!(is_usable_v4_gateway("192.168.1.1"));
        assert!(is_usable_v4_gateway("10.0.0.1"));
        assert!(!is_usable_v4_gateway(""));
        assert!(!is_usable_v4_gateway("link#4"));
        assert!(!is_usable_v4_gateway("en0"));
        assert!(!is_usable_v4_gateway("fe80::1%en0"));

        assert!(is_usable_v6_gateway("fe80::1%en0"));
        assert!(is_usable_v6_gateway("2001:db8::1"));
        assert!(!is_usable_v6_gateway(""));
        assert!(!is_usable_v6_gateway("link#14"));
    }

    #[test]
    fn pf_route_enobufs_triggers_reconcile_and_rcvbuf_succeeds() {
        let enobufs = std::io::Error::from_raw_os_error(libc::ENOBUFS);
        assert!(should_reconcile_on_pf_route_error(&enobufs));
        let eintr = std::io::Error::from_raw_os_error(libc::EINTR);
        assert!(!should_reconcile_on_pf_route_error(&eintr));

        let raw_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        assert!(raw_fd >= 0);
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        configure_pf_route_rcvbuf(fd.as_raw_fd()).expect("SO_RCVBUF should succeed");
    }
}
