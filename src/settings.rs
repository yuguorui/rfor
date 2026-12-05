use std::collections::{HashMap, HashSet};
use std::fmt::Display;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Parser;
use config::{Config, ConfigError, Environment, File, ValueKind};
use fqdn::FQDN;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use itertools::Itertools;
use serde::{Serialize, Serializer};
use tracing::warn;

use crate::rules::{OutboundName, OutboundTarget, RouteTable};
use crate::utils::{vec_to_array, ToV6Net};

const DIRECT_OUTBOUND_NAME: &str = "DIRECT";
const DROP_OUTBOUND_NAME: &str = "DROP";
const DEFAULT_IPTABLES_PROXY_MARK: u32 = 0xff42;
const DEFAULT_IPTABLES_DIRECT_MARK: u32 = 0xff43;
const DEFAULT_IPTABLES_PROXY_CHAIN_NAME: &str = "rfor-proxy";
const DEFAULT_IPTABLES_MARK_CHAIN_NAME: &str = "rfor-mark";
const DEFAULT_IPRULE_TABLE: u8 = 0x42;
const DEFAULT_IPFW_RULE_BASE: u16 = 64000;

/// A simple but fast traffic forwarder with routing.
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// config file filepath
    #[arg(short, long, default_value = "config.yaml")]
    config: String,

    /// working directory
    #[arg(short, long, default_value = ".")]
    work_dir: String,

    /// enable pprof
    #[arg(long, num_args(0..=1), default_missing_value = "flamegraph.svg")]
    pprof: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortError {
    ZeroPort(String),
    InvalidNumber { token: String, part: String },
    InvalidRangeFormat(String),
    ReversedRange { start: u16, end: u16 },
    EmptyToken,
}

impl Display for PortError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PortError::ZeroPort(tok) => write!(f, "port 0 is not allowed in '{}'", tok),
            PortError::InvalidNumber { token, part } => {
                write!(f, "invalid port number '{}' in '{}'", part, token)
            }
            PortError::InvalidRangeFormat(tok) => {
                write!(f, "port range must be start-end, got '{}'", tok)
            }
            PortError::ReversedRange { start, end } => {
                write!(f, "port range start ({}) exceeds end ({})", start, end)
            }
            PortError::EmptyToken => write!(f, "empty port token"),
        }
    }
}

impl std::error::Error for PortError {}

impl From<PortError> for ConfigError {
    fn from(err: PortError) -> Self {
        ConfigError::Message(err.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PortRange {
    start: NonZeroU16,
    end: NonZeroU16,
}

impl PortRange {
    pub fn new(start: u16, end: u16) -> Result<Self, PortError> {
        let Some(s) = NonZeroU16::new(start) else {
            return Err(PortError::ZeroPort(format!("{start}-{end}")));
        };
        let Some(e) = NonZeroU16::new(end) else {
            return Err(PortError::ZeroPort(format!("{start}-{end}")));
        };
        if s > e {
            return Err(PortError::ReversedRange { start, end });
        }
        Ok(Self { start: s, end: e })
    }

    pub fn single(port: u16) -> Result<Self, PortError> {
        let Some(p) = NonZeroU16::new(port) else {
            return Err(PortError::ZeroPort(port.to_string()));
        };
        Ok(Self { start: p, end: p })
    }

    pub fn start(self) -> NonZeroU16 {
        self.start
    }

    pub fn end(self) -> NonZeroU16 {
        self.end
    }

    pub fn contains(self, port: u16) -> bool {
        port >= self.start.get() && port <= self.end.get()
    }

    pub fn parse_token(raw: &str) -> Result<Self, PortError> {
        let token = raw.trim();
        if token.is_empty() {
            return Err(PortError::EmptyToken);
        }
        let has_dash = token.contains('-');
        let has_colon = token.contains(':');
        if has_dash && has_colon {
            return Err(PortError::InvalidRangeFormat(token.to_string()));
        }
        let sep = if has_dash {
            Some('-')
        } else if has_colon {
            Some(':')
        } else {
            None
        };
        if let Some(sep) = sep {
            let mut parts = token.split(sep);
            let Some(start_s) = parts.next() else {
                return Err(PortError::InvalidRangeFormat(token.to_string()));
            };
            let Some(end_s) = parts.next() else {
                return Err(PortError::InvalidRangeFormat(token.to_string()));
            };
            if parts.next().is_some() {
                return Err(PortError::InvalidRangeFormat(token.to_string()));
            }
            let start = start_s.trim().parse::<u16>().map_err(|_| PortError::InvalidNumber {
                token: token.to_string(),
                part: start_s.trim().to_string(),
            })?;
            let end = end_s.trim().parse::<u16>().map_err(|_| PortError::InvalidNumber {
                token: token.to_string(),
                part: end_s.trim().to_string(),
            })?;
            Self::new(start, end)
        } else {
            let port = token.parse::<u16>().map_err(|_| PortError::InvalidNumber {
                token: token.to_string(),
                part: token.to_string(),
            })?;
            Self::single(port)
        }
    }
}

/// Canonical, sorted, merged, non-overlapping set of non-zero port ranges.
/// An empty `PortSet` means "all ports" in backends that allow wildcard matching.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PortSet(Vec<PortRange>);

impl PortSet {
    pub fn empty() -> Self {
        Self(Vec::new())
    }

    pub fn from_ranges(mut ranges: Vec<PortRange>) -> Self {
        ranges.sort();
        let mut merged: Vec<PortRange> = Vec::with_capacity(ranges.len());
        for range in ranges {
            if let Some(last) = merged.last_mut() {
                if last.end.get().saturating_add(1) >= range.start.get() {
                    if range.end > last.end {
                        last.end = range.end;
                    }
                    continue;
                }
            }
            merged.push(range);
        }
        Self(merged)
    }

    pub fn parse(s: &str) -> Result<Self, PortError> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Ok(Self::empty());
        }
        let mut ranges = Vec::new();
        for tok in trimmed.split(',') {
            ranges.push(PortRange::parse_token(tok)?);
        }
        Ok(Self::from_ranges(ranges))
    }

    pub fn from_yaml_values(values: &[config::Value]) -> Result<Self, ConfigError> {
        let mut ranges = Vec::with_capacity(values.len());
        for v in values {
            let s = v
                .clone()
                .into_string()
                .map_err(|e| ConfigError::Message(format!("port must be a number or string: {}", e)))?;
            ranges.push(PortRange::parse_token(&s)?);
        }
        Ok(Self::from_ranges(ranges))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn ranges(&self) -> &[PortRange] {
        &self.0
    }

    pub fn matches(&self, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        self.0.is_empty() || self.0.iter().any(|r| r.contains(port))
    }

    /// Format with `:` for range endpoints (Linux iptables multiport, OpenBSD PF).
    pub fn to_colon_string(&self) -> String {
        self.format_with(':')
    }

    /// Format with `-` for range endpoints (canonical YAML/GUI, FreeBSD ipfw).
    pub fn to_dash_string(&self) -> String {
        self.format_with('-')
    }

    fn format_with(&self, sep: char) -> String {
        self.0
            .iter()
            .map(|r| {
                if r.start == r.end {
                    r.start.to_string()
                } else {
                    format!("{}{}{}", r.start, sep, r.end)
                }
            })
            .join(",")
    }
}

impl Display for PortSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_dash_string())
    }
}

impl Serialize for PortSet {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_dash_string())
    }
}

#[derive(Serialize)]
pub enum InterceptMode {
    TPROXY {
        local_traffic: bool,
        ports: PortSet,
        proxy_mark: u32,
        direct_mark: u32,
        proxy_chain: String,
        mark_chain: String,
        rule_table_index: u8,
    },
    REDIRECT {
        local_traffic: bool,
        ports: PortSet,
        direct_mark: u32,
        proxy_chain: String,
    },
    IPFW {
        local_traffic: bool,
        ports: PortSet,
        rule_base: u16,
        proxy_chain: String,
    },
    PF {
        local_traffic: bool,
        ports: PortSet,
        proxy_chain: String,
    },
    NE {
        ports: PortSet,
    },
    MANUAL,
}

fn serialize_ipnet_list<T: Display, S: Serializer>(
    list: &[T],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq;
    let mut seq = serializer.serialize_seq(Some(list.len()))?;
    for item in list {
        seq.serialize_element(&item.to_string())?;
    }
    seq.end()
}

#[derive(Serialize, Default, Clone, Debug, PartialEq, Eq)]
pub struct BypassCidrs {
    #[serde(serialize_with = "serialize_ipnet_list")]
    pub v4: Vec<Ipv4Net>,
    #[serde(serialize_with = "serialize_ipnet_list")]
    pub v6: Vec<Ipv6Net>,
}

impl BypassCidrs {
    #[allow(dead_code)]
    pub(crate) fn merged_v4(&self, base: &[&str], local: &[String]) -> Vec<String> {
        merge_cidr_lists(base, local, &self.v4)
    }

    #[allow(dead_code)]
    pub(crate) fn merged_v6(&self, base: &[&str], local: &[String]) -> Vec<String> {
        merge_cidr_lists(base, local, &self.v6)
    }
}

#[allow(dead_code)]
fn merge_cidr_lists<T: Display>(base: &[&str], local: &[String], bypass: &[T]) -> Vec<String> {
    let mut out: Vec<String> = base.iter().map(|s| (*s).to_owned()).collect();
    out.extend(local.iter().cloned());
    out.extend(bypass.iter().map(ToString::to_string));
    out.sort();
    out.dedup();
    out
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AppPattern(String);

impl AppPattern {
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ConfigError::Message(
                "app pattern must not be empty".to_string(),
            ));
        }
        Ok(Self(trimmed.to_ascii_lowercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn matches(&self, candidate: &str) -> bool {
        if let Some(prefix) = self.0.strip_suffix('*') {
            candidate.starts_with(prefix)
        } else {
            candidate == self.0
        }
    }
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub enum AppFilterMode {
    Blocklist(Vec<AppPattern>),
    Allowlist {
        allow: Vec<AppPattern>,
        exclude: Vec<AppPattern>,
    },
}

impl Default for AppFilterMode {
    fn default() -> Self {
        Self::Blocklist(Vec::new())
    }
}

/// Optional positive session limit (`None` = unlimited).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionLimit(Option<NonZeroUsize>);

impl SessionLimit {
    pub const fn unlimited() -> Self {
        Self(None)
    }

    pub const fn bounded(limit: NonZeroUsize) -> Self {
        Self(Some(limit))
    }

    pub fn from_raw(value: usize) -> Self {
        Self(NonZeroUsize::new(value))
    }

    pub fn get(self) -> Option<NonZeroUsize> {
        self.0
    }

    pub fn is_reached(self, current: usize) -> bool {
        self.0.is_some_and(|limit| current >= limit.get())
    }

    pub fn parse_config_int(val: i64, field: &str) -> Result<Self, ConfigError> {
        if val < 0 {
            return Err(ConfigError::Message(format!(
                "{field} must be >= 0 (0 = unlimited), got {val}"
            )));
        }
        let n = usize::try_from(val).map_err(|_| {
            ConfigError::Message(format!("{field} value {val} exceeds platform limit"))
        })?;
        Ok(Self::from_raw(n))
    }
}

impl Serialize for SessionLimit {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(self.0.map_or(0, |n| n.get() as u64))
    }
}

impl Display for SessionLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(n) => write!(f, "{n}"),
            None => write!(f, "unlimited"),
        }
    }
}

/// Optional positive per-second rate limit (`None` = unlimited).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimit(Option<NonZeroU32>);

impl RateLimit {
    pub const fn unlimited() -> Self {
        Self(None)
    }

    pub const fn per_sec(limit: NonZeroU32) -> Self {
        Self(Some(limit))
    }

    pub fn from_raw(value: u32) -> Self {
        Self(NonZeroU32::new(value))
    }

    pub fn get(self) -> Option<NonZeroU32> {
        self.0
    }

    pub fn parse_config_int(val: i64, field: &str) -> Result<Self, ConfigError> {
        if val < 0 {
            return Err(ConfigError::Message(format!(
                "{field} must be >= 0 (0 = unlimited), got {val}"
            )));
        }
        let n = u32::try_from(val).map_err(|_| {
            ConfigError::Message(format!("{field} value {val} exceeds maximum {}", u32::MAX))
        })?;
        Ok(Self::from_raw(n))
    }
}

impl Serialize for RateLimit {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(self.0.map_or(0, NonZeroU32::get))
    }
}

/// Strictly positive, bounded timeout in seconds (prevents `Instant + Duration` overflow).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeoutSecs(NonZeroU64);

impl TimeoutSecs {
    /// Upper bound (365 days) safely avoids `Instant + Duration` overflow on all OSes.
    pub const MAX_SECS: u64 = 365 * 24 * 60 * 60;

    pub const fn new(secs: NonZeroU64) -> Self {
        Self(secs)
    }

    pub fn as_secs(self) -> u64 {
        self.0.get()
    }

    pub fn as_duration(self) -> Duration {
        Duration::from_secs(self.0.get())
    }

    pub fn parse_config_int(val: i64, field: &str) -> Result<Self, ConfigError> {
        if val <= 0 {
            return Err(ConfigError::Message(format!(
                "{field} must be > 0, got {val}"
            )));
        }
        let secs = val as u64;
        if secs > Self::MAX_SECS {
            return Err(ConfigError::Message(format!(
                "{field} must be <= {} seconds, got {secs}",
                Self::MAX_SECS
            )));
        }
        let nz = NonZeroU64::new(secs).expect("checked > 0");
        Ok(Self(nz))
    }
}

impl Serialize for TimeoutSecs {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(self.0.get())
    }
}

#[derive(Serialize)]
pub struct Settings {
    pub debug: bool,
    pub pprof: Option<String>,
    pub disable_ipv6: bool,
    pub tproxy_listen: Option<String>,
    pub socks5_listen: Option<String>,
    pub redirect_listen: Option<String>,
    #[serde(skip)]
    pub routetable: RouteTable,
    pub intercept_mode: InterceptMode,
    pub bypass_cidrs: BypassCidrs,
    pub app_filter: AppFilterMode,
    pub udp_enable: bool,
    pub udp_timeout: TimeoutSecs,
    pub udp_fullcone: bool,
    /// Maximum number of sockets per fullcone session (`None` = unlimited)
    pub udp_fullcone_max_sockets: SessionLimit,
    /// Per-socket idle timeout in fullcone mode
    pub udp_fullcone_socket_timeout: TimeoutSecs,
    /// Maximum new fullcone connections per second per session (`None` = unlimited)
    pub udp_fullcone_rate_limit: RateLimit,
    /// Maximum number of concurrent UDP sessions (`None` = unlimited)
    pub udp_max_sessions: SessionLimit,
    /// How to answer requests rejected by a DROP outbound, per protocol
    pub drop_reply: DropReply,
}

/// Per-protocol reply behavior for requests rejected by a DROP outbound.
/// Silent by default; extend with more protocols (e.g. tls: alert) as needed.
#[derive(Serialize, Default)]
pub struct DropReply {
    pub dns: DnsDropReply,
}

#[derive(Serialize, Default, Clone, Copy, PartialEq)]
pub enum DnsDropReply {
    #[default]
    Silent,
    Nxdomain,
}

impl Settings {
    pub fn new() -> Result<Self, ConfigError> {
        Self::load()
    }

    pub fn to_yaml(&self) -> String {
        serde_yaml::to_string(self).unwrap_or_else(|e| format!("<failed to serialize: {}>", e))
    }

    pub fn load() -> Result<Self, ConfigError> {
        let args = Args::parse();
        std::env::set_current_dir(&args.work_dir).map_err(|e| {
            ConfigError::Message(format!(
                "Failed to set working directory '{}': {}",
                args.work_dir, e
            ))
        })?;

        let s = Config::builder()
            .add_source(File::with_name(&args.config))
            .add_source(Environment::with_prefix("rfor"))
            .build()?;

        Self::from_config(&s, args.pprof, &[], false)
    }

    pub fn from_yaml_str(yaml: &str) -> Result<Self, ConfigError> {
        Self::from_yaml_str_with_geo_dirs(yaml, &[])
    }

    pub fn from_yaml_str_with_geo_dirs(
        yaml: &str,
        geo_dirs: &[PathBuf],
    ) -> Result<Self, ConfigError> {
        let s = Config::builder()
            .add_source(File::from_str(yaml, config::FileFormat::Yaml))
            .build()?;
        Self::from_config(&s, None, geo_dirs, !geo_dirs.is_empty())
    }

    /// Strict fail-closed loader used by the root macOS Network Extension:
    /// only bare Geo filenames inside `geo_dirs` are permitted even if `geo_dirs` is empty.
    pub fn from_yaml_str_with_restricted_geo_dirs(
        yaml: &str,
        geo_dirs: &[PathBuf],
    ) -> Result<Self, ConfigError> {
        let s = Config::builder()
            .add_source(File::from_str(yaml, config::FileFormat::Yaml))
            .build()?;
        Self::from_config(&s, None, geo_dirs, true)
    }

    fn from_config(
        s: &Config,
        pprof_override: Option<String>,
        geo_dirs: &[PathBuf],
        restricted_geo_dirs: bool,
    ) -> Result<Self, ConfigError> {
        /* 1. Setup the initial rules object. */
        let mut route = RouteTable::new();

        /* 2. Parse the outbounds section */
        parse_outbounds(s, &mut route)?;

        /* 3. Populate the DIRECT/DROP rule. */
        ensure_default_outbounds(&mut route)?;

        /* 4. Parse the actual rules. */
        parse_route_rules(s, &mut route, geo_dirs, restricted_geo_dirs)?;

        /* 5. Parse the Intercept Mode */
        let intercept_mode = parse_intercept_mode(s)?;
        let bypass_cidrs = parse_bypass_cidrs(s)?;
        let app_filter = parse_app_filter(s)?;

        /* 6. Parse the UDP enabling */
        let udp_enable = match &intercept_mode {
            InterceptMode::TPROXY { .. }
            | InterceptMode::IPFW { .. }
            | InterceptMode::PF { .. }
            | InterceptMode::NE { .. }
            | InterceptMode::MANUAL => {
                // The canonical key is `udp-enabled`; keep `udp-enable` as a
                // deprecated alias so existing configs keep working.
                match (s.get_bool("udp-enabled"), s.get_bool("udp-enable")) {
                    (Ok(enabled), _) => enabled,
                    (Err(_), Ok(enabled)) => {
                        warn!("config key `udp-enable` is deprecated, use `udp-enabled` instead");
                        enabled
                    }
                    (Err(_), Err(_)) => true,
                }
            }
            InterceptMode::REDIRECT { .. } => {
                warn!("UDP is not supported in REDIRECT mode, disabling it.");
                false
            }
        };

        let pprof = if let Some(p) = pprof_override {
            Some(p)
        } else {
            // Check config
            if let Ok(path) = s.get::<String>("pprof") {
                Some(path)
            } else if let Ok(true) = s.get_bool("pprof") {
                Some("flamegraph.svg".to_string())
            } else {
                None
            }
        };

        let udp_timeout = parse_config_timeout(s, "udp-timeout", 60)?;
        let udp_fullcone_max_sockets =
            parse_config_session_limit(s, "udp-fullcone-max-sockets", 64)?;
        let udp_fullcone_socket_timeout =
            parse_config_timeout(s, "udp-fullcone-socket-timeout", 30)?;
        let udp_fullcone_rate_limit =
            parse_config_rate_limit(s, "udp-fullcone-rate-limit", 10)?;
        let udp_max_sessions = parse_config_session_limit(s, "udp-max-sessions", 1024)?;

        let settings = Settings {
            debug: s.get_bool("debug").unwrap_or(false),
            pprof,
            disable_ipv6: s.get_bool("disable-ipv6").unwrap_or(false),
            tproxy_listen: s.get::<String>("tproxy-listen").ok(),
            socks5_listen: s.get::<String>("socks5-listen").ok(),
            redirect_listen: s.get::<String>("redirect-listen").ok(),
            routetable: route,
            intercept_mode,
            bypass_cidrs,
            app_filter,
            udp_enable,
            udp_timeout,
            udp_fullcone: s.get_bool("udp-fullcone").unwrap_or(false),
            udp_fullcone_max_sockets,
            udp_fullcone_socket_timeout,
            udp_fullcone_rate_limit,
            udp_max_sessions,
            drop_reply: parse_drop_reply(s)?,
        };

        // Validate settings
        validate_settings(&settings)?;

        Ok(settings)
    }
}

fn get_optional_i64(s: &Config, key: &str) -> Result<Option<i64>, ConfigError> {
    match s.get::<config::Value>(key) {
        Ok(v) if matches!(v.kind, ValueKind::Nil) => Ok(None),
        Ok(v) => v
            .into_int()
            .map(Some)
            .map_err(|e| ConfigError::Message(format!("invalid integer for '{key}': {e}"))),
        Err(ConfigError::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

fn parse_config_timeout(
    s: &Config,
    key: &str,
    default_secs: i64,
) -> Result<TimeoutSecs, ConfigError> {
    let val = get_optional_i64(s, key)?.unwrap_or(default_secs);
    TimeoutSecs::parse_config_int(val, key)
}

fn parse_config_session_limit(
    s: &Config,
    key: &str,
    default: i64,
) -> Result<SessionLimit, ConfigError> {
    let val = get_optional_i64(s, key)?.unwrap_or(default);
    SessionLimit::parse_config_int(val, key)
}

fn parse_config_rate_limit(
    s: &Config,
    key: &str,
    default: i64,
) -> Result<RateLimit, ConfigError> {
    let val = get_optional_i64(s, key)?.unwrap_or(default);
    RateLimit::parse_config_int(val, key)
}

fn parse_outbounds(s: &Config, route: &mut RouteTable) -> Result<(), ConfigError> {
    let outbounds = s.get_array("outbounds").unwrap_or_default();

    for outbound_value in outbounds {
        let outbound = outbound_value
            .into_table()
            .map_err(|e| ConfigError::Message(format!("Failed to parse outbound: {}", e)))?;

        let raw_name = parse_required_field(&outbound, "name")?;
        let name = OutboundName::new(raw_name)?;

        let target = match outbound.get("url") {
            None => OutboundTarget::Direct,
            Some(v) if matches!(v.kind, ValueKind::Nil) => OutboundTarget::Direct,
            Some(v) => {
                let raw = v.clone().into_string().map_err(|e| {
                    ConfigError::Message(format!(
                        "outbound '{}' url must be a string: {}",
                        name, e
                    ))
                })?;
                let trimmed = raw.trim();
                let url: url::Url = trimmed.parse().map_err(|e| {
                    ConfigError::Message(format!(
                        "outbound '{}' has invalid url '{}': {}",
                        name, trimmed, e
                    ))
                })?;
                OutboundTarget::try_from(url).map_err(|e| {
                    ConfigError::Message(format!("outbound '{}' has invalid url: {}", name, e))
                })?
            }
        };

        let bind_range = parse_bind_range(&outbound)?;

        route.add_outbound(name, target, bind_range);
    }

    Ok(())
}

fn parse_required_field(
    outbound: &std::collections::HashMap<String, config::Value>,
    field: &str,
) -> Result<String, ConfigError> {
    outbound
        .get(field)
        .and_then(|v| v.clone().into_string().ok())
        .ok_or_else(|| ConfigError::Message(format!("Missing required field: {}", field)))
}

fn parse_bind_range(
    outbound: &std::collections::HashMap<String, config::Value>,
) -> Result<Option<iprange::IpRange<ipnet::Ipv6Net>>, ConfigError> {
    if let Some(items) = outbound.get("bind_range") {
        let items = items
            .clone()
            .into_array()
            .map_err(|e| ConfigError::Message(format!("bind_range must be an array: {}", e)))?;

        let mut bind_range = iprange::IpRange::<ipnet::Ipv6Net>::new();

        for item in items {
            let cidr_str = item.into_string().map_err(|e| {
                ConfigError::Message(format!("bind_range item must be a string: {}", e))
            })?;

            let cidr = cidr_str.parse().map_err(|e| {
                ConfigError::Message(format!("Invalid bind_range CIDR '{}': {}", cidr_str, e))
            })?;

            bind_range.add(cidr);
        }

        Ok(Some(bind_range))
    } else {
        Ok(None)
    }
}

fn cidr_to_ipv6net(cidr: &crate::protos::common::CIDR) -> Option<ipnet::Ipv6Net> {
    match cidr.ip.len() {
        4 => vec_to_array::<u8, 4>(cidr.ip.clone()).and_then(|arr| {
            ipnet::Ipv6Net::new(
                Ipv4Addr::from(arr).to_ipv6_mapped(),
                cidr.prefix as u8 + (128 - 32),
            )
            .ok()
        }),
        16 => vec_to_array::<u8, 16>(cidr.ip.clone())
            .and_then(|arr| ipnet::Ipv6Net::new(Ipv6Addr::from(arr), cidr.prefix as u8).ok()),
        _ => None,
    }
}

fn ensure_default_outbounds(route: &mut RouteTable) -> Result<(), ConfigError> {
    if route.get_outbound_by_name(DIRECT_OUTBOUND_NAME).is_none() {
        route.add_outbound(
            OutboundName::new(DIRECT_OUTBOUND_NAME)?,
            OutboundTarget::Direct,
            None,
        );
    }

    if route.get_outbound_by_name(DROP_OUTBOUND_NAME).is_none() {
        route.add_outbound(
            OutboundName::new(DROP_OUTBOUND_NAME)?,
            OutboundTarget::Drop,
            None,
        );
    }

    Ok(())
}

fn validate_settings(settings: &Settings) -> Result<(), ConfigError> {
    // At least one listener should be configured (or macOS NE transparent proxy active)
    if settings.tproxy_listen.is_none()
        && settings.socks5_listen.is_none()
        && settings.redirect_listen.is_none()
        && !matches!(settings.intercept_mode, InterceptMode::NE { .. })
    {
        return Err(ConfigError::Message(
            "At least one listener (tproxy-listen, socks5-listen, or redirect-listen) must be configured.".to_string()
        ));
    }

    Ok(())
}

fn parse_drop_reply(s: &Config) -> Result<DropReply, ConfigError> {
    let mut reply = DropReply::default();

    let table = match s.get_table("drop-reply") {
        Err(_) => return Ok(reply),
        Ok(t) => t,
    };

    if let Some(v) = table.get("dns") {
        let value = v
            .clone()
            .into_string()
            .map(|s| s.to_lowercase())
            .map_err(|e| ConfigError::Message(format!("Failed to parse drop-reply.dns: {}", e)))?;
        reply.dns = match value.as_str() {
            "silent" | "none" => DnsDropReply::Silent,
            "nxdomain" => DnsDropReply::Nxdomain,
            _ => {
                return Err(ConfigError::Message(format!(
                    "invalid drop-reply.dns '{}', expect silent|nxdomain",
                    value
                )))
            }
        };
    }

    Ok(reply)
}

fn parse_intercept_mode(s: &Config) -> Result<InterceptMode, ConfigError> {
    let table = match s.get_table("traffic-intercept") {
        Err(_) => return Ok(InterceptMode::MANUAL),
        Ok(t) => t,
    };

    let mode = table
        .get("mode")
        .ok_or_else(|| ConfigError::Message("mode field not found.".to_string()))?
        .clone()
        .into_string()
        .map(|s| s.to_lowercase())
        .map_err(|e| ConfigError::Message(format!("Failed to parse mode: {}", e)))?;

    match mode.as_str() {
        "manual" => return Ok(InterceptMode::MANUAL),
        "auto" | "tproxy" | "ipfw" | "pf" | "ne" | "redirect" => {
            let capture_local_traffic = table
                .get("local-traffic")
                .and_then(|v| v.clone().into_bool().ok())
                .unwrap_or(false);

            let ports = match table.get("ports") {
                Some(v) if !matches!(v.kind, ValueKind::Nil) => {
                    let arr = v.clone().into_array().map_err(|e| {
                        ConfigError::Message(format!("ports must be an array: {}", e))
                    })?;
                    PortSet::from_yaml_values(&arr)?
                }
                _ => PortSet::empty(),
            };

            let proxy_mark =
                parse_optional_int_field(&table, "proxy-mark", DEFAULT_IPTABLES_PROXY_MARK)?;
            let direct_mark =
                parse_optional_int_field(&table, "direct-mark", DEFAULT_IPTABLES_DIRECT_MARK)?;
            let proxy_chain = parse_optional_string_field(
                &table,
                "tproxy-proxy-chain",
                DEFAULT_IPTABLES_PROXY_CHAIN_NAME,
            );
            let mark_chain = parse_optional_string_field(
                &table,
                "tproxy-mark-chain",
                DEFAULT_IPTABLES_MARK_CHAIN_NAME,
            );
            let rule_table_index =
                parse_optional_int_field_u8(&table, "rule-table", DEFAULT_IPRULE_TABLE)?;

            if mode == "redirect" {
                if cfg!(any(target_os = "freebsd", target_os = "openbsd", target_os = "macos")) {
                    return Err(ConfigError::Message(
                        "redirect mode is not supported on this platform; use auto/tproxy or manual"
                            .to_string(),
                    ));
                }
                return Ok(InterceptMode::REDIRECT {
                    local_traffic: capture_local_traffic,
                    ports,
                    direct_mark,
                    proxy_chain,
                });
            }

            if mode == "pf" && !cfg!(target_os = "openbsd") {
                return Err(ConfigError::Message(
                    "pf mode is only supported on OpenBSD; use auto/tproxy".to_string(),
                ));
            }

            if mode == "ne" && !cfg!(target_os = "macos") {
                return Err(ConfigError::Message(
                    "ne mode is only supported on macOS; use auto/tproxy".to_string(),
                ));
            }

            if mode == "ipfw" || cfg!(target_os = "freebsd") {
                if !cfg!(target_os = "freebsd") {
                    return Err(ConfigError::Message(
                        "ipfw mode is only supported on FreeBSD; use auto/tproxy"
                            .to_string(),
                    ));
                }
                let rule_base = parse_optional_int_field_u16(
                    &table,
                    "ipfw-rule-base",
                    DEFAULT_IPFW_RULE_BASE,
                )?;
                return Ok(InterceptMode::IPFW {
                    local_traffic: capture_local_traffic,
                    ports,
                    rule_base,
                    proxy_chain,
                });
            }

            if mode == "pf" || cfg!(target_os = "openbsd") {
                if !cfg!(target_os = "openbsd") {
                    return Err(ConfigError::Message(
                        "pf mode is only supported on OpenBSD; use auto/tproxy".to_string(),
                    ));
                }
                return Ok(InterceptMode::PF {
                    local_traffic: capture_local_traffic,
                    ports,
                    proxy_chain,
                });
            }

            if mode == "ne" || cfg!(target_os = "macos") {
                if !cfg!(target_os = "macos") {
                    return Err(ConfigError::Message(
                        "ne mode is only supported on macOS; use auto/tproxy".to_string(),
                    ));
                }
                return Ok(InterceptMode::NE { ports });
            }

            Ok(InterceptMode::TPROXY {
                local_traffic: capture_local_traffic,
                ports,
                proxy_mark,
                direct_mark,
                proxy_chain,
                rule_table_index,
                mark_chain,
            })
        }
        _ => Err(ConfigError::Message(
            "either `auto/tproxy`, `ne`, `ipfw`, `pf`, `redirect` or `manual` is expected."
                .to_owned(),
        )),
    }
}

fn parse_optional_int_field(
    table: &std::collections::HashMap<String, config::Value>,
    field: &str,
    default: u32,
) -> Result<u32, ConfigError> {
    let Some(v) = table.get(field) else {
        return Ok(default);
    };
    if matches!(v.kind, ValueKind::Nil) {
        return Ok(default);
    }
    let val = v
        .clone()
        .into_int()
        .map_err(|e| ConfigError::Message(format!("{field} must be an integer: {e}")))?;
    u32::try_from(val).map_err(|_| {
        ConfigError::Message(format!("{field} must be between 0 and {}, got {val}", u32::MAX))
    })
}

fn parse_optional_int_field_u8(
    table: &std::collections::HashMap<String, config::Value>,
    field: &str,
    default: u8,
) -> Result<u8, ConfigError> {
    let Some(v) = table.get(field) else {
        return Ok(default);
    };
    if matches!(v.kind, ValueKind::Nil) {
        return Ok(default);
    }
    let val = v
        .clone()
        .into_int()
        .map_err(|e| ConfigError::Message(format!("{field} must be an integer: {e}")))?;
    u8::try_from(val).map_err(|_| {
        ConfigError::Message(format!("{field} must be between 0 and {}, got {val}", u8::MAX))
    })
}

fn parse_optional_int_field_u16(
    table: &std::collections::HashMap<String, config::Value>,
    field: &str,
    default: u16,
) -> Result<u16, ConfigError> {
    let Some(v) = table.get(field) else {
        return Ok(default);
    };
    if matches!(v.kind, ValueKind::Nil) {
        return Ok(default);
    }
    let val = v
        .clone()
        .into_int()
        .map_err(|e| ConfigError::Message(format!("{field} must be an integer: {e}")))?;
    u16::try_from(val).map_err(|_| {
        ConfigError::Message(format!("{field} must be between 0 and {}, got {val}", u16::MAX))
    })
}

fn parse_optional_string_field(
    table: &std::collections::HashMap<String, config::Value>,
    field: &str,
    default: &str,
) -> String {
    table
        .get(field)
        .and_then(|v| v.clone().into_string().ok())
        .unwrap_or_else(|| default.to_string())
}

fn parse_bypass_cidrs(s: &Config) -> Result<BypassCidrs, ConfigError> {
    let Ok(table) = s.get_table("traffic-intercept") else {
        return Ok(BypassCidrs::default());
    };
    let Some(raw_list) = table.get("bypass-cidrs") else {
        return Ok(BypassCidrs::default());
    };
    if matches!(raw_list.kind, ValueKind::Nil) {
        return Ok(BypassCidrs::default());
    }

    let items = raw_list
        .clone()
        .into_array()
        .map_err(|e| ConfigError::Message(format!("bypass-cidrs must be an array: {}", e)))?;

    let mut out = BypassCidrs::default();
    for item in items {
        let raw = item.into_string().map_err(|e| {
            ConfigError::Message(format!("bypass-cidrs item must be a string: {}", e))
        })?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ConfigError::Message(
                "bypass-cidrs item must not be empty".to_string(),
            ));
        }

        let net = match trimmed.parse::<IpNet>() {
            Ok(net) => net.trunc(),
            Err(net_err) => trimmed
                .parse::<std::net::IpAddr>()
                .map(IpNet::from)
                .map_err(|_| {
                    ConfigError::Message(format!(
                        "Invalid bypass-cidrs CIDR '{}': {}",
                        trimmed, net_err
                    ))
                })?,
        };

        if net.prefix_len() == 0 {
            return Err(ConfigError::Message(format!(
                "bypass-cidrs cannot contain default route '{}'",
                trimmed
            )));
        }

        match net {
            IpNet::V4(v4) => out.v4.push(v4),
            IpNet::V6(v6) => out.v6.push(v6),
        }
    }

    out.v4.sort();
    out.v4.dedup();
    out.v6.sort();
    out.v6.dedup();
    Ok(out)
}

fn parse_app_list_field(
    table: &std::collections::HashMap<String, config::Value>,
    key: &str,
) -> Result<Vec<AppPattern>, ConfigError> {
    let Some(raw_list) = table.get(key) else {
        return Ok(Vec::new());
    };
    if matches!(raw_list.kind, ValueKind::Nil) {
        return Ok(Vec::new());
    }
    let items = raw_list
        .clone()
        .into_array()
        .map_err(|e| ConfigError::Message(format!("{key} must be an array: {e}")))?;

    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let raw = item
            .into_string()
            .map_err(|e| ConfigError::Message(format!("{key} item must be a string: {e}")))?;
        let pattern = AppPattern::parse(&raw)
            .map_err(|_| ConfigError::Message(format!("{key} item must not be empty")))?;
        out.push(pattern);
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn parse_app_filter(s: &Config) -> Result<AppFilterMode, ConfigError> {
    let Ok(table) = s.get_table("traffic-intercept") else {
        return Ok(AppFilterMode::default());
    };
    let allowlist = parse_app_list_field(&table, "app-allowlist")?;
    let blocklist = parse_app_list_field(&table, "app-blocklist")?;
    match table.get("app-filter-mode") {
        None => {
            if allowlist.is_empty() {
                Ok(AppFilterMode::Blocklist(blocklist))
            } else {
                Ok(AppFilterMode::Allowlist {
                    allow: allowlist,
                    exclude: blocklist,
                })
            }
        }
        Some(v) if matches!(v.kind, ValueKind::Nil) => {
            if allowlist.is_empty() {
                Ok(AppFilterMode::Blocklist(blocklist))
            } else {
                Ok(AppFilterMode::Allowlist {
                    allow: allowlist,
                    exclude: blocklist,
                })
            }
        }
        Some(v) => match v
            .clone()
            .into_string()
            .map_err(|e| ConfigError::Message(format!("app-filter-mode must be a string: {}", e)))?
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "allowlist" | "allowlist-only" => Ok(AppFilterMode::Allowlist {
                allow: allowlist,
                exclude: blocklist,
            }),
            "blocklist" | "blocklist-only" | "all" => Ok(AppFilterMode::Blocklist(blocklist)),
            other => Err(ConfigError::Message(format!(
                "invalid app-filter-mode '{}': expected 'allowlist' or 'blocklist'",
                other
            ))),
        },
    }
}

const MAX_GEO_FILE_BYTES: u64 = 64 * 1024 * 1024;

fn is_bare_geo_filename(filename: &str) -> bool {
    let p = Path::new(filename);
    if filename.is_empty() || filename.contains('\\') || p.is_absolute() {
        return false;
    }
    let mut comps = p.components();
    matches!(comps.next(), Some(std::path::Component::Normal(_))) && comps.next().is_none()
}

fn read_bounded_geo_bytes(
    mut file: std::fs::File,
    display_path: &Path,
) -> Result<Vec<u8>, ConfigError> {
    use std::io::Read;
    let meta = file.metadata().map_err(|e| {
        ConfigError::Message(format!(
            "Failed to stat geo file '{}': {}",
            display_path.display(),
            e
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(ConfigError::Message(format!(
            "Refusing to load non-regular geo file '{}'",
            display_path.display()
        )));
    }
    if meta.len() > MAX_GEO_FILE_BYTES {
        return Err(ConfigError::Message(format!(
            "Geo file '{}' exceeds {} byte safety limit",
            display_path.display(),
            MAX_GEO_FILE_BYTES
        )));
    }
    let mut bytes = Vec::with_capacity(meta.len().min(MAX_GEO_FILE_BYTES) as usize);
    file.by_ref()
        .take(MAX_GEO_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            ConfigError::Message(format!(
                "Failed to read geo file '{}': {}",
                display_path.display(),
                e
            ))
        })?;
    if bytes.len() as u64 > MAX_GEO_FILE_BYTES {
        return Err(ConfigError::Message(format!(
            "Geo file '{}' exceeds {} byte safety limit",
            display_path.display(),
            MAX_GEO_FILE_BYTES
        )));
    }
    Ok(bytes)
}

#[cfg(unix)]
fn open_geo_file_in_dir(dir: &Path, filename: &str) -> Result<Option<(PathBuf, Vec<u8>)>, ConfigError> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    // Pin directory via O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC to eliminate dir-swap TOCTOU.
    let dir_file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(dir)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(ConfigError::Message(format!(
                "Refusing to open geo directory '{}': {}",
                dir.display(),
                e
            )))
        }
    };

    let dir_meta = dir_file.metadata().map_err(|e| {
        ConfigError::Message(format!(
            "Failed to stat geo directory '{}': {}",
            dir.display(),
            e
        ))
    })?;
    if !dir_meta.is_dir() {
        return Err(ConfigError::Message(format!(
            "Refusing to load geo files from non-directory '{}'",
            dir.display()
        )));
    }
    if dir_meta.mode() & 0o022 != 0 {
        return Err(ConfigError::Message(format!(
            "Refusing to load geo files from group/world-writable directory '{}'",
            dir.display()
        )));
    }

    let candidate = dir.join(filename);
    let fname_c = CString::new(std::ffi::OsStr::new(filename).as_bytes()).map_err(|_| {
        ConfigError::Message(format!("Invalid geo filename '{}'", filename))
    })?;
    // openat with O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK prevents FIFO blocking DoS and dir TOCTOU.
    let raw_fd = unsafe {
        nix::libc::openat(
            dir_file.as_raw_fd(),
            fname_c.as_ptr(),
            nix::libc::O_RDONLY
                | nix::libc::O_NOFOLLOW
                | nix::libc::O_CLOEXEC
                | nix::libc::O_NONBLOCK,
        )
    };
    if raw_fd < 0 {
        let e = std::io::Error::last_os_error();
        if e.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(ConfigError::Message(format!(
            "Refusing to open geo file '{}': {}",
            candidate.display(),
            e
        )));
    }
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let file = std::fs::File::from(owned_fd);

    let file_meta = file.metadata().map_err(|e| {
        ConfigError::Message(format!(
            "Failed to stat geo file '{}': {}",
            candidate.display(),
            e
        ))
    })?;
    if !file_meta.file_type().is_file() {
        return Err(ConfigError::Message(format!(
            "Refusing to load non-regular geo file '{}'",
            candidate.display()
        )));
    }
    if file_meta.nlink() != 1 {
        return Err(ConfigError::Message(format!(
            "Refusing to load hardlinked geo file '{}'",
            candidate.display()
        )));
    }
    if file_meta.mode() & 0o022 != 0 {
        return Err(ConfigError::Message(format!(
            "Refusing to load group/world-writable geo file '{}'",
            candidate.display()
        )));
    }
    if file_meta.uid() != dir_meta.uid() {
        return Err(ConfigError::Message(format!(
            "Refusing to load geo file '{}' whose owner differs from its directory",
            candidate.display()
        )));
    }

    let bytes = read_bounded_geo_bytes(file, &candidate)?;
    Ok(Some((candidate, bytes)))
}

#[cfg(not(unix))]
fn open_geo_file_in_dir(dir: &Path, filename: &str) -> Result<Option<(PathBuf, Vec<u8>)>, ConfigError> {
    let candidate = dir.join(filename);
    let file = match std::fs::File::open(&candidate) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(ConfigError::Message(format!(
                "Failed to open geo file '{}': {}",
                candidate.display(),
                e
            )))
        }
    };
    let bytes = read_bounded_geo_bytes(file, &candidate)?;
    Ok(Some((candidate, bytes)))
}

fn load_geo_file(
    filename: &str,
    geo_dirs: &[PathBuf],
    restricted_geo_dirs: bool,
) -> Result<(PathBuf, Vec<u8>), ConfigError> {
    if restricted_geo_dirs {
        // Restricted search-dir mode (macOS NE root extension): fail closed even when
        // `geo_dirs` is empty, and permit only bare filenames inside allowed dirs.
        if !is_bare_geo_filename(filename) {
            return Err(ConfigError::Message(format!(
                "Geo filename '{}' must be a bare file name without path separators",
                filename
            )));
        }
        for dir in geo_dirs {
            if let Some(found) = open_geo_file_in_dir(dir, filename)? {
                return Ok(found);
            }
        }
        return Err(ConfigError::Message(format!(
            "Geo file '{}' not found in allowed directories",
            filename
        )));
    }

    let p = PathBuf::from(filename);
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC | nix::libc::O_NONBLOCK)
            .open(&p)
    }
    .map_err(|e| ConfigError::Message(format!("Failed to open file '{}': {}", p.display(), e)))?;
    #[cfg(not(unix))]
    let file = std::fs::File::open(&p)
        .map_err(|e| ConfigError::Message(format!("Failed to open file '{}': {}", p.display(), e)))?;
    let bytes = read_bounded_geo_bytes(file, &p)?;
    Ok((p, bytes))
}

#[cfg(test)]
fn resolve_geo_file(
    filename: &str,
    geo_dirs: &[PathBuf],
    restricted: bool,
) -> Result<PathBuf, ConfigError> {
    load_geo_file(filename, geo_dirs, restricted).map(|(p, _)| p)
}

fn parse_route_rules(
    s: &Config,
    route: &mut RouteTable,
    geo_dirs: &[PathBuf],
    restricted_geo_dirs: bool,
) -> Result<(), ConfigError> {
    // Separate storage for different types of domain rules per outbound
    let num_outbounds = route.outbounds().len();
    let mut keyword_sets: Vec<HashSet<String>> = vec![HashSet::new(); num_outbounds];
    let mut suffix_sets: Vec<Vec<(FQDN, u8)>> = vec![Vec::new(); num_outbounds];
    let mut exact_sets: Vec<HashSet<String>> = vec![HashSet::new(); num_outbounds];
    let mut geoip_cache: HashMap<PathBuf, crate::protos::common::GeoIPList> = HashMap::new();
    let mut geosite_cache: HashMap<PathBuf, crate::protos::common::GeoSiteList> = HashMap::new();

    for user_rule in s.get_array("rules").unwrap_or_default() {
        let rule = user_rule.into_string()?;
        let (keyword, param, outbound_name) = rule
            .split(",")
            .into_iter()
            .map(|v| v.trim())
            .collect_tuple::<_>()
            .ok_or_else(|| {
                ConfigError::Message(
                    "Rule must be in format: keyword,param,outbound_name".to_string(),
                )
            })?;

        let outbound_id = route
            .get_outbound_index_by_name(outbound_name)
            .ok_or_else(|| {
                ConfigError::Message(format!("Outbound '{}' not found", outbound_name))
            })?;
        let idx = outbound_id.index();

        match keyword {
            "DEFAULT" => {
                route.set_default_route(outbound_id);
            }
            "IP-CIDR" => {
                let ip_net = param.parse::<IpNet>().map_err(|e| {
                    ConfigError::Message(format!("Wrong format for IP-CIDR '{}': {}", param, e))
                })?;
                let ip_v6 = ip_net.to_ipv6_net().map_err(|e| {
                    ConfigError::Message(format!(
                        "Failed to convert IP-CIDR '{}' to IPv6 network: {}",
                        param, e
                    ))
                })?;
                let cond = &mut route
                    .get_mut(outbound_id)
                    .ok_or_else(|| ConfigError::Message(format!("Invalid outbound index: {}", idx)))?
                    .rules;
                cond.dst_ip_table.insert(
                    ip_v6.addr(),
                    ip_v6.prefix_len() as u32,
                    ip_v6.prefix_len(),
                );
            }
            "GEOIP" => {
                let (filename, region) = param
                    .split(":")
                    .into_iter()
                    .map(|v| v.trim())
                    .collect_tuple::<_>()
                    .ok_or_else(|| {
                        ConfigError::Message(
                            "GEOIP rule must be in format: GEOIP,filename,region".to_string(),
                        )
                    })?;
                match filename {
                    name if name.ends_with(".mmdb") => {
                        let (resolved, bytes) =
                            load_geo_file(filename, geo_dirs, restricted_geo_dirs)?;
                        let maxmind_reader =
                            maxminddb::Reader::from_source(bytes).map_err(|e| {
                                ConfigError::Message(format!(
                                    "Failed to parse mmdb file '{}': {}",
                                    resolved.display(),
                                    e
                                ))
                            })?;
                        route.ip_db = Some(maxmind_reader);
                        let cond = &mut route
                            .get_mut(outbound_id)
                            .ok_or_else(|| {
                                ConfigError::Message(format!("Invalid outbound index: {}", idx))
                            })?
                            .rules;
                        cond.maxmind_regions.push(region.to_string().to_lowercase());
                    }
                    name if name.ends_with(".dat") => {
                        let cache_key = PathBuf::from(filename);
                        if !geoip_cache.contains_key(&cache_key) {
                            let (resolved, bytes) =
                                load_geo_file(filename, geo_dirs, restricted_geo_dirs)?;
                            let parsed: crate::protos::common::GeoIPList =
                                protobuf::Message::parse_from_bytes(&bytes).map_err(|e| {
                                    ConfigError::Message(format!(
                                        "Failed to parse GeoIPList '{}': {}",
                                        resolved.display(),
                                        e
                                    ))
                                })?;
                            tracing::info!(
                                "Loaded GeoIP database '{}' from '{}'",
                                filename,
                                resolved.display()
                            );
                            geoip_cache.insert(cache_key.clone(), parsed);
                        }
                        let cond = &mut route
                            .get_mut(outbound_id)
                            .ok_or_else(|| {
                                ConfigError::Message(format!("Invalid outbound index: {}", idx))
                            })?
                            .rules;
                        let list = &geoip_cache[&cache_key];
                        list.entry
                            .iter()
                            .filter(|&l| l.country_code.to_lowercase() == region.to_lowercase())
                            .for_each(|geoip| {
                                geoip.cidr.iter().for_each(|cidr| {
                                    if let Some(net) = cidr_to_ipv6net(cidr) {
                                        cond.dst_ip_table.insert(
                                            net.addr(),
                                            net.prefix_len() as u32,
                                            net.prefix_len(),
                                        );
                                    }
                                });
                            });
                    }
                    _ => {
                        return Err(ConfigError::Message(
                            "GEOIP filename must end with .mmdb or .dat".to_string(),
                        ))
                    }
                }
            }
            "GEOSITE" => {
                let (filename, code) = param
                    .split(":")
                    .into_iter()
                    .map(|v| v.trim())
                    .collect_tuple::<_>()
                    .ok_or_else(|| {
                        ConfigError::Message(
                            "GEOSITE rule must be in format: GEOSITE,filename,code".to_string(),
                        )
                    })?;

                let cache_key = PathBuf::from(filename);
                if !geosite_cache.contains_key(&cache_key) {
                    let (resolved, bytes) =
                        load_geo_file(filename, geo_dirs, restricted_geo_dirs)?;
                    let parsed: crate::protos::common::GeoSiteList =
                        protobuf::Message::parse_from_bytes(&bytes).map_err(|e| {
                            ConfigError::Message(format!(
                                "Failed to parse geosite.dat '{}': {}",
                                resolved.display(),
                                e
                            ))
                        })?;
                    tracing::info!(
                        "Loaded GeoSite database '{}' from '{}'",
                        filename,
                        resolved.display()
                    );
                    geosite_cache.insert(cache_key.clone(), parsed);
                }
                let list = &geosite_cache[&cache_key];
                list.entry
                    .iter()
                    .filter(|&geosites| geosites.country_code.to_lowercase() == code.to_lowercase())
                    .map(|e| &e.domain)
                    .for_each(|ds| {
                        ds.iter().for_each(|d| {
                            match d.type_.enum_value() {
                                Ok(crate::protos::common::domain::Type::Plain) => {
                                    // Plain type -> keyword matching with AC
                                    keyword_sets[idx].insert(d.value.to_lowercase());
                                }
                                Ok(crate::protos::common::domain::Type::Regex) => {
                                    // Regex not supported, skip
                                }
                                Ok(crate::protos::common::domain::Type::RootDomain) => {
                                    // RootDomain -> suffix matching with Trie
                                    if let Ok(fqdn) = d.value.to_lowercase().parse::<FQDN>() {
                                        let score = d.value.len().min(255) as u8;
                                        suffix_sets[idx].push((fqdn, score));
                                    }
                                }
                                Ok(crate::protos::common::domain::Type::Full) => {
                                    // Full -> exact match
                                    exact_sets[idx].insert(d.value.to_lowercase());
                                }
                                Err(_) => { /* Unknown type, skip */ }
                            }
                        })
                    });
            }
            "DOMAIN" => {
                // DOMAIN -> exact match
                exact_sets[idx].insert(param.to_lowercase());
            }
            "DOMAIN-SUFFIX" => {
                // DOMAIN-SUFFIX -> suffix matching with Trie
                if let Ok(fqdn) = param.to_lowercase().parse::<FQDN>() {
                    let score = param.len().min(255) as u8;
                    suffix_sets[idx].push((fqdn, score));
                }
            }
            "DOMAIN-KEYWORD" => {
                // DOMAIN-KEYWORD -> keyword matching with AC
                keyword_sets[idx].insert(param.to_lowercase());
            }
            e @ _ => {
                return Err(ConfigError::Message(format!(
                    "'{}' is not a valid rule keyword",
                    e
                )));
            }
        }
    }

    // Build the matchers for each outbound
    for (i, outbound) in route.outbounds_mut().iter_mut().enumerate() {
        let cond = &mut outbound.rules;

        // Build Aho-Corasick for keyword matching
        if !keyword_sets[i].is_empty() {
            cond.domain_keywords = Some(
                aho_corasick::AhoCorasick::new(keyword_sets[i].iter()).map_err(|e| {
                    ConfigError::Message(format!("Failed to build keyword matcher: {}", e))
                })?,
            );
        }

        // Build FqdnTrieMap for suffix matching
        for (fqdn, score) in suffix_sets[i].drain(..) {
            cond.domain_suffix_trie.insert(fqdn, score);
        }

        // Set exact domains
        cond.exact_domains = std::mem::take(&mut exact_sets[i]);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use config::FileFormat;

    fn parse_config_yaml(yaml: &str) -> Config {
        Config::builder()
            .add_source(File::from_str(yaml, FileFormat::Yaml))
            .build()
            .unwrap()
    }

    #[test]
    fn port_set_handles_empty_overlapping_delimiters_and_rejects_zero() {
        let empty = PortSet::from_yaml_values(&[]).unwrap();
        assert!(empty.is_empty());
        assert_eq!(PortSet::parse("").unwrap(), empty);

        let vals = vec![
            config::Value::from("80"),
            config::Value::from("443"),
            config::Value::from("8080-8085"),
            config::Value::from("8082-8084"),
            config::Value::from("9000:9002"),
        ];
        let merged = PortSet::from_yaml_values(&vals).unwrap();
        assert_eq!(merged.to_colon_string(), "80,443,8080:8085,9000:9002");
        assert_eq!(merged.to_dash_string(), "80,443,8080-8085,9000-9002");
        assert_eq!(
            PortSet::parse("80, 443, 8080-8085, 8082:8084, 9000:9002").unwrap(),
            merged
        );
        assert!(merged.matches(8083));
        assert!(!merged.matches(0));
        assert!(!merged.matches(22));

        // Reject port 0, reversed ranges, and malformed tokens
        assert!(PortSet::parse("0").is_err());
        assert!(PortSet::parse("0-80").is_err());
        assert!(PortSet::parse("8085-8080").is_err());
        assert!(PortSet::parse("80-81:82").is_err());
        assert!(PortSet::parse("not-a-port").is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_intercept_mode_parses_ne_and_rejects_unsupported() {
        for mode in ["auto", "tproxy", "ne"] {
            let cfg = parse_config_yaml(&format!(
                "traffic-intercept:\n  mode: {mode}\n  ports: [80, 443, \"8080-8082\"]\n"
            ));
            match parse_intercept_mode(&cfg).unwrap() {
                InterceptMode::NE { ports } => {
                    assert_eq!(ports.to_colon_string(), "80,443,8080:8082");
                    assert_eq!(ports.to_dash_string(), "80,443,8080-8082");
                }
                _ => panic!("expected NE variant for mode {mode}"),
            }
        }

        for bad_mode in ["redirect", "ipfw", "pf", "utun", "tun"] {
            let cfg = parse_config_yaml(&format!("traffic-intercept:\n  mode: {bad_mode}\n"));
            assert!(
                parse_intercept_mode(&cfg).is_err(),
                "{bad_mode} should be rejected on macOS"
            );
        }

        let manual = parse_config_yaml("traffic-intercept:\n  mode: manual\n");
        assert!(matches!(
            parse_intercept_mode(&manual).unwrap(),
            InterceptMode::MANUAL
        ));
    }

    #[test]
    fn parse_bypass_cidrs_supports_v4_v6_bare_ips_and_truncates() {
        let cfg = parse_config_yaml(
            "traffic-intercept:\n  mode: auto\n  bypass-cidrs:\n    - \" 30.221.100.46/19 \"\n    - \"29.29.29.29\"\n    - \"30.221.96.0/19\"\n    - \"2001:db8::1/64\"\n    - \"2001:db8:cafe::1\"\n    - \"2001:db8::/64\"\n",
        );
        let parsed = parse_bypass_cidrs(&cfg).unwrap();
        assert_eq!(
            parsed,
            BypassCidrs {
                v4: vec![
                    "29.29.29.29/32".parse().unwrap(),
                    "30.221.96.0/19".parse().unwrap(),
                ],
                v6: vec![
                    "2001:db8::/64".parse().unwrap(),
                    "2001:db8:cafe::1/128".parse().unwrap(),
                ],
            }
        );

        let absent = parse_config_yaml("socks5-listen: 127.0.0.1:1080\n");
        assert_eq!(parse_bypass_cidrs(&absent).unwrap(), BypassCidrs::default());
    }

    #[test]
    fn parse_bypass_cidrs_rejects_invalid_and_default_routes() {
        for yaml in [
            "traffic-intercept:\n  mode: auto\n  bypass-cidrs: \"30.0.0.0/8\"\n",
            "traffic-intercept:\n  mode: auto\n  bypass-cidrs:\n    - \"   \"\n",
            "traffic-intercept:\n  mode: auto\n  bypass-cidrs:\n    - \"not-a-cidr\"\n",
            "traffic-intercept:\n  mode: auto\n  bypass-cidrs:\n    - \"0.0.0.0/0\"\n",
            "traffic-intercept:\n  mode: auto\n  bypass-cidrs:\n    - \"::/0\"\n",
        ] {
            let cfg = parse_config_yaml(yaml);
            assert!(
                parse_bypass_cidrs(&cfg).is_err(),
                "expected error for yaml:\n{yaml}"
            );
        }
    }

    #[test]
    fn validate_settings_and_slash_one_bypass_boundary() {
        let mut s = Settings {
            debug: false,
            pprof: None,
            disable_ipv6: false,
            tproxy_listen: None,
            socks5_listen: None,
            redirect_listen: None,
            routetable: RouteTable::new(),
            intercept_mode: InterceptMode::MANUAL,
            bypass_cidrs: BypassCidrs::default(),
            app_filter: AppFilterMode::default(),
            udp_enable: false,
            udp_timeout: TimeoutSecs::new(NonZeroU64::new(60).unwrap()),
            udp_fullcone: false,
            udp_fullcone_max_sockets: SessionLimit::from_raw(64),
            udp_fullcone_socket_timeout: TimeoutSecs::new(NonZeroU64::new(30).unwrap()),
            udp_fullcone_rate_limit: RateLimit::from_raw(10),
            udp_max_sessions: SessionLimit::from_raw(1024),
            drop_reply: DropReply::default(),
        };
        assert!(validate_settings(&s).is_err());

        s.intercept_mode = InterceptMode::NE {
            ports: PortSet::parse("80,443").unwrap(),
        };
        assert!(validate_settings(&s).is_ok());

        let cfg = parse_config_yaml(
            "traffic-intercept:\n  mode: auto\n  bypass-cidrs:\n    - \"0.0.0.0/1\"\n    - \"::/1\"\n",
        );
        let parsed = parse_bypass_cidrs(&cfg).unwrap();
        assert_eq!(parsed.v4, vec!["0.0.0.0/1".parse::<Ipv4Net>().unwrap()]);
        assert_eq!(parsed.v6, vec!["::/1".parse::<Ipv6Net>().unwrap()]);
    }

    #[test]
    fn parse_app_filter_handles_allowlist_blocklist_and_validation() {
        let cfg = parse_config_yaml(
            r#"traffic-intercept:
  mode: auto
  app-allowlist:
    - " com.google.Chrome "
    - "curl"
    - "curl"
  app-blocklist:
    - "com.alibaba.*"
"#,
        );
        let parsed = parse_app_filter(&cfg).unwrap();
        assert_eq!(
            parsed,
            AppFilterMode::Allowlist {
                allow: vec![
                    AppPattern::parse("com.google.Chrome").unwrap(),
                    AppPattern::parse("curl").unwrap(),
                ],
                exclude: vec![AppPattern::parse("com.alibaba.*").unwrap()],
            }
        );

        // Explicit blocklist mode must NOT be overridden by non-empty app-allowlist.
        let explicit_block = parse_config_yaml(
            r#"traffic-intercept:
  mode: auto
  app-filter-mode: blocklist
  app-allowlist:
    - "com.google.Chrome"
  app-blocklist:
    - "com.alibaba.*"
"#,
        );
        assert_eq!(
            parse_app_filter(&explicit_block).unwrap(),
            AppFilterMode::Blocklist(vec![AppPattern::parse("com.alibaba.*").unwrap()])
        );

        let empty_item = parse_config_yaml(
            "traffic-intercept:\n  mode: auto\n  app-blocklist:\n    - \"  \"\n",
        );
        assert!(parse_app_filter(&empty_item).is_err());

        let non_array = parse_config_yaml(
            "traffic-intercept:\n  mode: auto\n  app-allowlist: curl\n",
        );
        assert!(parse_app_filter(&non_array).is_err());
    }

    #[test]
    fn parse_outbounds_rejects_invalid_urls_instead_of_falling_back_to_direct() {
        for bad_url in [
            "127.0.0.1:9999",
            "http://127.0.0.1:8080",
            "socks5://127.0.0.1",
            "socks5://:1080",
            "not-a-url",
            "",
        ] {
            let yaml = format!(
                r#"socks5-listen: "127.0.0.1:1080"
outbounds:
  - name: PROXY
    url: "{bad_url}"
rules:
  - DEFAULT,,PROXY
"#
            );
            assert!(
                Settings::from_yaml_str(&yaml).is_err(),
                "expected invalid outbound url '{bad_url}' to fail"
            );
        }

        // Absent url or null url maps cleanly to OutboundTarget::Direct
        let direct_yaml = r#"socks5-listen: "127.0.0.1:1080"
outbounds:
  - name: DIRECT
  - name: NULL_DIRECT
    url: null
  - name: PROXY
    url: socks5://127.0.0.1:1080
  - name: DROP
    url: drop://0.0.0.0
rules:
  - DEFAULT,,PROXY
"#;
        let settings = Settings::from_yaml_str(direct_yaml).unwrap();
        assert_eq!(
            settings.routetable.get_outbound_by_name("DIRECT").unwrap().target(),
            &OutboundTarget::Direct
        );
        assert_eq!(
            settings
                .routetable
                .get_outbound_by_name("NULL_DIRECT")
                .unwrap()
                .target(),
            &OutboundTarget::Direct
        );
        assert_eq!(
            settings.routetable.get_outbound_by_name("DROP").unwrap().target(),
            &OutboundTarget::Drop
        );
        assert!(matches!(
            settings.routetable.get_outbound_by_name("PROXY").unwrap().target(),
            OutboundTarget::Socks5(_)
        ));
    }

    #[test]
    fn numeric_udp_settings_reject_negative_and_zero_timeouts() {
        let base = "socks5-listen: \"127.0.0.1:1080\"\noutbounds:\n  - name: DIRECT\nrules:\n  - DEFAULT,,DIRECT\n";
        for bad_line in [
            "udp-timeout: -1",
            "udp-timeout: 0",
            "udp-fullcone-socket-timeout: -5",
            "udp-fullcone-socket-timeout: 0",
            "udp-max-sessions: -1",
            "udp-fullcone-max-sockets: -2",
            "udp-fullcone-rate-limit: -3",
        ] {
            let yaml = format!("{bad_line}\n{base}");
            assert!(
                Settings::from_yaml_str(&yaml).is_err(),
                "expected error for '{bad_line}'"
            );
        }

        // 0 means unlimited for session/rate limits
        let unlimited = format!(
            "udp-max-sessions: 0\nudp-fullcone-max-sockets: 0\nudp-fullcone-rate-limit: 0\n{base}"
        );
        let s = Settings::from_yaml_str(&unlimited).unwrap();
        assert_eq!(s.udp_max_sessions, SessionLimit::unlimited());
        assert_eq!(s.udp_fullcone_max_sockets, SessionLimit::unlimited());
        assert_eq!(s.udp_fullcone_rate_limit, RateLimit::unlimited());
    }

    #[test]
    fn resolve_geo_file_prefers_local_updatable_dir_over_bundled_dir() {
        let base = std::env::temp_dir().join(format!("rfor-geo-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let user_dir = base.join("user");
        let app_dir = base.join("app");
        std::fs::create_dir_all(&user_dir).unwrap();
        std::fs::create_dir_all(&app_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&user_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::set_permissions(&app_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let bundled = app_dir.join("geosite.dat");
        std::fs::write(&bundled, b"bundled").unwrap();

        // When user_dir has no override, falls back to app_dir
        assert_eq!(
            resolve_geo_file("geosite.dat", &[user_dir.clone(), app_dir.clone()], true).unwrap(),
            bundled
        );

        // When user_dir has an updated file, user_dir wins
        let updated = user_dir.join("geosite.dat");
        std::fs::write(&updated, b"updated").unwrap();
        assert_eq!(
            resolve_geo_file("geosite.dat", &[user_dir.clone(), app_dir.clone()], true).unwrap(),
            updated
        );

        // In restricted geo_dirs mode, absolute paths, traversal, and empty dirs fail closed
        assert!(resolve_geo_file(bundled.to_str().unwrap(), &[user_dir.clone(), app_dir.clone()], true).is_err());
        assert!(resolve_geo_file(bundled.to_str().unwrap(), &[], true).is_err());
        assert!(resolve_geo_file("../app/geosite.dat", &[user_dir.clone(), app_dir.clone()], true).is_err());
        assert!(resolve_geo_file("sub/geosite.dat", &[user_dir.clone(), app_dir.clone()], true).is_err());

        // In unrestricted CLI mode (restricted=false), absolute path is allowed
        assert_eq!(
            resolve_geo_file(bundled.to_str().unwrap(), &[], false).unwrap(),
            bundled
        );

        // Symlinks, hardlinks, and group-writable dirs are rejected on Unix
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let sym = user_dir.join("sym.dat");
            std::os::unix::fs::symlink(&bundled, &sym).unwrap();
            assert!(resolve_geo_file("sym.dat", &[user_dir.clone()], true).is_err());

            let hard = user_dir.join("hard.dat");
            std::fs::hard_link(&bundled, &hard).unwrap();
            assert!(resolve_geo_file("hard.dat", &[user_dir.clone()], true).is_err());

            let grp_dir = base.join("group_writable");
            std::fs::create_dir_all(&grp_dir).unwrap();
            std::fs::set_permissions(&grp_dir, std::fs::Permissions::from_mode(0o770)).unwrap();
            std::fs::write(grp_dir.join("geosite.dat"), b"grp").unwrap();
            assert!(resolve_geo_file("geosite.dat", &[grp_dir], true).is_err());
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
