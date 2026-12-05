use anyhow::{bail, Result};
use socket2::SockRef;

use crate::get_settings;
use crate::settings::{InterceptMode, Settings};

pub async fn handle_intercept_sock(_sock: &tokio::net::TcpSocket) -> tokio::io::Result<()> {
    Ok(())
}

pub fn tproxy_bind_src(
    _sock: SockRef,
    _src_sock: std::net::SocketAddr,
) -> tokio::io::Result<()> {
    Ok(())
}

/// Reject transparent-interception configs when running the standalone `rfor` CLI
/// on platforms without an in-process kernel TPROXY worker (such as macOS, where
/// transparent interception runs inside the `rfor.app` Network Extension).
pub fn validate_cli_settings(settings: &Settings) -> Result<()> {
    if matches!(settings.intercept_mode, InterceptMode::NE { .. }) {
        bail!(
            "macOS transparent proxy (`traffic-intercept.mode: ne/auto/tproxy`) requires the `rfor.app` Network Extension (`NETransparentProxyProvider`) and cannot run from the standalone `rfor` CLI. \
             Use `rfor.app` (or `/Applications/rfor.app/Contents/MacOS/rfor start <config.yaml>`) for transparent interception, \
             or set `traffic-intercept.mode: manual` with `socks5-listen` to run the CLI as a standalone SOCKS5 proxy."
        );
    }
    if !matches!(settings.intercept_mode, InterceptMode::MANUAL) || settings.tproxy_listen.is_some()
    {
        bail!(
            "Transparent proxy interception (`tproxy`) is not supported by the standalone `rfor` CLI on this platform. \
             Set `traffic-intercept.mode: manual` with `socks5-listen` instead."
        );
    }
    if settings.socks5_listen.is_none() {
        bail!(
            "No active CLI listener is configured on this platform. \
             Configure `socks5-listen` with `traffic-intercept.mode: manual`."
        );
    }
    Ok(())
}

pub async fn tproxy_worker() -> Result<()> {
    let settings = get_settings().read().await;
    validate_cli_settings(&settings)
}

pub async fn clean_environment() -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        tokio::task::spawn_blocking(cleanup_legacy_macos_utun_state)
            .await
            .map_err(|e| anyhow::anyhow!("macOS legacy utun cleanup task panicked: {e}"))?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
const LEGACY_RFOR_PF_ANCHOR: &str = "rfor";
#[cfg(target_os = "macos")]
const LEGACY_RFOR_UTUN_V4: std::net::Ipv4Addr = std::net::Ipv4Addr::new(198, 19, 254, 1);
#[cfg(target_os = "macos")]
const LEGACY_RFOR_UTUN_V6: std::net::Ipv6Addr =
    std::net::Ipv6Addr::new(0xfd72, 0x666f, 0x7200, 0, 0, 0, 0, 1);

#[cfg(target_os = "macos")]
fn parse_pf_subanchors(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty()
                && (*line == LEGACY_RFOR_PF_ANCHOR
                    || line.starts_with(&format!("{LEGACY_RFOR_PF_ANCHOR}/")))
        })
        .map(str::to_owned)
        .collect()
}

#[cfg(target_os = "macos")]
fn is_legacy_rfor_utun_addr(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4 == LEGACY_RFOR_UTUN_V4,
        std::net::IpAddr::V6(v6) => v6 == LEGACY_RFOR_UTUN_V6,
    }
}

#[cfg(target_os = "macos")]
fn find_legacy_rfor_utun_interfaces() -> Vec<String> {
    use nix::sys::socket::{AddressFamily, SockaddrLike};
    let mut ifaces = Vec::new();
    let Ok(iter) = nix::ifaddrs::getifaddrs() else {
        return ifaces;
    };
    for ifaddr in iter {
        if !ifaddr.interface_name.starts_with("utun") {
            continue;
        }
        let Some(addr) = ifaddr.address else {
            continue;
        };
        let matched = match addr.family() {
            Some(AddressFamily::Inet) => addr
                .as_sockaddr_in()
                .is_some_and(|s| is_legacy_rfor_utun_addr(std::net::IpAddr::V4(s.ip()))),
            Some(AddressFamily::Inet6) => addr
                .as_sockaddr_in6()
                .is_some_and(|s| is_legacy_rfor_utun_addr(std::net::IpAddr::V6(s.ip()))),
            _ => false,
        };
        if matched && !ifaces.contains(&ifaddr.interface_name) {
            ifaces.push(ifaddr.interface_name);
        }
    }
    ifaces
}

/// Best-effort idempotent cleanup of legacy macOS `utun` PF anchors (`rfor/*`)
/// and split-default routes left behind by pre-NetworkExtension `rfor` versions.
/// Only runs when privileged (euid == 0) and only touches interfaces carrying
/// `rfor`'s legacy `198.19.254.1` / `fd72:666f:7200::1` addresses so third-party
/// VPN `utun` interfaces are never disturbed.
#[cfg(target_os = "macos")]
fn cleanup_legacy_macos_utun_state() {
    use std::process::Command;

    if crate::utils::geteuid() != 0 {
        return;
    }

    // 1. Flush any leftover PF sub-anchors under `rfor/*` and the parent `rfor` anchor.
    if let Ok(output) = Command::new("/sbin/pfctl")
        .args(["-a", LEGACY_RFOR_PF_ANCHOR, "-s", "Anchors"])
        .output()
    {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for anchor in parse_pf_subanchors(&stdout) {
                let _ = Command::new("/sbin/pfctl")
                    .args(["-a", &anchor, "-F", "all"])
                    .output();
            }
        }
    }
    let _ = Command::new("/sbin/pfctl")
        .args(["-a", LEGACY_RFOR_PF_ANCHOR, "-F", "all"])
        .output();

    // 2. Delete split-default routes bound specifically to legacy rfor utun interfaces.
    for iface in find_legacy_rfor_utun_interfaces() {
        for net in ["0.0.0.0/1", "128.0.0.0/1"] {
            let _ = Command::new("/sbin/route")
                .args(["-n", "delete", "-net", net, "-interface", &iface])
                .output();
        }
        for net in ["::/1", "8000::/1"] {
            let _ = Command::new("/sbin/route")
                .args(["-n", "delete", "-inet6", "-net", net, "-interface", &iface])
                .output();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_rejects_ne_and_tproxy_modes_and_allows_manual_socks5() {
        #[cfg(target_os = "macos")]
        {
            let ne_cfg = Settings::from_yaml_str(
                r#"
traffic-intercept:
  mode: auto
  ports: [80, 443]
outbounds:
  - name: DIRECT
rules:
  - DEFAULT,,DIRECT
"#,
            )
            .unwrap();
            let err = validate_cli_settings(&ne_cfg).unwrap_err();
            assert!(
                err.to_string().contains("NETransparentProxyProvider")
                    || err.to_string().contains("not supported"),
                "unexpected error: {err}"
            );
        }

        let manual_tproxy = Settings::from_yaml_str(
            r#"
tproxy-listen: "127.0.0.1:12345"
traffic-intercept:
  mode: manual
outbounds:
  - name: DIRECT
rules:
  - DEFAULT,,DIRECT
"#,
        )
        .unwrap();
        assert!(validate_cli_settings(&manual_tproxy).is_err());

        let manual_socks5 = Settings::from_yaml_str(
            r#"
socks5-listen: "127.0.0.1:1080"
traffic-intercept:
  mode: manual
outbounds:
  - name: DIRECT
rules:
  - DEFAULT,,DIRECT
"#,
        )
        .unwrap();
        assert!(validate_cli_settings(&manual_socks5).is_ok());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn legacy_macos_cleanup_helpers_match_only_rfor_anchors_and_addresses() {
        let anchors = parse_pf_subanchors(
            "  rfor/rfor-proxy_1234\n  rfor/custom\n  com.apple/250.ApplicationFirewall\n",
        );
        assert_eq!(anchors, vec!["rfor/rfor-proxy_1234", "rfor/custom"]);

        assert!(is_legacy_rfor_utun_addr("198.19.254.1".parse().unwrap()));
        assert!(is_legacy_rfor_utun_addr("fd72:666f:7200::1".parse().unwrap()));
        assert!(!is_legacy_rfor_utun_addr("100.64.0.1".parse().unwrap()));
        assert!(!is_legacy_rfor_utun_addr("10.0.0.1".parse().unwrap()));
    }
}
