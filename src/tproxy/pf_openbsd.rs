//! OpenBSD transparent interception using PF divert-to.
//!
//! OpenBSD's PF divert-to action delivers a packet to a local TCP or UDP
//! socket without rewriting its headers. A TCP listener therefore gets the
//! original destination from getsockname(2); a UDP listener gets the original
//! destination through IP_RECVDSTADDR/IP_RECVDSTPORT (IPv4) or
//! IPV6_PKTINFO/IPV6_RECVDSTPORT (IPv6). This is the mechanism used by
//! relayd's "forward to destination" mode and avoids the privileged
//! DIOCNATLOOK API required by older rdr-to based proxies.
//!
//! PF rules are installed in a per-instance anchor. The main ruleset must
//! contain an anchor "rfor/*" reference; the anchor cannot be attached to an
//! already-running ruleset safely from userland.
//!
//! Only forwarded traffic is intercepted.  PF divert-to only tags inbound
//! packets; locally generated traffic is intentionally unsupported.

use anyhow::{anyhow, Context, Result};
use std::fmt::Write as _;
use std::io::Write;
use std::net::Ipv4Addr;
use std::process::{Command, Output, Stdio};

use ipnet::{Ipv4Net, Ipv6Net};

use crate::settings::{BypassCidrs, PortSet};

const ANCHOR_PARENT: &str = "rfor";

const RESERVED_V4: &[&str] = &[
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

const RESERVED_V6: &[&str] = &[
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

fn sanitize(value: &str) -> String {
    let value: String = value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(16)
        .collect();
    if value.is_empty() {
        "rfor".to_owned()
    } else {
        value
    }
}

fn anchor_name(chain: &str, port: u16) -> String {
    format!("{ANCHOR_PARENT}/{}_{}", port, sanitize(chain))
}

fn local_addresses() -> Result<(Vec<String>, Vec<String>)> {
    use nix::sys::socket::{AddressFamily, SockaddrLike};

    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for interface in nix::ifaddrs::getifaddrs()? {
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
                    v6.push(format!("{}/128", addr.ip()));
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

fn table(entries: impl IntoIterator<Item = String>) -> String {
    let entries: Vec<String> = entries.into_iter().collect();
    format!("{{ {} }}", entries.join(", "))
}

/// Split configured bind_range IPv6 networks into PF-usable IPv4 and IPv6
/// source tables. IPv4 clients are represented internally as IPv4-mapped IPv6,
/// so map those prefixes back before handing them to an inet rule.
fn source_tables(ranges: &[Ipv6Net]) -> (Vec<String>, Vec<String>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for range in ranges {
        let prefix = range.prefix_len();
        let octets = range.network().octets();
        let is_mapped =
            octets[..10].iter().all(|byte| *byte == 0) && octets[10] == 0xff && octets[11] == 0xff;
        if prefix >= 96 && is_mapped {
            let addr = Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]);
            if let Ok(net) = Ipv4Net::new(addr, prefix - 96) {
                v4.push(net.to_string());
            }
        } else if !range.network().is_unspecified() {
            v6.push(range.to_string());
        }
    }
    v4.sort();
    v4.dedup();
    v6.sort();
    v6.dedup();
    (v4, v6)
}

fn render_rules(
    tproxy_port: u16,
    ports: &PortSet,
    disable_ipv6: bool,
    udp_enable: bool,
    local_v4: &[String],
    local_v6: &[String],
    source_v4: &[String],
    source_v6: &[String],
    bypass_cidrs: &BypassCidrs,
) -> Result<String> {
    if tproxy_port == 0 {
        return Err(anyhow!(
            "tproxy-listen port must not be 0 in OpenBSD pf mode"
        ));
    }
    if ports.is_empty() {
        return Err(anyhow!(
            "traffic-intercept.ports must not be empty in OpenBSD pf mode"
        ));
    }

    let v4 = bypass_cidrs.merged_v4(RESERVED_V4, local_v4);
    let v6 = bypass_cidrs.merged_v6(RESERVED_V6, local_v6);

    let mut rules = String::new();
    writeln!(rules, "# rfor OpenBSD PF anchor")?;
    writeln!(rules, "table <rfor_np4> {}", table(v4))?;
    if !disable_ipv6 {
        writeln!(rules, "table <rfor_np6> {}", table(v6))?;
    }
    if !source_v4.is_empty() {
        writeln!(rules, "table <rfor_src4> {}", table(source_v4.to_vec()))?;
    }
    if !disable_ipv6 && !source_v6.is_empty() {
        writeln!(rules, "table <rfor_src6> {}", table(source_v6.to_vec()))?;
    }

    let port_set = format!("{{ {} }}", ports.to_colon_string());
    let families = if disable_ipv6 {
        vec![("inet", "127.0.0.1", "<rfor_np4>")]
    } else {
        vec![
            ("inet", "127.0.0.1", "<rfor_np4>"),
            ("inet6", "::1", "<rfor_np6>"),
        ]
    };

    // Only configured bind_range sources, non-bypassed destinations, and
    // intercepted ports get divert-reply rules. Non-intercepted ports and
    // bypassed/private destinations (<rfor_np4>/<rfor_np6>) are forwarded
    // directly by the kernel without a local rfor socket; matching them with
    // divert-reply would hijack return packets to local delivery and break
    // bypassed/private forwarding. There is no catch-all non-local source
    // rule: a packet with an unrelated spoofed source must not be admitted here.
    //
    // Note: OpenBSD PF rejects `divert-reply` on `match` rules ("divert is not
    // supported on match rules"), and dropping `quick` would let a later
    // `pass out` rule override `divert-reply`. Because these rules must stay
    // `pass out quick`, any `match ... scrub (max-mss ...)` rules in
    // `/etc/pf.conf` must be placed *before* `anchor "rfor/*"` so their sticky
    // scrub options still apply to rfor's outbound connections.
    if !source_v4.is_empty() {
        writeln!(
            rules,
            "pass out quick inet proto tcp from <rfor_src4> to ! <rfor_np4> port {port_set} divert-reply"
        )?;
        if udp_enable {
            writeln!(
                rules,
                "pass out quick inet proto udp from <rfor_src4> to ! <rfor_np4> port {port_set} divert-reply"
            )?;
        }
    }
    if !disable_ipv6 && !source_v6.is_empty() {
        writeln!(
            rules,
            "pass out quick inet6 proto tcp from <rfor_src6> to ! <rfor_np6> port {port_set} divert-reply"
        )?;
        if udp_enable {
            writeln!(
                rules,
                "pass out quick inet6 proto udp from <rfor_src6> to ! <rfor_np6> port {port_set} divert-reply"
            )?;
        }
    }

    for (family, listener, no_proxy) in &families {
        writeln!(
            rules,
            "pass in quick {family} proto tcp from any to ! {no_proxy} port {port_set} divert-to {listener} port {tproxy_port}"
        )?;
        if udp_enable {
            writeln!(
                rules,
                "pass in quick {family} proto udp from any to ! {no_proxy} port {port_set} divert-to {listener} port {tproxy_port}"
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
        .context("failed to execute pfctl; is pf enabled?")?;
    if let Some(input) = stdin {
        child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("failed to open pfctl stdin"))?
            .write_all(input.as_bytes())
            .context("failed to write pf rules to pfctl")?;
    }
    child.wait_with_output().context("failed to wait for pfctl")
}

fn command_error(args: &[&str], output: &Output) -> anyhow::Error {
    anyhow!(
        "pfctl {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    )
}

fn ensure_anchor_reference(anchor: &str) -> Result<()> {
    let output = pfctl(&["-sr"], None)?;
    if !output.status.success() {
        return Err(command_error(&["-sr"], &output));
    }

    let exact = format!("anchor \"{anchor}\"");
    let wildcard = format!("anchor \"{ANCHOR_PARENT}/*\"");
    let referenced = String::from_utf8_lossy(&output.stdout).lines().any(|line| {
        let normalized = line.split_whitespace().collect::<Vec<_>>().join(" ");
        normalized.starts_with(&exact) || normalized.starts_with(&wildcard)
    });
    if !referenced {
        return Err(anyhow!(
            "pf is not evaluating the rfor anchor; add 'anchor \"rfor/*\"' to /etc/pf.conf after the block rules and reload pf"
        ));
    }
    Ok(())
}

fn flush_anchor(anchor: &str) -> Result<()> {
    let output = pfctl(&["-a", anchor, "-F", "all"], None)?;
    if output.status.success() {
        Ok(())
    } else {
        Err(command_error(&["-a", anchor, "-F", "all"], &output))
    }
}

fn load_anchor(anchor: &str, rules: &str) -> Result<()> {
    let output = pfctl(&["-a", anchor, "-f", "-"], Some(rules))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(command_error(&["-a", anchor, "-f", "-"], &output))
    }
}

/// Install the OpenBSD PF divert rules and scoped source-preservation table.
pub async fn setup(
    tproxy_port: u16,
    ports: &PortSet,
    chain: &str,
    disable_ipv6: bool,
    udp_enable: bool,
    bind_ranges: &[Ipv6Net],
    bypass_cidrs: &BypassCidrs,
) -> Result<()> {
    if crate::utils::geteuid() != 0 {
        return Err(anyhow!("must be root to configure pf"));
    }

    let anchor = anchor_name(chain, tproxy_port);
    ensure_anchor_reference(&anchor)?;

    let (local_v4, local_v6) = match local_addresses() {
        Ok(addresses) => addresses,
        Err(error) => return Err(error),
    };
    let (source_v4, source_v6) = source_tables(bind_ranges);
    let rules = match render_rules(
        tproxy_port,
        ports,
        disable_ipv6,
        udp_enable,
        &local_v4,
        &local_v6,
        &source_v4,
        &source_v6,
        bypass_cidrs,
    ) {
        Ok(rules) => rules,
        Err(error) => return Err(error),
    };

    let _ = flush_anchor(&anchor);
    if let Err(error) = load_anchor(&anchor, &rules) {
        let _ = flush_anchor(&anchor);
        return Err(error);
    }

    let output = pfctl(&["-a", &anchor, "-sr"], None)?;
    if !output.status.success() {
        let _ = flush_anchor(&anchor);
        return Err(command_error(&["-a", &anchor, "-sr"], &output));
    }
    if String::from_utf8_lossy(&output.stdout).trim().is_empty() {
        let _ = flush_anchor(&anchor);
        return Err(anyhow!("pf loaded no rules into anchor {anchor}"));
    }

    Ok(())
}

pub async fn cleanup(chain: &str, tproxy_port: u16) -> Result<()> {
    if crate::utils::geteuid() != 0 || tproxy_port == 0 {
        return Ok(());
    }
    let _ = flush_anchor(&anchor_name(chain, tproxy_port));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_dual_stack_pf_rules_with_bypass_and_scoped_divert_reply() {
        let ranges = vec![
            "::ffff:192.0.2.0/120".parse().unwrap(),
            "2001:db8::/32".parse().unwrap(),
        ];
        let (src4, src6) = source_tables(&ranges);
        assert_eq!(src4, vec!["192.0.2.0/24"]);
        assert_eq!(src6, vec!["2001:db8::/32"]);

        let bypass = BypassCidrs {
            v4: vec!["30.0.0.0/8".parse().unwrap()],
            v6: vec!["2001:db8:cafe::/48".parse().unwrap()],
        };
        let ports = PortSet::parse("80,443,8080-8082").unwrap();
        let rules = render_rules(
            15080,
            &ports,
            false,
            true,
            &["192.0.2.10/32".to_owned()],
            &["2001:db8::1/128".to_owned()],
            &src4,
            &src6,
            &bypass,
        )
        .unwrap();

        assert!(rules.contains("30.0.0.0/8") && rules.contains("2001:db8:cafe::/48"));
        assert!(rules.contains("divert-to 127.0.0.1 port 15080"));
        assert!(rules.contains("divert-to ::1 port 15080"));
        assert!(rules.contains("from <rfor_src4> to ! <rfor_np4> port { 80,443,8080:8082 } divert-reply"));
        assert!(rules.contains("from <rfor_src6> to ! <rfor_np6> port { 80,443,8080:8082 } divert-reply"));
        assert!(!rules.contains("to any divert-reply") && !rules.contains("route-to"));
    }

    #[test]
    fn omits_disabled_options_and_validates_identifiers() {
        let ports = PortSet::parse("80,443").unwrap();
        let v4_tcp_only = render_rules(
            15080,
            &ports,
            true,
            false,
            &["192.0.2.10/32".to_owned()],
            &["2001:db8::1/128".to_owned()],
            &["192.0.2.0/24".to_owned()],
            &[],
            &BypassCidrs::default(),
        )
        .unwrap();
        assert!(!v4_tcp_only.contains("inet6") && !v4_tcp_only.contains("proto udp"));

        assert_eq!(anchor_name("rfor-proxy", 15080), "rfor/15080_rforproxy");
        assert!(anchor_name(&"x".repeat(200), 65535).len() < 64);
        assert!(PortSet::parse("80,443,8080:8082").is_ok());
        assert!(PortSet::parse("80 }\npass all").is_err());
        assert!(render_rules(
            15080,
            &PortSet::empty(),
            false,
            true,
            &[],
            &[],
            &[],
            &[],
            &BypassCidrs::default()
        )
        .is_err());
        assert!(render_rules(
            0,
            &ports,
            false,
            true,
            &[],
            &[],
            &[],
            &[],
            &BypassCidrs::default()
        )
        .is_err());
    }
}
