// Redirect module - Linux-only functionality using iptables NAT REDIRECT
// On non-Linux platforms, this module provides a no-op implementation

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use anyhow::{Context, Result};
    use nix::sys::socket::GetSockOpt;
    use tracing::{error, info, warn};

    use crate::{utils::rfor_bind_addr, get_settings};
    use std::net::{IpAddr, SocketAddr};
    use tokio::net::TcpListener;

    pub async fn redirect_worker() -> Result<()> {
        let (local_traffic, ports, direct_mark, proxy_chain, redirect_listen, bypass_cidrs) = {
            let settings = get_settings().read().await;
            match &settings.intercept_mode {
                crate::settings::InterceptMode::REDIRECT {
                    local_traffic,
                    ports,
                    direct_mark,
                    proxy_chain,
                } => (
                    *local_traffic,
                    ports.clone(),
                    *direct_mark,
                    proxy_chain.clone(),
                    settings.redirect_listen.clone(),
                    settings.bypass_cidrs.clone(),
                ),
                _ => return Ok(()),
            }
        };

        let listen_addr = rfor_bind_addr().await;

        let listener = match redirect_listen {
            Some(addr) => TcpListener::bind(addr).await?,
            None => TcpListener::bind(&listen_addr).await?,
        };

        let local_addr = listener.local_addr()?;
        let port = local_addr.port();

        cleanup_nat_iptables(&proxy_chain).unwrap_or(());

        if let Err(err) = set_nat_iptables(
            &proxy_chain,
            port,
            direct_mark,
            &ports.to_colon_string(),
            local_traffic,
            &bypass_cidrs,
        )
        .await
        {
            cleanup_nat_iptables(&proxy_chain).unwrap_or(());
            return Err(err);
        }

        info!("redirect listen: {}", local_addr);

        // Run accept loop directly so dropping `redirect_worker()` on top-level shutdown
        // closes the listener immediately before `clean_environment()` removes iptables rules.
        accept_socket_loop(listener, local_addr).await;
        Ok(())
    }

    async fn accept_socket_loop(listener: tokio::net::TcpListener, listen_addr: SocketAddr) {
        loop {
            match listener.accept().await {
                Ok((mut socket, peer_addr)) => {
                    tokio::spawn(async move {
                        match handle_tcp(&mut socket, peer_addr, listen_addr).await {
                            Err(e) => {
                                error!("{:#}", e);
                            }
                            _ => {}
                        };
                    });
                }
                Err(e) => warn!("accept incoming connection failed {:?}", e),
            }
        }
    }

    async fn handle_tcp(
        inbound: &mut tokio::net::TcpStream,
        peer_addr: SocketAddr,
        listen_addr: SocketAddr,
    ) -> Result<()> {
        use crate::rules::InboundProtocol;
        use crate::utils::transfer_tcp_with_initial_data;

        let origin_addr = match peer_addr {
            SocketAddr::V4(v4) => SocketAddr::V4(v4),
            SocketAddr::V6(v6) => {
                if let Some(v4) = v6.ip().to_ipv4_mapped() {
                    SocketAddr::new(IpAddr::V4(v4), v6.port())
                } else {
                    SocketAddr::V6(v6)
                }
            }
        };
        let origin_addr = match origin_addr {
            SocketAddr::V4(_) => {
                let addr = nix::sys::socket::sockopt::OriginalDst {}
                    .get(inbound)
                    .context("failed to get original ipv4 addr")?;
                SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(addr.sin_addr.s_addr.to_be())),
                    addr.sin_port.to_be(),
                )
            }
            SocketAddr::V6(v6) => {
                let addr = nix::sys::socket::sockopt::Ip6tOriginalDst {}
                    .get(inbound)
                    .context(format!(
                        "failed to get original ipv6 addr with peer addr {}",
                        v6
                    ))?;
                SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(addr.sin6_addr.s6_addr)),
                    addr.sin6_port.to_be(),
                )
            }
        };
        if crate::tproxy::is_self_listener_target(origin_addr, listen_addr) {
            return Ok(());
        }

        let Some(sniffed) = crate::tproxy::common::sniff_tcp_route_with_proto(
            inbound,
            peer_addr,
            origin_addr,
            InboundProtocol::REDIRECT,
        )
        .await?
        else {
            return Ok(());
        };

        let rt_context = sniffed.context;
        transfer_tcp_with_initial_data(inbound, rt_context.to_owned(), sniffed.initial_data)
            .await
            .context(format!("Failed request `{}`", rt_context))?;

        Ok(())
    }

    fn __setup_nat_iptables(
        ipt: &iptables::IPTables,
        proxy_chain: &str,
        redirect_port: u16,
        direct_mark: u32,
        ports: &str,
        local_traffic: bool,
        reserved_ip: &[String],
    ) -> Result<(), Box<dyn std::error::Error>> {

        let table = "nat";

        ipt.new_chain(table, proxy_chain)?;
        for ip in reserved_ip {
            ipt.append(table, proxy_chain, &format!("-d {} -j RETURN", ip))?;
        }

        // skip traffic access local addr
        ipt.append(
            table,
            proxy_chain,
            &format!("-m addrtype --dst-type LOCAL -j RETURN"),
        )?;

        // ignore traffic from rfor
        ipt.append(
            table,
            proxy_chain,
            &format!("-j RETURN -m mark --mark {}", direct_mark),
        )?;

        ipt.append(
            table,
            proxy_chain,
            &format!(
                "-p tcp --match multiport --dports {} -j REDIRECT --to-ports {}",
                ports,
                redirect_port,
            ),
        )?;

        ipt.append(table, "PREROUTING", &format!("-j {}", proxy_chain))?;

        if local_traffic {
            ipt.append(table, "OUTPUT", &format!("-j {}", proxy_chain))?;
        }
        Ok(())
    }

    async fn set_nat_iptables(
        proxy_chain: &str,
        redirect_port: u16,
        direct_mark: u32,
        ports: &str,
        local_traffic: bool,
        bypass_cidrs: &crate::settings::BypassCidrs,
    ) -> Result<()> {
        let reserved_v4 = bypass_cidrs.merged_v4(
            &[
                "0.0.0.0/8",
                "127.0.0.0/8",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "100.64.0.0/10",
                "169.254.0.0/16",
                "255.255.255.255/32",
            ],
            &[],
        );
        __setup_nat_iptables(
            &iptables::new(false)
                .map_err(|e| anyhow::anyhow!("command iptables not found: {}", e))?,
            proxy_chain,
            redirect_port,
            direct_mark,
            ports,
            local_traffic,
            &reserved_v4,
        )
        .map_err(|e| {
            error!("failed adding ipv4 iptable rules: {}", e);
            tokio::io::Error::new(
                tokio::io::ErrorKind::Other,
                format!("failed adding ipv4 iptable rules, {}.", e.to_string()),
            )
        })?;

        if !get_settings().read().await.disable_ipv6 {
            let reserved_v6 = bypass_cidrs.merged_v6(
                &[
                    "::1/128",
                    "100::/64",
                    "2002::/16",
                    "fc00::/7",
                    "fe80::/10",
                    "ff00::/8",
                    "::ffff:0:0/96",
                    "::ffff:0:0:0/96",
                ],
                &[],
            );
            __setup_nat_iptables(
                &iptables::new(true)
                    .map_err(|e| anyhow::anyhow!("command ip6tables not found: {}", e))?,
                proxy_chain,
                redirect_port,
                direct_mark,
                ports,
                local_traffic,
                &reserved_v6,
            )
            .map_err(|e| {
                error!("failed adding ipv6 iptable rules: {}", e);
                tokio::io::Error::new(
                    tokio::io::ErrorKind::Other,
                    format!("failed adding ipv6 iptable rules, {}.", e.to_string()),
                )
            })?;
        }
        Ok(())
    }

    pub fn cleanup_nat_iptables(proxy_chain: &str) -> Result<(), Box<dyn std::error::Error>> {
        for bin in ["iptables", "ip6tables"] {
            for chain in ["OUTPUT", "PREROUTING"] {
                let out = match std::process::Command::new(bin)
                    .args(["--wait", "5", "-t", "nat", "-S", chain])
                    .output()
                {
                    Ok(out) => out,
                    Err(err)
                        if err.kind() == std::io::ErrorKind::NotFound && bin == "ip6tables" =>
                    {
                        continue;
                    }
                    Err(err) => return Err(Box::new(err)),
                };
                if out.status.success() {
                    let text = String::from_utf8_lossy(&out.stdout);
                    let prefix = format!("-A {} ", chain);
                    for line in text.lines() {
                        if let Some(rest) = line.strip_prefix(&prefix) {
                            let rule_args: Vec<&str> = rest.split_whitespace().collect();
                            if rule_args.windows(2).any(|w| w == ["-j", proxy_chain]) {
                                while std::process::Command::new(bin)
                                    .args(["--wait", "5", "-t", "nat", "-D", chain])
                                    .args(&rule_args)
                                    .stdout(std::process::Stdio::null())
                                    .stderr(std::process::Stdio::null())
                                    .status()
                                    .map(|s| s.success())
                                    .unwrap_or(false)
                                {}
                            }
                        }
                    }
                }
            }
            let _ = std::process::Command::new(bin)
                .args(["--wait", "5", "-t", "nat", "-F", proxy_chain])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            let _ = std::process::Command::new(bin)
                .args(["--wait", "5", "-t", "nat", "-X", proxy_chain])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }

        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub use linux_impl::{cleanup_nat_iptables, redirect_worker};

#[cfg(not(target_os = "linux"))]
pub async fn redirect_worker() -> anyhow::Result<()> {
    // Redirect mode is not supported on non-Linux platforms
    Ok(())
}
