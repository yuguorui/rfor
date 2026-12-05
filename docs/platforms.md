# Platform Guides

`rfor` manages transparent proxy firewall/routing rules automatically on startup and cleans them up on exit. All `auto` interception backends also support additive IPv4/IPv6 exclusions via [`traffic-intercept.bypass-cidrs`](configuration.md#traffic-interception).

---

## Linux

`traffic-intercept.mode: auto` (or `tproxy`) configures kernel `iptables`/`ip6tables` + policy routing (`ip rule` / `ip route`) using `TPROXY`. Use `mode: redirect` if you cannot use `TPROXY` (for example in some container setups), or `mode: manual` to manage `iptables` yourself.

### Linux Options

```yaml
traffic-intercept:
  mode: auto                 # auto (tproxy) | redirect | manual
  local-traffic: true
  ports: [80, 443, 8080]
  # bypass-cidrs:
  #   - "30.0.0.0/8"
  #   - "2001:db8:cafe::/48"
  # proxy-mark: 0xff42
  # direct-mark: 0xff43
  # tproxy-proxy-chain: rfor-proxy
  # tproxy-mark-chain: rfor-mark
  # rule-table: 0x42
```

- `DIRECT` source IP preservation (`bind_range`) is supported in `tproxy` mode, not in `redirect` mode.
- `mode: redirect` only supports TCP (`udp-enabled` is automatically disabled).

### Known Issue: `br_netfilter` in Docker

Linux `br_netfilter` has [a known issue with TPROXY](http://patchwork.ozlabs.org/project/netfilter-devel/patch/1518715545-2188-1-git-send-email-gregory.vanderschueren@tessares.net/) that can cause network timeouts in Docker containers. Mitigate it on the host with:

```bash
echo "0" | sudo tee /proc/sys/net/bridge/bridge-nf-call-iptables
echo "0" | sudo tee /proc/sys/net/bridge/bridge-nf-call-ip6tables
```

Alternatively, switch to `traffic-intercept.mode: redirect` (without `bind_range` source IP preservation).

Automated Linux integration suite: [tests/integration/README.md](../tests/integration/README.md).

---

## macOS

On macOS, transparent interception uses Apple's native `NETransparentProxyProvider` System Extension bundled inside **`rfor.app`** (`traffic-intercept.mode: auto` / `ne` / `tproxy`). The standalone `rfor` CLI binary does **not** run a kernel transparent proxy worker on macOS and exits immediately with an error if invoked with `mode: auto`/`tproxy`/`ne` (use `traffic-intercept.mode: manual` with `socks5-listen` if you want to run the standalone CLI as a local SOCKS5 server).

```yaml
traffic-intercept:
  mode: auto                 # resolves to NETransparentProxyProvider inside rfor.app
  ports: [80, 443]
  # bypass-cidrs:            # optional extra IPv4/IPv6 CIDRs (private/reserved ranges bypassed by default)
  #   - "30.0.0.0/8"
  #   - "2001:db8:cafe::/48"
  # app-filter-mode: blocklist  # blocklist (default) | allowlist
  # app-allowlist: []        # optional per-app signing ID / .app bundle allowlist
  # app-blocklist: []        # optional per-app signing ID / .app bundle blocklist
```

- Launch **`rfor.app`** from `/Applications/rfor.app` (or control it headlessly via `/Applications/rfor.app/Contents/MacOS/rfor activate|start <config.yaml>|reload <config.yaml>|logs|stats|stop|status`).
- `tproxy-listen` is not required for `NETransparentProxyProvider`.
- Interface-bound sockets (`NEAppProxyFlow.isBound`, e.g. VPN clients using `IP_BOUND_IF`), loopback flows, other `.systemextension` processes, and core Apple network control daemons are passed straight through to macOS native routing automatically.
- Source IP preservation (`bind_range`) and gateway forwarded traffic are not supported on macOS `NETransparentProxyProvider`.

macOS VM verification guide (`tart`): [tests/macos/README.md](../tests/macos/README.md).

---

## FreeBSD

On FreeBSD, `traffic-intercept.mode: auto` (and `tproxy` / `ipfw`) selects the `ipfw` backend. `mode: redirect` is rejected; use `auto`/`tproxy` or `mode: manual`. Requires `root` and the `ipfw` kernel module already loaded (for example `firewall_enable="YES"` in `/etc/rc.conf` or `kldload ipfw`).

```yaml
traffic-intercept:
  mode: auto
  local-traffic: false
  ports: [80, 443]
  ipfw-rule-base: 64000
  tproxy-proxy-chain: rfor-proxy
```

- Installs commented `ipfw` rules tagged `// rfor:<tproxy-proxy-chain>` and removes them on shutdown.
- `ipfw-rule-base` must reserve **eight consecutive rule numbers** for IPv4/IPv6 TCP/UDP and optional local-output rules. `rfor` does not alter the default `ipfw` policy — ensure `ipfw-rule-base` is reached before any terminal `allow`/`deny` rule.
- A listener configured as `[::]:<port>` creates separate IPv4 and IPv6 sockets because `ipfw fwd` delivers to the native listener address. An IPv4-only listener (`0.0.0.0:<port>`) does not install IPv6 rules.
- `local-traffic: true` marks `rfor`'s own sockets with `SO_USER_COOKIE` and uses `not sockarg` in output rules to prevent forwarding loops. IPv4-mapped IPv6 destinations are normalized to the native socket family before transparent binds, TCP connects, and UDP sends.

Automated FreeBSD VM test suite: [tests/freebsd/README.md](../tests/freebsd/README.md).

---

## OpenBSD

On OpenBSD, `traffic-intercept.mode: auto` (and `tproxy` / `pf`) selects the PF `divert-to` backend. `redirect` and `ipfw` are rejected. **Forwarded traffic only**: `local-traffic: true` is rejected at startup (PF `divert-to` only tags inbound packets; use an explicit proxy such as `http_proxy` for host-local commands). Requires `root` and PF enabled.

Live-tested for IPv4 and IPv6 TCP/UDP (including `bind_range` source preservation when the return path traverses the OpenBSD gateway) on OpenBSD 7.9 and 8.0 (8.0 after syspatch 001-005).

Add this one-time hook to `/etc/pf.conf` (after `match ... scrub (max-mss ...)` rules and any block rules that should still govern `rfor`'s traffic), then reload PF:

```pf
# Place sticky scrub/max-mss rules BEFORE the rfor anchor, because OpenBSD PF
# only supports divert-reply on `pass` rules (not `match`) and rfor uses
# `pass out quick ... divert-reply` when bind_range is configured.
anchor "rfor/*"
```

```yaml
traffic-intercept:
  mode: auto
  local-traffic: false
  ports: [80, 443, 53]
  tproxy-proxy-chain: rfor-proxy
```

- **Anchor lifecycle**: Rules load into `rfor/<tproxy-port>_<chain>` and flush on shutdown. If `rfor` dies ungracefully without cleanup, the anchor continues diverting matched traffic to a missing listener until `rfor` restarts or the anchor is flushed.
- **Divert listeners**: Binds TCP and UDP divert targets on `127.0.0.1` and `::1` (unless `disable-ipv6: true`); `tproxy-listen` is used only for its port number.
- **Source preservation (`bind_range`)**: Converts IPv4-mapped IPv6 ranges to IPv4 PF tables and installs `divert-reply` rules only for those configured source ranges and intercepted ports. Avoid overly broad ranges like `::ffff:0:0/96` on exposed gateways.
- **UDP source preservation**: Keeps the client's source address while letting the kernel allocate a fresh source port and connecting the upstream socket to the resolved target (avoiding `divert-to`/`divert-reply` 5-tuple collisions). The return path must pass through the OpenBSD gateway, and `udp-fullcone` together with `bind_range` is unsupported.
- **IPv4/IPv6 socket families**: SOCKS5 UDP upstreams and UDP ASSOCIATE relays bind `0.0.0.0:0` for IPv4 and `[::]:0` for IPv6 (because OpenBSD IPv6 sockets are IPv6-only by default).
- **Original destination recovery**: Recovers destinations without `DIOCNATLOOK` via `getsockname(2)` (TCP) and `IP_RECVDSTADDR`/`IP_RECVDSTPORT` or `IPV6_PKTINFO`/`IPV6_RECVDSTPORT` (UDP).

Automated OpenBSD VM test suite: [tests/openbsd/README.md](../tests/openbsd/README.md).

---

## Building from Source

```bash
# Install Rust with:
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Build it!
cargo build --release

# Or build static rfor!
# rustup target add x86_64-unknown-linux-musl
# RUSTFLAGS='-C target-feature=+crt-static' cargo build --release --target x86_64-unknown-linux-musl
```

- **FreeBSD / OpenBSD**:
  ```bash
  pkg install rust protobuf
  cargo build --release
  ```
- **macOS (`rfor.app` Universal bundle + `.dmg`)**:
  ```bash
  # Build unsigned host-arch rfor.app (requires Xcode Command Line Tools + Rust)
  ./macos/RforProxy/build.sh

  # Build Universal (arm64 + x86_64) Developer ID signed & notarized .dmg
  # (requires Developer ID cert, App/Extension provisioning profiles, and notarytool profile)
  ./macos/RforProxy/release.sh
  ```
  If you only need the standalone `mode: manual` SOCKS5 CLI binary on macOS, `cargo build --release` works as usual (vendored `protoc` is used if `protobuf` is not installed).

`pprof`/flamegraph profiling is supported on Linux and macOS (`x86_64` and `aarch64`), and is disabled on FreeBSD, OpenBSD, and other Linux architectures (`armv7`, `riscv64`).
