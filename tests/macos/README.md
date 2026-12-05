# macOS `NETransparentProxyProvider` System Extension E2E

macOS transparent interception runs inside **`rfor.app`** (`RforExtension.systemextension`) using Apple's native `NETransparentProxyProvider`.

## Automated Tart VM E2E Suite (`make macos-test`)

After building & notarizing `rfor.app` (`./macos/RforProxy/release.sh`) and approving the System Extension & `NETransparentProxyManager` once inside the `rfor-sysext-test` Tart VM (override VM name via `RFOR_TART_VM`), run the headless automated suite:

```sh
make macos-test
# or directly:
cargo test --test integration macos_tart_integration -- --ignored --nocapture
```

What `macos_tart_integration` ([tests/integration/macos.rs](../integration/macos.rs)) verifies end-to-end:
1. Gatekeeper `spctl --assess` on the `.dmg` & `/Applications/rfor.app` and `rfor activate` (`[activated enabled]`).
2. Root log security invariants (`/Library/Logs/rfor` `0700`, `rfor-ne.log` `0600`, untrusted CLI `log_path` rejected, no `/tmp/rfor-ne*`).
3. TCP 443 TLS SNI routing (`SOCKS5 PROXY` vs `DIRECT`) and `flow.isBound` (`--interface en0` / `IP_BOUND_IF`) native OS bypass.
4. **UDP 53 DNS sniffing & relay**: `DROP` -> immediate `NXDOMAIN`, `DIRECT`, and sniffed-domain routing over **`SOCKS5 UDP ASSOCIATE`**.
5. **UDP 443 QUIC v1/v2 Initial SNI decryption & relay**: real 1200-byte RFC 9000/9369 QUIC Initial datagrams routed via `DIRECT`, **`SOCKS5 UDP ASSOCIATE`**, and `DROP`.
6. Authenticated `STATS` / `LOGS` provider IPC, live `reload` (`DROP`), and empty `allowlist` bypass.

## Unprivileged Engine Unit Tests (`cargo test`)

Standard `cargo test --all-targets` also runs in-process `ne_macos` engine tests covering TCP backpressure/half-close, **UDP 53 DNS (`NXDOMAIN` + `SOCKS5 UDP ASSOCIATE`)**, **UDP 443 QUIC v1/v2 Initial SNI (`SOCKS5 UDP ASSOCIATE` + `DROP`)**, `BypassFilter`, `PortFilter`, `AppFilter`, and `O_NOFOLLOW` private log security without requiring root or a VM.
