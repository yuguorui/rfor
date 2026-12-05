# Unified Integration Test Suite

All end-to-end integration tests live inside a single Cargo integration test target (`tests/integration/main.rs` -> `--test integration`):

- **`local_socks5`**: Unprivileged loopback SOCKS5 TCP & UDP E2E (runs automatically in standard `cargo test`).
- **`linux`**: Linux `TPROXY` + `REDIRECT` local & forwarded suites and `/proc` RSS/FD/socket soak (`Docker + QEMU`).
- **`freebsd`**: FreeBSD 15.1 `ipfw` local & forwarded suites (`Docker + QEMU`).
- **`openbsd`**: OpenBSD 8.0 `pf` `divert-to` & `divert-reply` `bind_range` stress suites (`Docker + QEMU`).
- **`macos`**: macOS `NETransparentProxyProvider` System Extension Tart VM E2E covering TCP 443 TLS SNI, UDP 53 DNS (`NXDOMAIN` / `DIRECT` / `SOCKS5 UDP ASSOCIATE`), UDP 443 QUIC v1/v2 Initial SNI (`DIRECT` / `SOCKS5 UDP ASSOCIATE` / `DROP`), `flow.isBound`, and hot reload (`make macos-test`).
- **`qemu_all_suites`**: Warms caches sequentially and executes `linux`, `freebsd`, and `openbsd` QEMU suites in parallel (`make qemu-tests`).

## Commands

```sh
# Run all three Docker + QEMU OS suites (Linux, FreeBSD, OpenBSD) in parallel
make qemu-tests

# Individual QEMU suites
cargo test --test integration linux_qemu_integration -- --ignored --nocapture
cargo test --test integration freebsd_qemu_integration -- --ignored --nocapture
cargo test --test integration openbsd_qemu_integration -- --ignored --nocapture

# Linux /proc RSS/FD/socket soak
cargo test --test integration linux_qemu_soak -- --ignored --nocapture

# macOS System Extension Tart VM E2E (Apple Silicon)
make macos-test
```
