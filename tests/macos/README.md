# macOS Tart Integration Tests

macOS `utun` (`local-traffic: true` split-default routing and `local-traffic: false` PF `route-to` forwarded traffic) runs on Apple Silicon via `tart`, sharing `tests/integration/common/local_traffic.rs` and `tests/integration/common/forwarded_traffic.rs` with the Docker + QEMU suites:

```sh
cargo test --test integration macos_tart_integration -- --ignored --nocapture
```
