# FreeBSD 15.1 Docker + QEMU Integration Tests

FreeBSD `ipfw` (`local-traffic: true` and `local-traffic: false` forwarded traffic) runs inside the unified Docker + QEMU harness (`tests/qemu/Dockerfile` + `tests/integration/freebsd.rs`), aligned to the host architecture (`aarch64` or `x86_64`) with automatic `HVF` (macOS) / `KVM` (Linux) / `TCG` acceleration. Running `freebsd_qemu_integration` (or `make qemu-tests`) requires zero manual setup: it automatically pulls the prebuilt `rfor-vm-freebsd:15.1` `containerDisk` from GHCR when available, or downloads, SHA-256-verifies, and prepares a fast-boot official FreeBSD 15.1 image on demand, and cross-compiles inside `rfor-cross-builder` when the host lacks `cargo-zigbuild`/`rust-src`:

```sh
# Run full FreeBSD local + forwarded QEMU suite (auto-provisions image & toolchain)
cargo test --test integration freebsd_qemu_integration -- --ignored --nocapture

# Optional standalone image pre-build
cargo test --test integration freebsd_build_image -- --ignored --nocapture
```
