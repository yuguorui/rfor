# OpenBSD 8.0 Docker + QEMU Integration Tests

OpenBSD `pf` (`divert-to` forwarded traffic and `divert-reply` `bind_range` concurrent UDP stress) runs inside the unified Docker + QEMU harness (`tests/qemu/Dockerfile` + `tests/integration/openbsd.rs`), aligned to the host architecture (`aarch64` or `x86_64`) with automatic `HVF` (macOS) / `KVM` (Linux) / `TCG` acceleration. Running `openbsd_qemu_integration` (or `make qemu-tests`) requires zero manual setup: it automatically pulls the prebuilt `rfor-vm-openbsd:8.0` `containerDisk` and `rfor-openbsd-sysroot:8.0` from GHCR when available, or downloads, SHA-256-verifies, and autoinstalls a fast-boot OpenBSD 8.0 image from official mirrors on demand, and cross-compiles inside `rfor-cross-builder` when the host lacks `cargo-zigbuild`/`clang`/`rust-src`:

```sh
# Run full OpenBSD forwarded + bind_range stress QEMU suite (auto-provisions image, sysroot & toolchain)
cargo test --test integration openbsd_qemu_integration -- --ignored --nocapture

# Optional standalone image pre-build
cargo test --test integration openbsd_build_image -- --ignored --nocapture
```
