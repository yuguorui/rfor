# Unified Docker + QEMU End-to-End Test Harness

Linux (`TPROXY` / `REDIRECT`), FreeBSD (`ipfw`), and OpenBSD (`pf`) all share a single Docker + QEMU test runner ([Dockerfile](Dockerfile)) and unified integration crate (`tests/integration/`).

## Architecture & Hardware Acceleration

- **Host-Aligned Guest Architecture**: All guest VMs (`Linux`, `FreeBSD 15.1`, `OpenBSD 8.0`) automatically match the host/Docker native architecture (`aarch64` or `x86_64`) — no cross-architecture emulation is required.
- **Automatic Hardware Virtualization**:
  1. **macOS `Hypervisor.framework` (`-accel hvf -cpu host`)**: Automatically detects host `qemu-system-<arch>` with `hvf` support and bridges the `Gateway` VM's `LAN` and `WAN` `virtio-net` interfaces into the container's `tap-lan` and `tap-wan` over length-prefixed L2 sockets.
  2. **Linux `KVM` (`-accel kvm -cpu host`)**: Automatically uses `/dev/kvm` inside the container when available.
  3. **Clean-Machine Fallback (`-accel tcg,thread=multi -cpu max`)**: Falls back to multi-threaded TCG inside the container if hardware virtualization is unavailable.

## Zero-Prep Provisioning Waterfall

Running `make qemu-tests` on any clean machine with `cargo` + `docker` requires **zero manual file downloads or host cross-compilers**:

1. **Local Cache**: Reuses `~/.cache/rfor` (`~/Library/Caches/rfor` on macOS) and local Docker images immediately when present.
2. **Prebuilt Multi-Arch GHCR `containerDisk` & Builder Images** (published for `linux/amd64` and `linux/arm64` by [`.github/workflows/qemu-images.yaml`](../../.github/workflows/qemu-images.yaml)):
   - `ghcr.io/<owner>/rfor-qemu-runner:v1` (QEMU + prebuilt Alpine `linux-virt` guest)
   - `ghcr.io/<owner>/rfor-cross-builder:v1` (on-demand Rust + `rust-src` + `zig` + `cargo-zigbuild` + `clang` cross-compiler)
   - `ghcr.io/<owner>/rfor-vm-freebsd:15.1` (prepared fast-boot FreeBSD 15.1 `qcow2` `containerDisk`)
   - `ghcr.io/<owner>/rfor-vm-openbsd:8.0` (prepared fast-boot OpenBSD 8.0 `qcow2` `containerDisk`)
   - `ghcr.io/<owner>/rfor-openbsd-sysroot:8.0` (verified OpenBSD 8.0 sysroot)
   - Runtime ephemeral SSH public keys are injected per boot via a read-only `virtio` raw disk (`vdb` / `vtbd1` / `rsd1c`) — no private keys are ever stored in any image.
3. **Automatic Official-Source Fallback** (when GHCR artifacts are not yet published, on private forks, or with `RFOR_NO_GHCR=1`):
   - Automatically builds `rfor-qemu-test` / `rfor-cross-builder` locally from [Dockerfile](Dockerfile), downloads official FreeBSD 15.1 (`qcow2.xz`) and OpenBSD 8.0 (`install80.img` / `install80.iso`, `base80.tgz`, `comp80.tgz`) artifacts for the active architecture with SHA-256 verification, and caches the resulting fast-boot images locally.

## Topology

Inside each disposable `rfor-qemu-test` container (`--privileged --device /dev/net/tun`):

- **Deterministic Dual-Stack Origin Suite** (`tests/integration/common/servers.rs`, zero public Internet dependency):
  - `198.51.100.10`: HTTP (`:80`, `:18080`), TLS 1.3 HTTPS (`:443`), Server-First TCP (`:18081`), UDP DNS (`:53`)
  - `198.51.100.11`: `bypass-cidrs` verification target (`:80`, `:443`, `:53`, ICMP)
  - `198.51.100.53`: primary UDP DNS responder (`:53`)
  - `203.0.113.50`, `203.0.113.51`, `2001:db8:50::1`, `2001:db8:51::1`: dual-stack UDP Echo (`:9001`), Full-Cone secondary-port responder (`:9002`), IPv6 DNS (`:53`), and UDP benchmark (`:19000`)
- **`Gateway` QEMU VM**: connected to container WAN (`tap-wan`, `10.66.0.2/24` & `fd00:66::2/64`) and LAN (`10.55.0.1/24` & `fd00:55::1/64`)
- **`client-lan` Network Namespace**: isolated Linux network namespace connected to `tap-lan` (`10.55.0.2/24` & `fd00:55::2/64`), routing test prefixes through `Gateway` and running client probes natively

## Running

```sh
# Run all three Docker + QEMU OS suites (Linux, FreeBSD, OpenBSD) in parallel
make qemu-tests

# Force clean-host Docker cross-compilation fallback (simulates host without zig/clang/rust-src)
RFOR_CROSS_IN_DOCKER=1 cargo test --test integration linux_qemu_integration -- --ignored --nocapture

# Individual OS suites
cargo test --test integration linux_qemu_integration -- --ignored --nocapture
cargo test --test integration freebsd_qemu_integration -- --ignored --nocapture
cargo test --test integration openbsd_qemu_integration -- --ignored --nocapture
```
