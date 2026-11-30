# Unified Docker + QEMU test runner and on-demand cross-compiler for Linux, FreeBSD, and OpenBSD.
#
# - `linux-guest`: builds a fast-booting Alpine `linux-virt` guest rootfs + kernel + initramfs
#   for the Docker daemon's native architecture (`aarch64` or `x86_64`).
# - `cross-builder` (built on demand only when the host lacks `cargo-zigbuild`/`zig`/`clang`/`rust-src`):
#   self-contained Rust + `rust-src` + `zig` + `cargo-zigbuild` + `clang` cross-compilation image.
# - `qemu-runner` (default final stage): lightweight QEMU + networking + ISO tools.

FROM alpine:3.21 AS linux-guest

RUN set -eux; \
    mkdir -p /rootfs/etc/apk /opt/linux-guest; \
    cp -a /etc/apk/keys /rootfs/etc/apk/; \
    cp /etc/apk/repositories /rootfs/etc/apk/repositories; \
    apk --root /rootfs --initdb --no-cache add \
        alpine-base \
        linux-virt \
        openssh \
        iptables \
        ip6tables \
        iptables-legacy \
        iproute2; \
    apk --no-cache add e2fsprogs mkinitfs openssh-keygen; \
    KVER="$(ls /rootfs/lib/modules | head -n 1)"; \
    MAGIC="$(dd if=/rootfs/boot/vmlinuz-virt bs=1 skip=4 count=4 2>/dev/null || true)"; \
    if [ "$MAGIC" = "zimg" ]; then \
        OFF="$(od -An -j8 -N4 -tu4 /rootfs/boot/vmlinuz-virt | tr -d ' ')"; \
        LEN="$(od -An -j12 -N4 -tu4 /rootfs/boot/vmlinuz-virt | tr -d ' ')"; \
        tail -c "+$((OFF + 1))" /rootfs/boot/vmlinuz-virt | head -c "$LEN" | gzip -dc > /opt/linux-guest/vmlinuz-virt; \
    else \
        cp /rootfs/boot/vmlinuz-virt /opt/linux-guest/vmlinuz-virt; \
    fi; \
    mkinitfs -b /rootfs -o /opt/linux-guest/initramfs-virt "$KVER"; \
    chmod 644 /opt/linux-guest/vmlinuz-virt /opt/linux-guest/initramfs-virt; \
    rm -rf /rootfs/boot/*; \
    if [ -x /rootfs/usr/sbin/xtables-legacy-multi ]; then \
        for bin in iptables iptables-save iptables-restore ip6tables ip6tables-save ip6tables-restore; do \
            ln -sf /usr/sbin/xtables-legacy-multi "/rootfs/sbin/$bin"; \
        done; \
    fi; \
    sed -i 's/^root:!:/root:*:/' /rootfs/etc/shadow; \
    ssh-keygen -A -f /rootfs; \
    printf '\nPermitRootLogin prohibit-password\nUseDNS no\n' >> /rootfs/etc/ssh/sshd_config; \
    apk --print-arch > /opt/linux-guest/arch

COPY rfor-init /rootfs/sbin/rfor-init

RUN chmod 755 /rootfs/sbin/rfor-init \
    && mkfs.ext4 -q -F -d /rootfs /opt/linux-guest/linux.raw 384M

FROM rust:1.97-slim-bookworm AS cross-builder

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        clang \
        curl \
        xz-utils \
        pkg-config \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    ARCH="$(uname -m)"; \
    case "$ARCH" in \
        aarch64|arm64) ZIG_ARCH="aarch64" ;; \
        x86_64|amd64)  ZIG_ARCH="x86_64" ;; \
        *) echo "unsupported arch: $ARCH" >&2; exit 1 ;; \
    esac; \
    ZIG_VER="0.17.1"; \
    (curl -fL --retry 3 -o /tmp/zig.tar.xz "https://ziglang.org/download/${ZIG_VER}/zig-${ZIG_ARCH}-linux-${ZIG_VER}.tar.xz" \
     || curl -fL --retry 3 -o /tmp/zig.tar.xz "https://ziglang.org/download/${ZIG_VER}/zig-linux-${ZIG_ARCH}-${ZIG_VER}.tar.xz"); \
    mkdir -p /opt/zig; \
    tar -xJf /tmp/zig.tar.xz -C /opt/zig --strip-components=1; \
    ln -s /opt/zig/zig /usr/local/bin/zig; \
    rm -f /tmp/zig.tar.xz; \
    zig version; \
    rustup component add rust-src; \
    rustup target add aarch64-unknown-linux-musl x86_64-unknown-linux-musl; \
    cargo install --locked cargo-zigbuild

FROM debian:bookworm-slim AS qemu-runner

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        qemu-system-arm \
        qemu-efi-aarch64 \
        qemu-system-x86 \
        qemu-utils \
        iproute2 \
        iputils-ping \
        genisoimage \
    && rm -rf /var/lib/apt/lists/*

COPY --from=linux-guest /opt/linux-guest /opt/linux-guest

RUN qemu-img convert -f raw -O qcow2 /opt/linux-guest/linux.raw /opt/linux-guest/linux.qcow2 \
    && rm -f /opt/linux-guest/linux.raw
