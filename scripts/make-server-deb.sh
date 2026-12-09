#!/bin/sh
# Pacchetto .deb di Kripta Server senza interfaccia grafica per Linux arm64 (Raspberry Pi 4/5 con
# Raspberry Pi OS a 64 bit, Debian/Ubuntu arm64). Compilato in un contenitore Debian 12 arm64
# (glibc 2.36: Raspberry Pi OS bookworm, trixie e successivi; Debian 12+, Ubuntu 22.04+).
#   uso: sh scripts/make-server-deb.sh        → dist/server/kripta-server_<versione>_arm64.deb
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)
IMAGE=kripta-arm64-server-build
docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build --platform linux/arm64 -t "$IMAGE" - <<'DOCKER'
FROM --platform=linux/arm64 debian:bookworm-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends build-essential curl ca-certificates pkg-config dpkg-dev file && rm -rf /var/lib/apt/lists/*
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
ENV PATH=/root/.cargo/bin:$PATH
DOCKER
mkdir -p "$ROOT/dist/server"
docker run --rm --platform linux/arm64 \
  -v "$ROOT":/src/kripta -v kripta-arm64-cargo:/root/.cargo/registry \
  -e CARGO_TARGET_DIR=/src/kripta/target/linux-arm64 -e VERSION="$VERSION" \
  -w /src/kripta "$IMAGE" sh -euc '
    cargo build --release --locked -p kripta-escrow
    P=/tmp/pkg; rm -rf $P
    mkdir -p $P/DEBIAN $P/usr/bin $P/lib/systemd/system $P/usr/share/doc/kripta-server
    install -m 0755 target/linux-arm64/release/kripta-escrow $P/usr/bin/kripta-escrow
    install -m 0644 scripts/server-deb/kripta-server.service $P/lib/systemd/system/kripta-server.service
    for s in postinst prerm postrm; do install -m 0755 scripts/server-deb/$s $P/DEBIAN/$s; done
    install -m 0644 LICENSE $P/usr/share/doc/kripta-server/copyright
    SIZE=$(du -sk $P | cut -f1)
    cat > $P/DEBIAN/control <<CTL
Package: kripta-server
Version: $VERSION
Architecture: arm64
Installed-Size: $SIZE
Maintainer: kripta
Priority: optional
Section: admin
Depends: libc6 (>= 2.36)
Recommends: openssh-client
Description: Kripta Server senza interfaccia grafica (Raspberry Pi, Linux arm64)
 Archivio centralizzato delle chiavi di ripristino di Kripta, registrazione delle postazioni e
 console Help Desk via web. Configurazione iniziale dal browser, anche importando un server
 Kripta esistente (migrazione da Windows, macOS o Linux).
CTL
    dpkg-deb --root-owner-group --build $P dist/server/kripta-server_${VERSION}_arm64.deb
    file target/linux-arm64/release/kripta-escrow
  '
ls -la "$ROOT/dist/server/kripta-server_${VERSION}_arm64.deb"
