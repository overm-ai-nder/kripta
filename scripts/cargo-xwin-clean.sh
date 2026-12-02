#!/bin/sh
# cargo-xwin senza percorsi locali nei binari Windows.
# cargo-xwin sostituisce CFLAGS_<target>, quindi la mappatura dei percorsi per il codice C
# (es. aws-lc-sys) si aggiunge qui; quella per Rust è in .cargo/config.toml.
# Uso:  sh scripts/cargo-xwin-clean.sh build --release --target x86_64-pc-windows-msvc -p kripta-escrow
#       npx @tauri-apps/cli@2 build --runner "$PWD/scripts/cargo-xwin-clean.sh" --target x86_64-pc-windows-msvc
set -e
TARGET=x86_64-pc-windows-msvc
prev=""
for a in "$@"; do
  [ "$prev" = "--target" ] && TARGET="$a"
  case "$a" in --target=*) TARGET="${a#--target=}" ;; esac
  prev="$a"
done
eval "$(cargo xwin env --target "$TARGET")"
# `cargo xwin env` esporta RUSTFLAGS vuota, che altrimenti scavalcherebbe i flag del target
[ -z "$RUSTFLAGS" ] && unset RUSTFLAGS
T=$(printf '%s' "$TARGET" | tr '-' '_')
MAP="/clang:-ffile-prefix-map=$HOME/.cargo/registry/src=/cargo/registry/src /clang:-ffile-prefix-map=$HOME/.cargo/git/checkouts=/cargo/git /clang:-ffile-prefix-map=$HOME=/build"
eval "export CFLAGS_$T=\"\${CFLAGS_$T} $MAP\""
eval "export CXXFLAGS_$T=\"\${CXXFLAGS_$T} $MAP\""
exec cargo "$@"
