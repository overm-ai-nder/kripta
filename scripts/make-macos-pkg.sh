#!/bin/sh
# Crea Kripta-<versione>.pkg dall'app già compilata (npx @tauri-apps/cli build).
# Per un'installazione aziendale: copiare il file .kripta-config nella stessa cartella del .pkg
# prima di avviarlo (anche via MDM): lo script post-installazione lo importa e lo cancella.
# Uso: sh scripts/make-macos-pkg.sh [percorso/Kripta.app] [cartella_uscita]
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP="${1:-$ROOT/target/universal-apple-darwin/release/bundle/macos/Kripta.app}"
OUT="${2:-$ROOT/dist/macos}"
VER=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -n1)
[ -d "$APP" ] || { echo "App non trovata: $APP"; exit 1; }
mkdir -p "$OUT"
STAGE=$(mktemp -d)
cp -R "$APP" "$STAGE/"
pkgbuild --root "$STAGE" --install-location /Applications --identifier com.kripta.desktop \
  --version "$VER" --scripts "$ROOT/scripts/macos-pkg" "$OUT/Kripta-$VER.pkg"
rm -rf "$STAGE"
echo "Creato $OUT/Kripta-$VER.pkg"
echo "Per firmarlo: productsign --sign \"Developer ID Installer: …\" \"$OUT/Kripta-$VER.pkg\" \"$OUT/Kripta-$VER-signed.pkg\""
