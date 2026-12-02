#!/bin/sh
# Pubblica il sito di Kripta su Cloudflare Pages (progetto "kripta", https://kripta.bytenooks.com).
# Rigenera il sito, prepara _deploy/ (file > 25 MiB su R2) e lancia wrangler (functions/ incluse).
set -e
cd "$(dirname "$0")"
python3 ../build.py
python3 prepare.py
npx -y wrangler pages deploy --project-name=kripta --branch=main --commit-dirty=true
