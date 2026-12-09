# Kripta – terms for the official builds

The source code in this repository is licensed under the PolyForm Strict
License 1.0.0 (see `LICENSE`): you may read it, build it and use it for
noncommercial purposes, but you may not modify or redistribute it.

In addition, the licensor grants the following permission for the
**official builds** published at https://kripta.bytenooks.com (the Kripta
app for Windows, macOS and Linux, which also includes the Kripta Server,
and the server-only package for Raspberry Pi / Linux arm64):

- anyone may install and use them free of charge, for any purpose,
  including professional and commercial use;
- they may be redistributed free of charge only unmodified, naming
  https://kripta.bytenooks.com as the source; they may not be sold.

The official builds are provided "as is", without warranty of any kind.
SHA-256 fingerprints of every file are listed at
https://kripta.bytenooks.com/download/kripta/SHA256SUMS.txt

## Third-party components

The official packages include, unmodified, the official installers of
VeraCrypt by IDRIX (Apache License 2.0 and TrueCrypt License 3.0,
https://veracrypt.io) and of FUSE-T (macOS, https://www.fuse-t.org). Each
remains subject to its own license; Kripta is not affiliated with or
endorsed by their authors. The installers are not part of this repository:
`scripts/fetch-veracrypt.py` downloads them and verifies the IDRIX OpenPGP
signature at build time.
