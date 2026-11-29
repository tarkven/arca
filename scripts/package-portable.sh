#!/usr/bin/env bash
# ARCA Portable Packaging Script for Linux & macOS
# Builds release binaries and packages into dist/arca-portable/ with SHA256 checksums.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

echo "==> Building Frontend Assets..."
npm --prefix apps/desktop run build
if [ ! -f "apps/desktop/dist/index.html" ]; then
    echo "ERROR: Missing apps/desktop/dist/index.html after frontend build." >&2
    exit 1
fi
npm --prefix apps/browser-ext run build

echo "==> Building ARCA Release Binaries..."
cargo build --release -p vault-cli -p vault-nmh
cargo build --release -p arca-desktop --features custom-protocol

DIST_DIR="${ROOT_DIR}/dist/arca-portable"
rm -rf "${DIST_DIR}"
mkdir -p "${DIST_DIR}"

echo "==> Staging Portable Distribution..."
cp target/release/arca "${DIST_DIR}/arca"
cp target/release/arca-nmh "${DIST_DIR}/arca-nmh"
if [ -f target/release/arca-desktop ]; then
    cp target/release/arca-desktop "${DIST_DIR}/arca-desktop"
fi

cp -r apps/browser-ext/dist "${DIST_DIR}/browser-extension"
cp README.md "${DIST_DIR}/README.txt"
cp LICENSE-MIT "${DIST_DIR}/LICENSE-MIT"
cp LICENSE-APACHE "${DIST_DIR}/LICENSE-APACHE"

echo "==> Generating Cryptographic Checksums (SHA-256)..."
cd "${DIST_DIR}"
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum * > SHA256SUMS.txt 2>/dev/null || true
elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 * > SHA256SUMS.txt 2>/dev/null || true
fi

echo "✓ Successfully packaged ARCA Portable Distribution at: ${DIST_DIR}"
cat "${DIST_DIR}/SHA256SUMS.txt"
