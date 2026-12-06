#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if command -v rustc >/dev/null; then
  rustc --edition 2021 -O beacon.rs -o beacon
  echo "built ./beacon"
else
  echo "rustc not found, skipping the compiled beacon"
fi

echo "python testers run directly: python3 http_test.py <host>"
echo "shell tester runs directly:  ./net_test.sh <host> <canopy-ip>"
