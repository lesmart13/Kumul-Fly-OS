#!/usr/bin/env bash
set -euo pipefail

required_tools=(
  i686-elf-gcc
  i686-elf-as
  grub-file
  grub-mkrescue
  qemu-system-x86_64
  xorriso
  sha256sum
  timeout
)

missing=0

echo "[env-check] verifying required tools"
for tool in "${required_tools[@]}"; do
  if command -v "$tool" >/dev/null 2>&1; then
    echo "[ok] $tool"
  else
    echo "[missing] $tool"
    missing=1
  fi
done

if [[ $missing -ne 0 ]]; then
  echo "[env-check] FAILED: install missing tools before building"
  exit 1
fi

echo "[env-check] PASS"
