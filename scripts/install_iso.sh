#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage: scripts/install_iso.sh --device /dev/sdX [--iso os.iso] [--yes]

Options:
  --device <path>   Target block device (required)
  --iso <path>      ISO image path (default: os.iso)
  --yes             Execute write. Without this flag, command is dry-run.

Examples:
  scripts/install_iso.sh --device /dev/sdb
  scripts/install_iso.sh --device /dev/sdb --yes
USAGE
}

device=""
iso_path="os.iso"
apply=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --device)
      device="${2:-}"
      shift 2
      ;;
    --iso)
      iso_path="${2:-}"
      shift 2
      ;;
    --yes)
      apply=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1"
      usage
      exit 2
      ;;
  esac
done

if [[ -z "$device" ]]; then
  echo "Missing required --device argument"
  usage
  exit 2
fi

if [[ ! -f "$iso_path" ]]; then
  echo "ISO file not found: $iso_path"
  exit 1
fi

dd_cmd=(sudo dd if="$iso_path" of="$device" bs=4M status=progress conv=fsync)

echo "Target device: $device"
echo "ISO image: $iso_path"
echo "Command: ${dd_cmd[*]}"

if [[ $apply -eq 0 ]]; then
  if [[ ! -b "$device" ]]; then
    echo "[installer] Dry-run: $device is not a block device on this host."
  fi
  echo "[installer] Dry-run only. Re-run with --yes to execute."
  exit 0
fi

if [[ ! -b "$device" ]]; then
  echo "Not a block device: $device"
  exit 1
fi

read -r -p "This will overwrite $device. Continue? [y/N] " answer
if [[ "$answer" != "y" && "$answer" != "Y" ]]; then
  echo "Aborted."
  exit 1
fi

"${dd_cmd[@]}"
sync

echo "[installer] USB install media write completed."
