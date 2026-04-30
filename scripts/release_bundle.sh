#!/usr/bin/env bash
set -euo pipefail

version=""
out_root="releases"

usage() {
  cat <<'USAGE'
Usage: scripts/release_bundle.sh --version <tag> [--out-root releases]

Creates a release bundle directory with:
- kernel.bin
- os.iso
- kernel.bin.sha256
- os.iso.sha256
- serial.log
- RELEASE_INFO.txt
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      version="${2:-}"
      shift 2
      ;;
    --out-root)
      out_root="${2:-}"
      shift 2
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

if [[ -z "$version" ]]; then
  echo "Missing required --version argument"
  usage
  exit 2
fi

required_files=(kernel.bin os.iso kernel.bin.sha256 os.iso.sha256 serial.log)
for f in "${required_files[@]}"; do
  if [[ ! -f "$f" ]]; then
    echo "Missing required artifact: $f"
    echo "Run: make release-preflight"
    exit 1
  fi
done

bundle_dir="$out_root/$version"
mkdir -p "$bundle_dir"

cp kernel.bin "$bundle_dir/"
cp os.iso "$bundle_dir/"
cp kernel.bin.sha256 "$bundle_dir/"
cp os.iso.sha256 "$bundle_dir/"
cp serial.log "$bundle_dir/"

build_time="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
host_name="$(hostname || echo unknown-host)"
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  git_commit="$(git rev-parse --short HEAD 2>/dev/null || echo unknown-commit)"
else
  git_commit="not-a-git-worktree"
fi

cat > "$bundle_dir/RELEASE_INFO.txt" <<EOF
release_version=$version
build_time_utc=$build_time
host=$host_name
git_commit=$git_commit
artifacts=kernel.bin,os.iso,kernel.bin.sha256,os.iso.sha256,serial.log
EOF

echo "[release-bundle] created: $bundle_dir"
ls -1 "$bundle_dir"
