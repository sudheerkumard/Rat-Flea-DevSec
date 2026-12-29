#!/bin/sh
# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
#
# Populate the host advisory-pack directory that docker-compose.airgap.yml mounts into the scanner.
# Two sources, in order of preference:
#
#   1. The latest pack built by the advisory-pack CI workflow (fast, no local build) - needs the GitHub CLI (gh),
#      authenticated, with access to the repository. Set RATFLEA_PACK_REPO=owner/name if not run inside the checkout.
#   2. A local build with scripts/build_offline_pack.sh (needs git, python3 and ~6 GB of scratch disk; PLATFORM=0
#      builds only the application-ecosystem part). Forced with --local.
#
# Usage:
#   scripts/fetch-advisory-pack.sh [DEST]          # DEST defaults to ./advisories
#   scripts/fetch-advisory-pack.sh --local [DEST]  # skip CI, build locally
#
# The result is verified: manifest.json must be present, and SHA256SUMS (when the CI pack includes it) is checked.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
LOCAL=0
DEST=""
for arg in "$@"; do
  case "$arg" in
    --local) LOCAL=1 ;;
    -*) echo "unknown option: $arg" >&2; exit 2 ;;
    *) DEST="$arg" ;;
  esac
done
DEST="${DEST:-./advisories}"

verify() {
  dir="$1"
  [ -f "$dir/manifest.json" ] || { echo "no manifest.json in $dir - pack is incomplete" >&2; return 1; }
  if [ -f "$dir/SHA256SUMS" ]; then
    echo "verifying checksums..."
    ( cd "$dir" && sha256sum -c SHA256SUMS ) || { echo "checksum verification failed" >&2; return 1; }
  fi
  echo "advisory pack ready in $dir"
  if command -v python3 >/dev/null 2>&1; then
    python3 -c "import json,sys;m=json.load(open(sys.argv[1]));print('  generated:',m.get('generated_at'),'| ecosystems:',len(m.get('archives',[])))" "$dir/manifest.json" || true
  fi
}

build_local() {
  echo "building the pack locally (this downloads advisory data and needs scratch disk)..."
  sh "$HERE/build_offline_pack.sh" "$DEST"
}

if [ "$LOCAL" = "1" ]; then
  build_local
  verify "$DEST"
  exit 0
fi

if command -v gh >/dev/null 2>&1; then
  repo_arg=""
  [ -n "${RATFLEA_PACK_REPO:-}" ] && repo_arg="--repo ${RATFLEA_PACK_REPO}"
  echo "finding the latest successful advisory-pack workflow run..."
  # shellcheck disable=SC2086
  run_id="$(gh run list $repo_arg --workflow advisory-pack.yml --status success --limit 1 --json databaseId --jq '.[0].databaseId' 2>/dev/null || true)"
  if [ -n "$run_id" ]; then
    tmp="$(mktemp -d)"
    echo "downloading pack from run $run_id..."
    # shellcheck disable=SC2086
    if gh run download $repo_arg "$run_id" --name advisory-pack --dir "$tmp" 2>/dev/null; then
      manifest="$(find "$tmp" -name manifest.json -print | head -n1)"
      src=""
      [ -n "$manifest" ] && src="$(dirname "$manifest")"
      if [ -n "$src" ] && [ -f "$src/manifest.json" ]; then
        mkdir -p "$DEST"
        # Replace the destination contents with the downloaded pack (checksums reject a partial copy).
        rm -f "$DEST"/*.zip "$DEST"/manifest.json "$DEST"/SHA256SUMS 2>/dev/null || true
        cp -f "$src"/* "$DEST"/
        rm -rf "$tmp"
        verify "$DEST"
        exit 0
      fi
    fi
    rm -rf "$tmp"
    echo "CI artifact unavailable (expired, or no access) - falling back to a local build." >&2
  else
    echo "no successful advisory-pack run found - falling back to a local build." >&2
  fi
else
  echo "gh (GitHub CLI) not found - building the pack locally instead." >&2
fi

build_local
verify "$DEST"
