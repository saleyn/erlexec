#!/bin/bash
#------------------------------------------------------------------------------
# Download precompiled exec-port binary from GitHub releases.
#
# This script attempts to download a precompiled exec-port binary for the
# current platform from the GitHub release whose tag matches the erlexec version
# in src/erlexec.app.src. If successful, it extracts and places the binary in the
# priv/ directory. If download fails, the binary isn't available, or
# SKIP_PRECOMPILED is set, this script exits with status 1 to allow the build
# system to compile from source.
#------------------------------------------------------------------------------
# Copyright (c) 2006 Serge Aleynikov. All rights reserved.
#------------------------------------------------------------------------------

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Determine platform
determine_platform() {
  local os arch
  os=$(uname -s | tr '[:upper:]' '[:lower:]')
  arch=$(uname -m | tr '[:upper:]' '[:lower:]')

  # Normalize OS names
  case "$os" in
    linux*)               os="linux" ;;
    darwin)               os="macos" ;;
    msys*|mingw*|cygwin*) os="windows" ;;
  esac

  # Normalize architecture
  case "$arch" in
    x86_64|amd64)  arch="x86_64" ;;
    aarch64|arm64) arch="aarch64" ;;
    x86)           arch="x86" ;;
  esac

  echo "${os}-${arch}"
}

# Get the binary filename for the target
get_binary_filename() {
  local target="$1"
  if [[ "$target" == windows* ]]; then
    echo "exec-port-${target}.exe.gz"
  else
    echo "exec-port-${target}.gz"
  fi
}

# Fetch the release info for an exact tag from the GitHub API
get_github_release() {
  local repo_owner="$1" repo_name="$2" tag="$3"
  local url="https://api.github.com/repos/${repo_owner}/${repo_name}/releases/tags/${tag}"

  curl -fsS "$url" 2>/dev/null || return 1
}

# Print the erlexec version from src/erlexec.app.src
get_erlexec_version() {
  grep -o '{vsn, *"[^"]*"' "${PROJECT_ROOT}/src/erlexec.app.src" | head -1 | cut -d'"' -f2
}

# Extract download URL from release JSON
get_asset_download_url() {
  local json="$1" filename="$2"

  # The GitHub API returns pretty-printed JSON, so "name" and "browser_download_url"
  # are on different lines. A download URL always ends with "/<asset name>", so match
  # the URL line directly.
  echo "$json" | grep -o "\"browser_download_url\": *\"[^\"]*/${filename}\"" | \
    head -1 | \
    sed 's/.*"\(https:[^"]*\)"$/\1/'
}

# Print the absolute path with "." and ".." resolved (no symlink lookup needed for -m).
# Falls back to the given path if realpath is unavailable.
abspath() {
  realpath -m "$1" 2>/dev/null || echo "$1"
}

relpath() {
  realpath -m --relative-to="$2" "$1" 2>/dev/null || echo "$1"
}

# Download and extract the binary
download_binary() {
  local url="$1" target_path=$(abspath "$2")
  local disp_path=$(relpath "$target_path" "$PROJECT_ROOT")

  echo "Downloading from: $url" >&2

  mkdir -p "$(dirname "$target_path")"

  # Download and decompress in one go
  # -L: GitHub release downloads redirect to a CDN URL.
  if curl -fsSL "$url" | gzip -dc > "$target_path.tmp" 2>/dev/null; then
    mv "$target_path.tmp" "$target_path"
    chmod +x "$target_path"
    echo "Downloaded $disp_path" >&2
    return 0
  else
    rm -f "$target_path.tmp"
    echo "Failed to download/extract binary" >&2
    return 1
  fi
}

main() {
  if [[ -n "${SKIP_PRECOMPILED:-}" ]]; then
    echo "SKIP_PRECOMPILED is set, will compile from source" >&2
    return 1
  fi

  # Detect target platform
  local target
  target=$(determine_platform)
  echo "Detected platform: $target" >&2

  # Determine output path - simplified to priv/exec-port (no platform subdirectory)
  # SCRIPT_DIR is c_src/; the Makefile's EXE_OUTPUT is <repo>/priv/exec-port.
  local output_path=$(abspath "${SCRIPT_DIR}/../priv/exec-port")

  [[ "$target" == windows* ]] && output_path="${output_path}.exe"

  # Try to download the precompiled binary of this erlexec version. Pinning to the
  # version keeps the binary's protocol in step with the checked-out src/.
  local repo_owner="saleyn" repo_name="erlexec"
  local version
  version=$(get_erlexec_version)
  if [[ -z "$version" ]]; then
    echo "Cannot determine erlexec version, will compile from source" >&2
    return 1
  fi

  local release_info
  release_info=$(get_github_release "$repo_owner" "$repo_name" "$version") || {
    echo "No release $version available, will compile from source" >&2
    return 1
  }
  echo "Release: $version" >&2

  local binary_name
  binary_name=$(get_binary_filename "$target")

  local download_url
  download_url=$(get_asset_download_url "$release_info" "$binary_name")

  if [ -z "$download_url" ]; then
    echo "Precompiled binary not available for $target, will compile from source" >&2
    return 1
  fi

  download_binary "$download_url" "$output_path" || return 1
}

main "$@"
