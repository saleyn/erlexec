#!/bin/bash
#------------------------------------------------------------------------------
# Download precompiled exec-port binary from GitHub releases.
#
# This script attempts to download a precompiled exec-port binary for the
# current platform from the GitHub release whose tag matches the erlexec version
# in src/erlexec.app.src. If successful, it extracts and places the binary in the
# priv/ directory. The release also publishes SHA256SUMS; the downloaded archive
# must match its entry before it is extracted. If download fails, the checksum is
# missing or does not match, the binary isn't available, or SKIP_PRECOMPILED is
# set, this script exits with status 1 to allow the build system to compile from
# source.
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

# Print the SHA-256 digest of a file (sha256sum on Linux, shasum on macOS)
file_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# Print the digest listed for a file name in a SHA256SUMS file. Lines have the
# form "<digest>  <name>" (or "<digest> *<name>" in binary mode).
expected_sha256() {
  local sums_file="$1" filename="$2"
  awk -v f="$filename" '$2 == f || $2 == "*" f { print $1; exit }' "$sums_file"
}

# Print the absolute path with "." and ".." resolved (no symlink lookup needed for -m).
# Falls back to the given path if realpath is unavailable.
abspath() {
  realpath -m "$1" 2>/dev/null || echo "$1"
}

relpath() {
  realpath -m --relative-to="$2" "$1" 2>/dev/null || echo "$1"
}

# Download the release archive, verify its SHA-256 digest, then extract it
download_binary() {
  local url="$1" target_path=$(abspath "$2") expected="$3"
  local disp_path=$(relpath "$target_path" "$PROJECT_ROOT")
  local archive="$target_path.gz.tmp"

  echo "Downloading from: $url" >&2

  mkdir -p "$(dirname "$target_path")"

  # -L: GitHub release downloads redirect to a CDN URL.
  if ! curl -fsSL -o "$archive" "$url"; then
    rm -f "$archive"
    echo "Failed to download binary" >&2
    return 1
  fi

  local actual
  actual=$(file_sha256 "$archive")
  if [[ "$actual" != "$expected" ]]; then
    rm -f "$archive"
    echo "SHA-256 mismatch for downloaded binary (expected $expected, got $actual)" >&2
    return 1
  fi

  if ! gzip -dc "$archive" > "$target_path.tmp" 2>/dev/null; then
    rm -f "$archive" "$target_path.tmp"
    echo "Failed to extract binary" >&2
    return 1
  fi
  rm -f "$archive"
  mv "$target_path.tmp" "$target_path"
  chmod +x "$target_path"
  echo "Downloaded $disp_path" >&2
  return 0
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

  # Without a checksum entry for this binary, the download is not trusted.
  local sums_url
  sums_url=$(get_asset_download_url "$release_info" "SHA256SUMS")
  if [ -z "$sums_url" ]; then
    echo "Release $version has no SHA256SUMS, will compile from source" >&2
    return 1
  fi

  local sums_file expected
  sums_file=$(mktemp) || return 1
  if ! curl -fsSL -o "$sums_file" "$sums_url"; then
    rm -f "$sums_file"
    echo "Failed to download SHA256SUMS, will compile from source" >&2
    return 1
  fi
  expected=$(expected_sha256 "$sums_file" "$binary_name")
  rm -f "$sums_file"
  if [ -z "$expected" ]; then
    echo "No SHA256SUMS entry for $binary_name, will compile from source" >&2
    return 1
  fi

  download_binary "$download_url" "$output_path" "$expected" || return 1
}

main "$@"
