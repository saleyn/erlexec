#!/bin/bash
# Download precompiled exec-port binary from GitHub releases.
#
# This script attempts to download a precompiled exec-port binary for the current
# platform from the latest GitHub release. If successful, it extracts and places
# the binary in the priv/ directory. If download fails or the binary isn't available,
# this script exits with status 1 to allow the build system to compile from source.

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Determine platform
determine_platform() {
  local os arch
  os=$(uname -s | tr '[:upper:]' '[:lower:]')
  arch=$(uname -m | tr '[:upper:]' '[:lower:]')

  # Normalize OS names
  case "$os" in
    linux*)   os="linux" ;;
    darwin)   os="macos" ;;
    msys*|mingw*|cygwin*) os="windows" ;;
  esac

  # Normalize architecture
  case "$arch" in
    x86_64|amd64)     arch="x86_64" ;;
    aarch64|arm64)    arch="aarch64" ;;
    x86)              arch="x86" ;;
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

# Fetch the latest release info from GitHub API
get_github_latest_release() {
  local repo_owner="$1" repo_name="$2"
  local url="https://api.github.com/repos/${repo_owner}/${repo_name}/releases/latest"

  curl -fsS "$url" 2>/dev/null || return 1
}

# Extract download URL from release JSON
get_asset_download_url() {
  local json="$1" filename="$2"

  # Simple JSON parsing - extract browser_download_url for matching asset
  echo "$json" | grep -o "\"name\": \"[^\"]*\", \"[^}]*\"browser_download_url\": \"[^\"]*\"" | \
    grep "\"name\": \"${filename}\"" | \
    sed 's/.*"browser_download_url": "\([^"]*\)".*/\1/' | \
    head -1
}

# Download and extract the binary
download_binary() {
  local url="$1" target_path="$2"

  echo "Downloading from: $url" >&2

  mkdir -p "$(dirname "$target_path")"

  # Download and decompress in one go
  if curl -fsS "$url" | gzip -dc > "$target_path.tmp" 2>/dev/null; then
    mv "$target_path.tmp" "$target_path"
    chmod +x "$target_path"
    echo "Downloaded exec-port to: $target_path" >&2
    return 0
  else
    rm -f "$target_path.tmp"
    echo "Failed to download/extract binary" >&2
    return 1
  fi
}

main() {
  # Detect target platform
  local target
  target=$(determine_platform)
  echo "Detected platform: $target" >&2

  # Determine output path
  local output_path="${SCRIPT_DIR}/priv/${target}/exec-port"
  [[ "$target" == windows* ]] && output_path="${output_path}.exe"

  # Try to download precompiled binary
  local repo_owner="saleyn" repo_name="erlexec"
  local release_info
  release_info=$(get_github_latest_release "$repo_owner" "$repo_name") || {
    echo "Could not fetch release information, will compile from source" >&2
    return 1
  }

  local version
  version=$(echo "$release_info" | grep -o '"tag_name": "[^"]*"' | cut -d'"' -f4 | head -1)
  echo "Latest release: $version" >&2

  local binary_name
  binary_name=$(get_binary_filename "$target")

  local download_url
  download_url=$(get_asset_download_url "$release_info" "$binary_name")

  if [ -z "$download_url" ]; then
    echo "Precompiled binary not available for $target, will compile from source" >&2
    return 1
  fi

  if download_binary "$download_url" "$output_path"; then
    # Try to create a symlink from c_src/exec-port to priv/{platform}/exec-port
    local symlink_path="${SCRIPT_DIR}/exec-port"
    [[ "$target" == windows* ]] && symlink_path="${symlink_path}.exe"

    rm -f "$symlink_path" 2>/dev/null || true
    ln -s "$output_path" "$symlink_path" 2>/dev/null || true

    echo "Successfully downloaded precompiled exec-port" >&2
    return 0
  else
    return 1
  fi
}

main "$@"
