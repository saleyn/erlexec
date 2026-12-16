# Precompiled Binaries

## Overview

Erlexec ships with precompiled `exec-port` binaries for popular platforms. This eliminates the need to compile from source for supported platforms, speeding up installation and reducing build dependencies.

## Supported Platforms

Precompiled binaries are available for:

- **Linux x86_64**: `linux-x86_64`
- **Linux ARM64**: `linux-aarch64`
- **macOS x86_64**: `macos-x86_64`
- **macOS ARM64** (Apple Silicon): `macos-aarch64`
- **Windows x86_64**: `windows-x86_64`

Both Linux targets build in an Ubuntu 20.04 container and link libstdc++
statically. The minimum glibc version is `precompiled_min_glibc` in
`src/erlexec.app.src`. The binaries need that version or newer, which covers
Ubuntu 20.04 and later, Debian 11 and later, and RHEL 9 and later. They also
run on newer glibc versions, because glibc preserves older versions of the
symbols they use. On systems with an older glibc (such as RHEL 8) or a
different libc, the build compiles from source automatically. `REBUILD_ERLEXEC=1`
forces a source build on any system.

## Automatic Download

When you compile erlexec, the build system automatically attempts to download the precompiled binary for your platform:

1. During the build process, the `download-precompiled.sh` script runs
2. It detects your platform (OS + architecture)
3. On Linux, the build checks the local glibc. If it is older than `precompiled_min_glibc`, or the system has no glibc (such as musl), it skips the download and compiles from source
4. If a binary is available in the GitHub release matching the erlexec version, it downloads and extracts it
5. If the download fails or no binary is available, the build proceeds to compile from source

This means in the common case, users get a fast binary download instead of waiting for compilation.

### How It Works

The download process:

1. Fetches the GitHub release information for the erlexec version in `src/erlexec.app.src`
2. Looks for the binary matching your platform (e.g., `exec-port-linux-x86_64.gz`)
3. Downloads the gzipped binary and the release's `SHA256SUMS` file
4. Checks the binary's SHA-256 digest against its `SHA256SUMS` entry
5. Decompresses the binary and places it at `priv/exec-port`

If any step fails (no network, binary not available, no `SHA256SUMS` entry, digest mismatch, etc.), compilation from source is used automatically.

## Manual Download

To manually download a precompiled binary:

```bash
cd erlexec/c_src
bash download-precompiled.sh
```

This script:
- Detects your platform automatically
- Downloads the binary to `priv/{platform}/exec-port`
- Makes it executable
- Exits with status 0 on success, 1 on failure

You can then use `make` to build the Erlang components without needing to compile `exec-port`.

## Building from Source

To skip the precompiled download and always compile from source:

```bash
cd erlexec/c_src
make clean
make  # This will skip download-precompiled.sh and build directly
```

Or set the `SKIP_PRECOMPILED` environment variable:

```bash
SKIP_PRECOMPILED=1 rebar3 compile
```

## Verifying Downloaded Binaries

After downloading, you can verify the binary was successfully obtained:

```bash
ls -la priv/exec-port
```

The binary should be executable. The download script has already checked it against the release's `SHA256SUMS` file, so a digest mismatch never leaves a binary behind. To check it again by hand:

```bash
curl -fsSLO https://github.com/saleyn/erlexec/releases/download/<version>/SHA256SUMS
curl -fsSLO https://github.com/saleyn/erlexec/releases/download/<version>/exec-port-linux-x86_64.gz
sha256sum -c --ignore-missing SHA256SUMS
```

## For Dependency Users

When using erlexec as a dependency in another project, the same automatic download mechanism applies. During `rebar3 get-deps` and `rebar3 compile`, your platform's precompiled binary (if available) will be automatically downloaded.

## Fallback to Source Compilation

If your platform is not in the list of supported platforms, or if network access is unavailable during the build, erlexec automatically falls back to compiling from source. This requires:

- A C++ compiler (GCC, Clang, etc.)
- Standard build tools (make)
- Erlang development headers

## Contributing New Platform Support

To add support for a new platform:

1. Create a new matrix entry in `.github/workflows/build-exec-port.yaml` specifying:
   - The target platform name (e.g., `freebsd-amd64`)
   - The runner to use (GitHub-hosted or self-hosted)
   - The compiler toolchain
2. The workflow will build the binary on each release
3. Update the list of supported platforms above
4. The `download-precompiled.sh` script will automatically work with the new platform

## Security Considerations

Precompiled binaries are:

- Built from the exact source code at each release tag
- Downloaded over HTTPS only
- Published with a `SHA256SUMS` file, and the download script refuses any archive whose SHA-256 digest does not match it
- Extracted to a temporary location before use

The download script uses only standard Unix utilities (`curl`, `gzip`, and `sha256sum` or `shasum`).

## Troubleshooting

### "Could not fetch release information"

This message means the GitHub API fetch failed. Possible causes:

- No internet connectivity
- GitHub API rate limiting (use a GitHub token: `export GITHUB_TOKEN=...`)
- GitHub is temporarily unavailable

The build will automatically fall back to source compilation.

### "Precompiled binary not available for {platform}"

Your platform is not currently supported with precompiled binaries. The build will compile from source instead. If you'd like to add support for your platform, see "Contributing New Platform Support" above.

### "Failed to download/extract binary"

The binary was found but failed to download or decompress. Possible causes:

- Network interruption (try again)
- Disk space issue
- Permissions problem in the priv directory

Delete the partial file and try building again:

```bash
rm -f c_src/priv/*/exec-port* c_src/exec-port*
rebar3 compile  # Will retry download or compile from source
```

## Benchmarks

For reference, typical build times:

- **Precompiled download**: 2-5 seconds
- **Source compilation** (Linux x86_64, GCC 14): 15-30 seconds
- **Source compilation** (Windows, MinGW): 30-60 seconds

Times vary based on network speed, CPU, and I/O subsystem.
