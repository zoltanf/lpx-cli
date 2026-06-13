#!/bin/sh
# install.sh — one-line installer for lpx.
#
#   curl -sSL https://raw.githubusercontent.com/zoltanf/lpx-cli/main/scripts/install.sh | sh
#
# Downloads the latest (or $LPX_VERSION) release archive for the current
# OS/arch from GitHub, verifies its sha256 against checksums.txt, and installs
# the binary into /usr/local/bin (override with $LPX_INSTALL_DIR). Uses sudo
# only when the install directory is not writable by the current user.
set -eu

REPO="zoltanf/lpx-cli"
INSTALL_DIR="${LPX_INSTALL_DIR:-/usr/local/bin}"

err() {
	printf 'install.sh: %s\n' "$1" >&2
	exit 1
}

need() {
	command -v "$1" >/dev/null 2>&1 || err "required command not found: $1"
}

need uname
need tar
need mktemp
# One of curl/wget is required for downloads.
if command -v curl >/dev/null 2>&1; then
	DL="curl -fsSL"
elif command -v wget >/dev/null 2>&1; then
	DL="wget -qO-"
else
	err "need either curl or wget to download releases"
fi

# Detect OS.
os="$(uname -s)"
case "$os" in
	Darwin) os="darwin" ;;
	Linux) os="linux" ;;
	*) err "unsupported OS: $os (only darwin and linux are released)" ;;
esac

# Detect arch, normalizing the common uname -m spellings.
arch="$(uname -m)"
case "$arch" in
	x86_64 | amd64) arch="amd64" ;;
	arm64 | aarch64) arch="arm64" ;;
	*) err "unsupported architecture: $arch (only amd64 and arm64 are released)" ;;
esac

# Resolve the version: explicit override or the latest GitHub release tag.
if [ "${LPX_VERSION:-}" != "" ]; then
	tag="$LPX_VERSION"
else
	api="https://api.github.com/repos/${REPO}/releases/latest"
	tag="$($DL "$api" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
	[ -n "$tag" ] || err "could not determine latest release tag from $api (set LPX_VERSION to override)"
fi

# GoReleaser names archives without the leading 'v' in the version field.
version="${tag#v}"
archive="lpx_${version}_${os}_${arch}.tar.gz"
base="https://github.com/${REPO}/releases/download/${tag}"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

printf 'Downloading %s (%s)...\n' "$archive" "$tag" >&2
$DL "${base}/${archive}" >"${tmp}/${archive}" || err "download failed: ${base}/${archive}"
$DL "${base}/checksums.txt" >"${tmp}/checksums.txt" || err "could not fetch checksums.txt"

# Verify sha256 with whichever tool exists.
printf 'Verifying checksum...\n' >&2
want="$(grep " ${archive}\$" "${tmp}/checksums.txt" | awk '{print $1}' | head -n1)"
[ -n "$want" ] || err "no checksum entry for ${archive} in checksums.txt"
if command -v sha256sum >/dev/null 2>&1; then
	got="$(sha256sum "${tmp}/${archive}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
	got="$(shasum -a 256 "${tmp}/${archive}" | awk '{print $1}')"
else
	err "need sha256sum or shasum to verify the download"
fi
[ "$want" = "$got" ] || err "checksum mismatch for ${archive}: expected ${want}, got ${got}"

# Extract and install.
tar -xzf "${tmp}/${archive}" -C "$tmp" lpx || err "could not extract lpx from ${archive}"
chmod +x "${tmp}/lpx"

if [ -w "$INSTALL_DIR" ] || { [ ! -e "$INSTALL_DIR" ] && mkdir -p "$INSTALL_DIR" 2>/dev/null; }; then
	mv "${tmp}/lpx" "${INSTALL_DIR}/lpx"
elif command -v sudo >/dev/null 2>&1; then
	printf 'Installing to %s (requires sudo)...\n' "$INSTALL_DIR" >&2
	sudo mkdir -p "$INSTALL_DIR"
	sudo mv "${tmp}/lpx" "${INSTALL_DIR}/lpx"
else
	err "cannot write to ${INSTALL_DIR} and sudo is unavailable; set LPX_INSTALL_DIR to a writable path"
fi

printf 'Installed: ' >&2
"${INSTALL_DIR}/lpx" version
printf 'lpx is now at %s/lpx\n' "$INSTALL_DIR" >&2
