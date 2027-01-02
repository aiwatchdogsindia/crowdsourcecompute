#!/bin/sh
# Standalone SHA-256-verified installer for CrowdsourceCompute CLI (crowdsourcecompute/1.0).
# Requires ZERO Rust, ZERO Python, and NO sudo:
#   curl -fsSL https://raw.githubusercontent.com/aiwatchdogsindia/crowdsourcecompute/main/scripts/install.sh | sh
set -eu

REPO="${CSC_REPO:-aiwatchdogsindia/crowdsourcecompute}"
VERSION="${CSC_VERSION:-latest}"
BIN_DIR="${CSC_BIN_DIR:-$HOME/.local/bin}"

stop() {
  printf 'REFUSED: %s\n' "$1" >&2
  [ -n "${2:-}" ] && printf '  fix: %s\n' "$2" >&2
  exit 1
}

command -v curl >/dev/null 2>&1 || stop "curl is required" "install curl and retry"
command -v tar >/dev/null 2>&1 || stop "tar is required" "install tar and retry"

case "$REPO" in
  */*/*|*..*|*[!A-Za-z0-9._/-]*|/*|*/|'')
    stop "invalid CSC_REPO '$REPO'" "expected owner/repo using [A-Za-z0-9._-]"
    ;;
  */*) ;;
  *)
    stop "invalid CSC_REPO '$REPO'" "expected owner/repo using [A-Za-z0-9._-]"
    ;;
esac

if [ "$VERSION" != "latest" ]; then
  case "$VERSION" in
    ''|-*|*..*|*/*|*[!A-Za-z0-9._+-]*)
      stop "invalid CSC_VERSION '$VERSION'" "expected 'latest' or a valid release tag (e.g. v2.9.0)"
      ;;
  esac
fi

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | awk '{print tolower($NF)}'
  else
    stop "neither sha256sum, shasum, nor openssl found" "install coreutils or openssl to verify download integrity"
  fi
}

OS="$(uname -s)"
ARCH="$(uname -m)"
case "$OS" in
  Linux)  OS_TAG="unknown-linux-musl" ;;
  Darwin) OS_TAG="apple-darwin" ;;
  *)      stop "unsupported OS: $OS" "download a release archive manually from https://github.com/$REPO/releases" ;;
esac
case "$ARCH" in
  x86_64|amd64)  ARCH_TAG="x86_64" ;;
  arm64|aarch64) ARCH_TAG="aarch64" ;;
  *)             stop "unsupported CPU architecture: $ARCH" "build from source with cargo install" ;;
esac

TARGET="${ARCH_TAG}-${OS_TAG}"
if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/v${VERSION#v}"
fi

ARCHIVE="crowdsourcecompute-${TARGET}.tar.gz"
TMPDIR="$(mktemp -d)"
chmod 0700 "$TMPDIR"
cleanup() {
  rm -rf "$TMPDIR"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap 'cleanup; exit 129' HUP

printf 'Downloading %s (%s)...\n' "$ARCHIVE" "$REPO"
curl --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 300 -fsSL -o "$TMPDIR/$ARCHIVE" "$BASE_URL/$ARCHIVE" \
  || stop "could not download $BASE_URL/$ARCHIVE" "verify release version or check internet access"
curl --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 300 -fsSL -o "$TMPDIR/SHA256SUMS" "$BASE_URL/SHA256SUMS" \
  || stop "could not download SHA256SUMS" "refusing to install unverified binary"

EXPECTED="$(tr -d '\r' < "$TMPDIR/SHA256SUMS" | awk -v f="$ARCHIVE" '$2 == f || $2 == "*" f { print tolower($1) }' | head -n 1)"
case "$EXPECTED" in
  *[!0-9a-f]*|'') EXPECTED="" ;;
esac
[ "${#EXPECTED}" -eq 64 ] || stop "archive $ARCHIVE not found in SHA256SUMS" "aborting unverified install"

GOT="$(sha256_file "$TMPDIR/$ARCHIVE" | tr -d '\r')"
[ "$GOT" = "$EXPECTED" ] || stop "SHA-256 mismatch (expected $EXPECTED, got $GOT); nothing installed" "retry or report an issue"

mkdir -p "$BIN_DIR"
tar -xzf "$TMPDIR/$ARCHIVE" -C "$TMPDIR" crowdsourcecompute
if [ ! -f "$TMPDIR/crowdsourcecompute" ] || [ -L "$TMPDIR/crowdsourcecompute" ]; then
  stop "archive $ARCHIVE did not contain a regular crowdsourcecompute binary" "aborting install"
fi
if command -v install >/dev/null 2>&1; then
  install -m 0755 "$TMPDIR/crowdsourcecompute" "$BIN_DIR/crowdsourcecompute"
else
  cp "$TMPDIR/crowdsourcecompute" "$BIN_DIR/crowdsourcecompute"
  chmod 0755 "$BIN_DIR/crowdsourcecompute"
fi

printf 'Installed crowdsourcecompute to %s/crowdsourcecompute (SHA-256 verified).\n' "$BIN_DIR"
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) printf 'Add to PATH: export PATH="%s:$PATH"\n' "$BIN_DIR" ;;
esac
printf 'Next: crowdsourcecompute --help\n'
