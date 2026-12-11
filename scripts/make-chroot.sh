#!/usr/bin/env bash
# Create the sbuild chroot tarball of one suite: trixie | unstable | resolute. Used by the weekly preflight and by the workers.
set -eu
suite="$1"
root="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$HOME/.cache/sbuild"
out="$HOME/.cache/sbuild/$suite-amd64.tar.zst"
case "$suite" in
  trixie|unstable)
    mmdebstrap --variant=buildd --arch=amd64 --skip=output/dev --include=ca-certificates "$suite" "$out" http://deb.debian.org/debian ;;
  resolute)
    # the unshared user cannot read inside a private home directory: hand it a world-readable copy of the vendored Ubuntu keyring
    key="$(mktemp -d)"; chmod 755 "$key"; trap 'rm -rf "$key"' EXIT
    install -m 644 "$root/policy-resolute/ubuntu-archive-keyring.gpg" "$key/ubuntu.gpg"
    mmdebstrap --variant=buildd --arch=amd64 --skip=output/dev --include=ca-certificates --components=main,universe --keyring="$key/ubuntu.gpg" \
      resolute "$out" \
      "deb http://archive.ubuntu.com/ubuntu resolute main universe" \
      "deb http://archive.ubuntu.com/ubuntu resolute-updates main universe" \
      "deb http://security.ubuntu.com/ubuntu resolute-security main universe" ;;
  *) echo "unknown suite '$suite'" >&2; exit 2 ;;
esac
