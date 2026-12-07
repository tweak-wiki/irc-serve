#!/bin/sh
# packaging/apt/setup.sh -- publish irc-serve .debs to the project's own APT repo.
#
# Run on the hosting box (needs reprepro + gnupg). The hosting itself -- the
# machine serving https://apt.tweak.wiki -- is a human step, not this script.
# Usage: ./setup.sh /path/to/irc-serve_1.0.1-1_amd64.deb  (repeat per release)
set -eu

DEB="${1:?usage: setup.sh /path/to/irc-serve_<ver>-1_<arch>.deb}"
REPO=/srv/apt/irc-serve
DIST=stable

command -v reprepro >/dev/null || { echo "need reprepro: apt install reprepro" >&2; exit 1; }
mkdir -p "$REPO/conf"
[ -f "$REPO/conf/distributions" ] || cat >"$REPO/conf/distributions" <<EOF
Origin: tweak-wiki
Label: irc-serve
Codename: $DIST
Architectures: amd64 arm64
Components: main
Description: irc-serve releases
SignWith: apt@tweak.wiki
EOF
reprepro -b "$REPO" includedeb "$DIST" "$DEB"
echo "Serve $REPO over HTTPS; users install with:"
echo "  deb [signed-by=/usr/share/keyrings/irc-serve.gpg] https://apt.tweak.wiki stable main"
