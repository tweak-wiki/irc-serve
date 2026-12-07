#!/bin/sh
# packaging/copr/setup.sh -- build irc-serve .rpms on COPR.
#
# The COPR project itself (tweak-wiki/irc-serve) is created once by a human in
# the web UI -- see the PR body for the exact steps. This script submits each
# release's build from the spec in packaging/rpm/.
# Usage: ./setup.sh  (run from the repository root after tagging vX.Y.Z)
set -eu

command -v copr-cli >/dev/null || { echo "need copr-cli: dnf install copr-cli" >&2; exit 1; }
command -v rpmbuild >/dev/null || { echo "need rpm-build" >&2; exit 1; }
[ -f packaging/rpm/irc-serve.spec ] || { echo "run from the repository root" >&2; exit 1; }

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
cp packaging/rpm/irc-serve.spec packaging/rpm/irc-serve.service \
   packaging/rpm/irc-serve.sysusers packaging/rpm/irc-serve-sysconfig "$TMP/"
cd "$TMP"
spectool -g irc-serve.spec
SRPM="$(rpmbuild -bs irc-serve.spec --define "_srcrpmdir $TMP" --define "_sourcedir $TMP" | sed 's/^Wrote: //')"
copr-cli build tweak-wiki/irc-serve "$SRPM"
