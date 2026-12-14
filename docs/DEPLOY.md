# Deploying irc-serve

Live servers run on the CachyOS box (`cachyos-x8664`, Tailscale `100.118.147.36`)
as systemd services, deployed by the `Deploy stable + staging` workflow
(`.github/workflows/deploy.yml`) on the dedicated `tweak-deploy` runners
(`tweak-deploy-1..4`). CI builds run on the separate `tweak-ci` pool; the two
never share a runner.
## Slots

| Slot | Port | Service | Binary |
|---|---|---|---|
| Stable | 6667 | `irc-serve-stable.service` | `/opt/irc-serve/irc-serve-stable` |
| Staging (fed-a) | 6668 | `irc-serve-fed-a.service` | `/opt/irc-serve/irc-serve-fed-a` |
| Staging (fed-b) | 6669 | `irc-serve-fed-b.service` | `/opt/irc-serve/irc-serve-fed-b` |

All units are `Type=simple`, `Restart=on-failure`, enabled at boot. The unit
files are HAND-MANAGED on the box (reference copies in
`packaging/systemd/`); CI ships only the binary and runs `enable --now` /
`restart` (#532). Logs go to the journal:
`journalctl -u irc-serve-stable -n 50`. The old `irc-serve-staging.service`
is retired (`ExecStart=/bin/true` on the box); the `staging` workflow
target fails and points at `fed-staging`.

## Single VIP via L4 load balancer (first-class)

Clients see one `VIP:6667` (e.g. `irc.example.com:6667`) via **L4 stream** `nginx stream{}` / `haproxy mode tcp` / `caddy-l4` from `deploy/lb/` — never `http` `reverse_proxy`. `FEDERATE` peers dial backends direct (`irc-a:6667`, `host-b:6667`, or k8s `irc-serve-0.irc-serve:6667`), never the `VIP`. Listing `VIP:6667` as a `--peer` is a mesh loop and is refused by `scripts/check-vip-not-peer.sh`. See `deploy/lb/README.md` for topology, `least_conn` `proxy_timeout 600s` (IRC idle >300s), TLS passthrough vs terminate, and `TPROXY` zero-code alternative.

Once `LB` `VIP:6667` fronts `irc-a/b/c` on `6667`, start nodes with `--proxy-protocol` if the `LB` is configured to send it (`nginx proxy_protocol on`, `haproxy send-proxy/send-proxy-v2`, `caddy proxy_protocol "v1"`); otherwise keep it off (default fail-closed when off: a `PROXY` prefix is a plain line). Host `+b` bans, `352 WHO`/`353 NAMES` `host-in-names`, and `001` `nick!user@host` then show the real client IP, not the `LB`'s. Without `LB`, keep `--proxy-protocol` off. Compose examples: `docker-compose.yml` (single-host `lb + irc-a/b/c`) and `docker-compose.multi-host.yml` (per-host listing other hosts' DNS, re-resolved on `T7` retry `link.h:88` so a restarted container's new IP heals).
## Procedure

0. **Install the unit files once, by hand.** Copy the reference units from
   `packaging/systemd/` to `/etc/systemd/system/` (adjust ports/names
   first), then `systemctl daemon-reload` and
   `systemctl enable --now irc-serve-stable irc-serve-fed-a irc-serve-fed-b`.
   CI never writes unit files, so this is the only write path.

1. **Deploy to staging.** Actions → `Deploy stable + staging` → Run workflow →
   `target: fed-staging`. Test against ports 6668/6669 until happy.
2. **Promote.** Same workflow, `target: promote`. It verifies staging is up,
   installs the binary as `irc-serve-stable`, and restarts the stable service.
   `promote` (and direct `stable` deploys) target the `stable` environment,
   which requires the owner's approval before the job runs — set this up in
   repo Settings → Environments → `stable` → Required reviewers.
3. **Never deploy to stable directly** except to roll back. The promote path is
   the tested one.

## Why this shape (security)

The `tweak-deploy` runners execute `workflow_dispatch` steps. Anyone who can
trigger that workflow — or who compromises those credentials — gets arbitrary
command execution as the runner user (`powerpc`). The design question is what
that buys them.

**The runner user can run exactly five commands as root**, via
`/etc/sudoers.d/irc-serve-deploy` (installed once, by hand, on the box).
CI never writes unit files, so the `tee` rule is gone, and with it the
`daemon-reload` nothing else needs (#532):

```
powerpc ALL=(root) NOPASSWD: /usr/bin/install -d *, /usr/bin/install -m *, /usr/bin/systemctl enable --now irc-serve-*, /usr/bin/systemctl restart irc-serve-*, /usr/bin/journalctl -u irc-serve-* *
```

Everything else still requires a password. Consequences:

- A compromised workflow can restart the IRC services — annoying, but not a
  root shell, not other users' files, not package installs, not a pivot. It
  can no longer rewrite what root executes: the unit files are root-owned
  and writable only by hand on the box.
- The binary and unit files are **root-owned**: the runner user cannot silently
  swap the binary without going through a sudo call that lands in the auth log.
- The alternative considered — user-level units with no sudo — is *worse*:
  the runner user would own the binary, the units, and the linger state, so a
  workflow compromise could rewrite the "IRC server" into anything with no
  privilege boundary crossed and nothing logged.

**Closed limit (was: `tee` could write any unit content):** the `stable`
environment approval gate still stands (a human reviews before promote
touches stable) and `workflow_dispatch` still requires write access, but
neither is load-bearing for this anymore — there is no CI path that writes a
unit file.

**Reproducing this on a fresh box:** create the `powerpc` user, register four
runners with the `tweak-deploy` label (see `scripts/setup-self-hosted-runner.sh`
for the pattern, with a different label), install the narrowed sudoers file
above, `chmod 440` it, verify with `visudo -c`, copy the reference units from
`packaging/systemd/` to `/etc/systemd/system/`, `systemctl daemon-reload`,
and create the `stable` environment with yourself as required reviewer.
