# LB VIP:6667 for irc-serve

Single `VIP:6667` via **L4 stream** (never `http` `reverse_proxy`). Backends are the federation mesh.

## Topology

```
clients --TCP 6667--> LB VIP:6667 (stream) --TCP least_conn--> [irc-a:6667 irc-b:6667 irc-c:6667]
                      FEDERATE mesh: a<->b, b<->c, a<->c  direct HOST:PORT (compose service name or host IP), never VIP
```

- `VIP` is client `6667` only. `FEDERATE` `HOST:PORT` (e.g. `irc-a:6667`) is the backend `HOST:PORT`. Listing `VIP:6667` as a `--peer` is a mesh loop and is refused by `scripts/check-vip-not-peer.sh`.
- `LB` uses `L4` passthrough (`nginx stream{}`, `haproxy mode tcp`, `caddy-l4` proxy). `431` `437` fail-closed per channel when origin host is down (not whole mesh).
- `VIP` `least_conn` `proxy_timeout 600s` covers IRC idle (>300s keepalive).
- One-direction `--peer` per pair (`usage/spec.md` one-direction dialing): `irc-a` lists `irc-b,c` **or** the other hosts list `irc-a`, not both.

## PROXY protocol

- Off default (plain). When on (`irc-serve --proxy-protocol`), every inbound `TCP` must start with `PROXY v1/v2` (`nginx proxy_protocol on;`, `haproxy send-proxy`, `caddy proxy_protocol "v1"`). `c->host` becomes the real client IP (`inet_ntop`); `UNKNOWN` keeps `getpeername`. Fail-closed: missing/malform/timeout `2s` closes before registration (`proxy_rejected`).
- `TPROXY` transparent (`iptables -t mangle` + `proxy_bind transparent`) works with zero code but needs `CAP_NET_ADMIN`; `PROXY` is `LB`-portable and testable.

## TLS

- Passthrough: `LB` forwards `6697` `tcp` to backends `6697` (no http). Backends enforce `--tls-require` at `accept` before registration.
- Terminate at `LB`: plain to backends, breaks `--tls-require` `TLS_REQUIRED` at `accept`; use plain backends only.

## Health

- `LB` health is `TCP` `PING` expect `001` (`haproxy tcp-check send PING`), or external `scripts/irc-health-check.sh 127.0.0.1 6667` for `nginx` OSS `stream` (no built-in `health_check`). The distroless `HEALTHCHECK` is `TCP` dial, not `--help`.

## Multi-host

- Single compose host: `docker-compose.yml` `lb + irc-a/b/c` with `depends_on`. `peer_host` `irc-a:6667` is Docker DNS, re-resolved on `T7` retry `link.h:88` so a restarted container's new IP heals without node restart.
- Multi-host: per-host `docker-compose.multi-host.yml` lists the *other* hosts' DNS/IPs, not `VIP`. `gave_up` budget `3` default is terminal until `fed_link_reset()`/restart; `HA` profile may run indefinite capped `IRC_FED_RETRY_BASE_MS/MAX_MS` `link.h:133` backoff (off default).

## Check

```sh
./scripts/check-vip-not-peer.sh 6667 deploy/lb/*.conf # fails if any peer == VIP:6667
```

See `docs/DEPLOY.md` single-VIP section and `docs/DOCKER.md` compose quickstart.
