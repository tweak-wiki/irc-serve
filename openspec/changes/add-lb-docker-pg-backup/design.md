# Design: LB + Docker + multi-host HA + PG backup

## Context

`server_conns_describe_peer()` `server_conns.c:49` records `c->host` from `getpeername` at accept; behind a `LB` every client is the `LB` IP, breaking `+b *!*@host`, `352/353` `host-in-names`, and `RPL_WELCOME <nick>!user@host`. `Dockerfile` is already distroless multi-stage with TLS, `EXPOSE 6667 6697`, `USER 65532`, `HEALTHCHECK --help` `Dockerfile:27` — viable but not health-provable by a `TCP` `LB`. Federation `SERVER_DESIGN.md §2.2/2.3/3.4` forbids blocking in the loop and makes the mesh full peer-to-peer; any `DB` that touches the hot `fanout` path breaks the `50ms` tick. Peers already dial `--peer NAME,HOST,PORT` one-direction `usage/spec.md` `one-direction dialing` with `link.h:88` `retry_at_ms/retries/gave_up` + `IRC_FED_RETRY_BUDGET`, but the retry resolves `HOST` once at startup and `gave_up` is terminal until operator reset, so a compose/k8s host that restarts or a rolling deploy with N-1 down never rejoins without a manual step. The `VIP:6667` must be client-only; `FEDERATE` `HOST:PORT` must be backends direct or the mesh loops via the `LB`.

## Goals / Non-Goals

- Goals: (1) single `VIP:6667` via `L4` passthrough with real client host preserved when asked; (2) minimal `distroless` image + `compose` + `TCP` health that an `LB` can actually probe; (3) `FEDERATE` mesh spans hosts, tolerates N-1 down, `LB` and mesh never share an address; (4) bounded `postgres` archival of stale messages never on the hot path.
- Non-goals: `DB` as primary store for channels/nicks/dedup/resume, `L7` proxy, per-connection `DB` read on `PRIVMSG`, shared `VIP` as peer address.

## Decisions

1. **PROXY protocol at accept, not later.** Flag `--proxy-protocol` (off default, fail-closed: no `PROXY` line = close). Parse `v1` `PROXY TCP4 <src> <dst> <sport> <dport>\r\n` and `v2` binary header first bytes after `accept()` before `conn_new`, validate `inet_pton`, override `c->host` (and optionally set `c->proxy_src`). No second `read` after registration; the first data is either the proxy header or a refusal. Existing tests without flag stay byte-identical. Alternative `TPROXY` transparent proxy works with zero code but requires `iptables`/`CAP_NET_ADMIN`; PROXY is `LB`-portable and testable. Rejected `X-Forwarded-For`: IRC not `http`.

2. **Health is TCP, not `--help`.** `HEALTHCHECK CMD ["./irc-serve","--help"]` proves image not corrupt, not that `listen_fd` is readable via `poll_loop_running` `node_main.c:697`. New `HEALTHCHECK CMD` dials `127.0.0.1:6667` with `timeout 3s` (busybox/nc or small static `health` helper built from `server_listen.c` logic); composed services use `healthcheck: test: ["CMD-SHELL","nc -z 127.0.0.1 6667"]` or `pg_isready` style. `LB` `proxy_timeout 600s` accounts for IRC idle.

3. **Docker minimal = keep distroless cc, add sbom+compose.** Base stays `gcr.io/distroless/cc-debian12` pinned to `bookworm` builder `libssl` copy `Dockerfile:14`, not `alpine` (glibc vs musl mismatch for `libssl`). Multi-arch via `docker/buildx` `linux/amd64,arm64` `release.yml:125` + `attest provenance` `release.yml:136`. Add `docker-compose.yml` (lb `nginx:stable-alpine` `stream{}` + `irc-a/b/c` with `build: .` and `--peer` one-direction `usage spec` `one-direction dialing`) and `docker-compose.multi-host.yml` example (each host's compose lists the other hosts' DNS names, not the `VIP`). `cgroup` writers auto already honours `docker run --cpus` `node_opts.c:32`, doc-checked by new `compose` `cpus: '2'` test.

4. **Multi-host mesh HA: direct dial, re-resolve, N-1.** `LB` `VIP` is client `6667` only; peers dial backend `HOST:PORT` direct (compose service name `irc-a:6667` or k8s `irc-serve-0.irc-serve:6667`). On retry `T7` `link.h:88` re-`getaddrinfo` the peer's `HOST` (so a restarted container's new IP is picked up), with capped exponential backoff `IRC_FED_RETRY_BASE_MS` `IRC_FED_RETRY_MAX_MS` `link.h:133` — no address sharing with `VIP`. For true multi-host (not single compose host), document `one-direction` wiring per host and that `gave_up` (retry budget `IRC_FED_RETRY_BUDGET` `link.h:145`) is terminal until operator `fed_link_reset()`/SIGHUP or `HA` profile disables the budget (indefinite backoff max). Re-establish always `SBURST` replace `burst.h:361` + `dedup` ring `dedup.c:178` convergence; a down origin's channels stay `437` fail-closed `channel.h:94` locally-orphaned, still `least_conn` on `VIP` via `LB`. `resume` windows are host-local `resume.h:241` `120s`; a `LB` `reconnect` to a different host will `resume_miss` counted, not shared via `DB`.

5. **PG backup is outbox, not queue-to-DB.** Opt-in `--pg-dsn postgresql://...` spawns one `pg_outbox` thread (separate from writer threads). Loop `fanout_deliver` on undelivered/stale (offline target, overflow `437`/`WRQ` drop, or `chan` no member) `conn_queue` fails -> enqueue bounded in-memory `pg_queue` (cap `4*CONN_WQ_MAX` derived `burst.h:263` pattern) under its own mutex; never `PQexec` on loop. Outbox drains via `libpq` async `PQsendQuery`/`PQconsumeInput`, `COPY` batch, reconnect `T7`-style `BACKOFF BASE= dead-window` `link.h:133`. Overflow = `DROP` + `atomic n_pg_dropped` observable. Schema minimal `messages(id bigserial, ts timestamptz default now(), origin text, target text, payload text, stale_reason text)` + index on `target,ts`. Build stays optional `-DWITH_PG=OFF` default, so `ASan` `CC` image unchanged.

6. **Source of truth stays heap.** `chan_t Servers[] names` `channel.h:49` + `strtab` nicks + `dedup LRU 416KiB` `dedup.c:178` remain in-process. `DB` is cold copy for replay/history `grep`, never consulted by `fanout_resolve` `fanout.h:19`. A `DB`-down node still serves `VIP` reads; backup resumes on reconnect. Multi-host `DB` is per-deployment single logical `postgres` behind the `LB` tier would be the new SPOF — doc says run `postgres` HA separately (RDS/Patroni) if `pg-backup` must survive host loss.

## Risks / Trade-offs

- [PROXY parse blocks accept] -> read with `MSG_PEEK` + `SO_RCVTIMEO 2s`, close on timeout/malform; no `loop` stall (outside `poll()` set, per-accept only).
- [DNS re-resolution churn] -> cache `HOST` per link, re-resolve only on `T7` retry tick, not per `poll`; `getaddrinfo` off-loop with `timeout`.
- [gave_up vs indefinite HA] -> keep finite budget default (3 `link.h:145` protects forgotten `HOST`), `HA` profile disables budget and logs `link_retry_indefinite`; never auto-reset `gave_up` without operator signal (avoid fork bomb on typo `HOST`).
- [PG libpq adds dependency] -> `OFF` by default; `distribution` channel priority keeps `tarball` as fallback `distribution/spec.md` order, `docker` image remains `TLS` only dep.
- [compose drifts] -> `check-compose.py` gate asserts `docker-compose config` renders and `healthcheck` exists; image size regress via `docker images --format`.
- [outbox unbounded] -> cap + evict oldest counted, never `malloc` in loop beyond cap; `3.4` bounded-growth rule `server-core` preserved.
- [real IP spoof without LB] -> flag `OFF` rejects `PROXY` prefix as plain line; flag `ON` refuses non-PROXY first line.
- [VIP used as peer] -> new audit `check-vip-not-peer.sh` fails if `deploy/lb/*.conf` lists a `FEDERATE` `HOST:PORT` equal to `VIP` `HOST:PORT`.

## Migration Plan

1. Land PROXY parse + `--proxy-protocol` with inline deterministic `--writers 0` tests (`test_proxy_protocol` unit `127.0.0.1` fake peers).
2. Land multi-host `FEDERATE` HA (`VIP` != peer, re-resolve on `T7`, `HA` backoff note, `SBURST` on re-establish) + `VIP` `least_conn` `Nminus1` test (`test_fed_multi_host` 3 nodes on distinct `HOST`s, kill one, `VIP` `PING` still serves, rejoin `SBURST` verified).
3. Land `HEALTHCHECK` TCP + `docker-compose.yml` + `docker-compose.multi-host.yml` + `nginx/caddy/haproxy` stream examples `docs/DEPLOY.md` + `distribution` spec delta.
4. Land PG outbox behind `--pg-dsn` with `WITH_PG` `OFF` default, `TSan` green, `pg` `docker` compose profile `db:` + `migrate.sql`, observable `n_pg_dropped`.
5. Docs + release workflow `SBOM` + `health` verification.

## Open Questions

- v2 TLV `ALPN`/`AUTHORITY` needed now or defer until an LB actually sends it? Ship `v1` + `v2` base header, stash `TLV` opaque.
- Health helper: reuse `scripts/irc-health-check.sh` inside image (adds `sh`) or static `C` `nc`? Prefer shell-agnostic `HEALTHCHECK --help` retained for offline, `compose` overrides to `TCP`.
- HA `gave_up` default: keep 3 or raise to `12` with `max 5min` for k8s rolling restart? Keep 3 default, `HA` profile `--peer-retry-indefinite` to disable budget.
