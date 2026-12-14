# Proposal: First-class LB, Docker, multi-host federation HA, and PG stale-message backup

## Why

Operators deploy behind `nginx`/`caddy`/`haproxy` for a single `VIP:6667` but irc-serve has no `PROXY protocol` support, so every client behind the `LB` appears as the proxy's IP (`c->host` observed addr `server_conns.c:49`). The image is already distroless+TLS but has no `compose` shape, `TCP` health probe, or documented `VIP` vs `FEDERATE` split, so `single-endpoint` is folklore not a testable contract. Stale/undelivered chat is fire-and-forget today; disconnected or offline targets lose messages with no bounded, observable backup. Federation already dials `HOST:PORT` per `--peer` but a naive `VIP` doubles as a peer address, breaking the direct mesh, and long peer downtimes hit the finite retry budget (`gave_up`) so rolling host restarts need operator `reset` to heal. All four are operator-visible gaps, not core rewrites.

## What Changes

- **LB first-class (L4 stream, no shared DB).** Add opt-in `--proxy-protocol` (PROXY v1/v2) parsed at `server_accept_one` before `conn_new`; on success override `c->host` with the real client IP, else close. Document `VIP:6667` via `L4` passthrough (never proxy the `FEDERATE` mesh), with `nginx stream`/`caddy-l4`/`haproxy tcp` examples, `least_conn` + external `irc-health-check.sh` health, passthrough-vs-terminate TLS guidance, and `TPROXY` as the zero-code alternative.
- **Multi-host federation HA (LB-independent mesh).** Harden the existing `FEDERATE` mesh for nodes spread across hosts: `VIP` never used as a peer address (peers dial backends direct), DNS re-resolution on retry for compose/k8s service names, capped exponential backoff that does not permanently `gave_up` when the HA profile is on (or documents the operator reset), `SBURST` replace on re-establish + `dedup`/`nicks` convergence, and `VIP` `least_conn` N-1 availability (one host down keeps `FEDERATE` `437` fail-closed per channel, not whole mesh).
- **Docker first-class, minimized.** Keep distroless multi-stage `Debian bookworm` base (`gcr.io/distroless/cc-debian12` pinned) with `libssl` copied from builder, `USER 65532`, `EXPOSE 6667 6697` `exec` entrypoint. Harden: `HEALTHCHECK` becomes `TCP` dial (not `--help`), add `docker-compose.yml` (lb + 3 federated nodes, `cgroup --cpus` writers auto `node_opts.c:32`) and `docker-compose.override` example, verify `ghcr.io/tweak-wiki/irc-serve` multi-arch `linux/amd64,arm64` + `SBOM` + `provenance` in release workflow, docs truth for `docker run --cpus 2` `writers=<limit>`.
- **PG stale-message backup (bounded outbox, never hot path).** New optional `--pg-dsn` enables an off-loop async outbox thread that archives stale/undelivered messages to `postgres` (history for offline/overflow, not authoritative channel state). Loop never blocks on `DB`: bounded in-memory queue (cap `N*CONN_WQ_MAX` derived), `DROP` + `n_pg_dropped` observable on overflow, `libpq` async `PQsendQuery` off-loop, reconnect with backoff. Federation `2.2` single-writer + `2.4` dedup stay heap-only; the `DB` is a cold copy. Opt-in, off by default, zero required dependency (build `OFF` stays `libc+pthread`).

Out of scope: global nick/channel `DB` (reintroduces global lock), `L7` http proxy, `DB` as source of truth for presence, shared `FEDERATE` `VIP` (mesh must be direct), Prometheus metrics export.

## Capabilities

### New Capabilities
- `distribution/lb-vip` — single exposed endpoint via L4 LB, PROXY protocol, health shape.
- `distribution/docker-compose` — minimized distroless compose shape + healthcheck.
- `distribution/federation-multi-host` — mesh spans hosts, LB-independent, N-1 tolerant.
- `messaging/pg-backup` — bounded async PG outbox for stale messages.

### Modified Capabilities
- `server-core` — `server_accept_one` gains PROXY parse behind flag; connection host may be proxy-supplied.
- `federation` — peer dial is direct (no VIP), DNS re-resolution, backoff/N-1, SBURST on re-establish.
- `usage` — `--proxy-protocol`, `--pg-dsn` flags; `docker` cgroup docs.
- `distribution` — image health + compose + LB + multi-host HA docs are part of the release contract.
