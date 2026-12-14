# Usage (delta: LB + PG backup)

## ADDED Requirements

### Requirement: Proxy flag

Operators SHALL be able to put the node behind an `L4` `LB` that speaks `PROXY protocol`.

#### Scenario: Proxy flag
- **WHEN** `--proxy-protocol` is passed
- **THEN** the node expects a `PROXY v1/v2` header on every inbound `TCP` connection and reports `proxy=on` on the startup line; without the flag the node never looks for one.

### Requirement: PG stale-message backup (opt-in)

Operators SHALL be able to archive stale/undelivered messages to `postgres` without ever blocking the loop, via an opt-in `DSN`.

#### Scenario: Off by default
- **WHEN** no `--pg-dsn` is given or the binary was built `-DWITH_PG=OFF`
- **THEN** no `DB` connection is opened, the loop behaves identically to today, and the startup line says `pg_backup=off`.

#### Scenario: On with bounded outbox
- **WHEN** `--pg-dsn postgresql://...` is given on a `WITH_PG=ON` build
- **THEN** a background outbox thread enqueues stale/undelivered messages via a bounded in-memory queue (`4*CONN_WQ_MAX` derived cap, oldest-dropped counted as `pg_dropped`); the loop never waits for the `DB`, and `pg_backup=on` plus `pg_dropped` observables are reported.

#### Scenario: DSN never leaks
- **WHEN** the node starts with `--pg-dsn`
- **THEN** the startup line redacts credentials (mirrors `secret_source= argv_warn/file/secret=none` style `usage/spec.md` `Secret source reported`) and no `DSN` byte appears on stdout beyond a redacted host.

### Requirement: Docker cgroup writers

Container CPU limits SHALL continue to be honoured by the writer auto limit.

#### Scenario: Compose cpus
- **WHEN** the node runs in a container with `cpus: '2'` or `docker run --cpus 2`
- **THEN** `writers=<limit>` is reported (not host `NPROCESSORS_ONLN`), testable via `docker compose` startup line.
