# PG stale-message backup (cold copy)

Off by default (no `--pg-dsn` → `pg=off`, zero required dep). When set (`--pg-dsn postgresql://user:pass@host:5432/db`) a bounded off-loop thread archives stale/undelivered messages.

## What is stale

- `PRIVMSG`/`NOTICE` to an offline nick, a `WQ` overflow `CONN_WQ_MAX` that marks `CLOSING`, or a `437` orphan (origin down, locally-orphaned channel). The emission still delivers to every online local member it reached; the unsent/offline copy is enqueued, not re-queued to the origin.

## How it never blocks the loop

- Bounded in-memory queue `PG_QUEUE_CAP 512` (~1 MiB derived `4*CONN_WQ_MAX` `burst.h:263`). `loop` → `pg_backup_enqueue()` copies (`strncpy` origin/target/verb/reason, `payload` ≤8 KiB, `hops`) under `pg->mu`; overflow drops oldest and counts `n_pg_dropped` (`atomic`).
- One `pg` thread drains via `pthread_cond_wait` → `COPY` batch (when `WITH_PG=ON` `PQsendQuery`); `OFF` discards. Loop never waits for `DB`; `DB` down keeps `VIP` serving.

## Schema

`deploy/pg/migrate.sql` `messages(id bigserial, ts timestamptz, origin, target, verb, payload, stale_reason, hops)` + `(target,ts)` index. Retention `7d` `DELETE` sweep (example in file).

## Observability

- Startup: `proxy=on/off pg=on/off pg_host=<redacted>` (DSN redacted: `user:pass@host` → `host` only, `secret_source` style), `pg_backup` `on` only when `WITH_PG=ON` build and `DSN` set.
- `loop_stats` `pg_dropped` (atomic) and `pg_backup_queued()`; `pg_dropped` is `DROP` count, not delivery loss.
- `DB` is cold copy: `chan_t Servers[] names channel.h:49` + `dedup LRU 416KiB` never consult `DB`.

## Zero-dependency

Build `OFF` (`-DWITH_PG=OFF` default) has no `libpq` link, no `PQ` call, no `DB` thread if `DSN` absent. `ON` adds `libpq` link, same queue contract.

## Config

```sh
./build/src/irc-serve 6667 --pg-dsn "postgresql://user:pass@db:5432/irc?sslmode=require"
# compose profile
#   db: postgres:16-alpine healthcheck pg_isready
#   irc-a: --pg-dsn postgresql://irc:irc@db:5432/irc
```
