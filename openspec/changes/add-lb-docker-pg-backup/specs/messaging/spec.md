# Messaging (delta: PG stale backup)

## ADDED Requirements

### Requirement: Stale-message outbox

Stale or undelivered messages SHALL be archived to the outbox without altering delivery to online recipients.

#### Scenario: What is stale
- **WHEN** a `PRIVMSG`/`NOTICE` targets an offline nick, a channel with no local `member` but remote `Servers[]` `channel.h:49` still forwards, or a `conn_queue` at `CONN_WQ_MAX` overflow would `MARK CLOSING` `connection.c:289`
- **THEN** the emission delivers to every online local member it reached, and the unsent/offline copy is enqueued to the bounded `pg` outbox rather than re-queued to the origin channel; `pg_dropped` counts only the archival loss, never a delivery loss.

#### Scenario: Loop never blocks
- **WHEN** `postgres` is slow, unreachable, or the outbox is full
- **THEN** the `poll()` tick `POLL_TICK_MS 50` remains bounded: enqueue drops oldest + counts, the `DB` thread retries with backoff `link.h:133` `RETRY_BASE`, and no `PRIVMSG` on the loop waits for `PQsendQuery`.

#### Scenario: Retention
- **WHEN** the archive is on
- **THEN** rows carry `ts`, `origin`, `target`, `verb`, `payload` (stored stripped per `conn_text_strip` policy), `stale_reason`, `hops`; a periodic `DELETE WHERE ts < now() - retention_ms` (default `7d`) bounds table growth.
