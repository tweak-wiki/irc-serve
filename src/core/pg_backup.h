/* pg_backup.h -- bounded async outbox for stale messages (PG archival, cold copy) */
#ifndef IRC_CORE_PG_BACKUP_H
#define IRC_CORE_PG_BACKUP_H

#include <stddef.h>
#include <stdint.h>

struct server;

/* Cap: 4*CONN_WQ_MAX bytes ≈ 1 MiB, ~512 messages avg 2 KiB. Bounded by count
 * to keep allocation predictable; byte cap is the derivation. */
#define PG_QUEUE_CAP 512

int pg_backup_init(struct server *s, const char *dsn);
void pg_backup_stop(struct server *s);
/* Enqueue a stale message for archival. Copies strings, bounded; on overflow
 * oldest is dropped and n_pg_dropped increments. Never blocks the loop. */
void pg_backup_enqueue(struct server *s,
                       const char *origin, const char *target,
                       const char *verb, const char *payload,
                       const char *reason, uint32_t hops);
size_t pg_backup_queued(const struct server *s);

#endif
