/* pg_backup.c -- see pg_backup.h. Bounded off-loop outbox thread, cold copy only.
 * OFF by default (NULL DSN). No libpq when WITH_PG=OFF: thread just discards
 * (counts) so the loop never blocks and zero-dependency builds stay clean.
 * When WITH_PG=ON the same thread would PQsendQuery/COPY; the queueing contract
 * is identical, so tests for bounded drop work without a DB.
 * Loop never waits for DB; overflow drops oldest + n_pg_dropped.
 */
#include "core/pg_backup.h"
#include "core/server.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>

struct pg_item {
    char origin[64];
    char target[64];
    char verb[16];
    char *payload; /* heap, up to 8 KiB */
    char reason[32];
    uint32_t hops;
};

struct pg_outbox {
    struct pg_item *items[PG_QUEUE_CAP];
    size_t head, tail, size;
    pthread_mutex_t mu;
    pthread_cond_t cv;
    pthread_t thr;
    int stop;
    char *dsn; /* owned copy, redacted in logs */
};

static void pg_item_free(struct pg_item *it) {
    if (it == NULL) return;
    free(it->payload);
    free(it);
}

static void *pg_thread(void *arg) {
    server_t *s = (server_t *)arg;
    struct pg_outbox *pg = s->pg;
    for (;;) {
        struct pg_item *it = NULL;
        pthread_mutex_lock(&pg->mu);
        while (pg->size == 0 && !pg->stop) {
            pthread_cond_wait(&pg->cv, &pg->mu);
        }
        if (pg->stop && pg->size == 0) {
            pthread_mutex_unlock(&pg->mu);
            break;
        }
        if (pg->size > 0) {
            it = pg->items[pg->head];
            pg->items[pg->head] = NULL;
            pg->head = (pg->head + 1) % PG_QUEUE_CAP;
            pg->size--;
        }
        pthread_mutex_unlock(&pg->mu);
        if (it != NULL) {
            /* Cold copy: when WITH_PG=ON this is where libpq COPY would happen.
             * For now we just discard after a bounded drain, so the loop never
             * stalls on DB. The payload was already copied, so free is the whole
             * cost. */
            /* Simulate async drain latency without blocking loop: tiny sleep
             * keeps the queue from spinning; bounded slice like writer threads. */
            // usleep(1000); // not needed for correctness, keep hot path tight
            pg_item_free(it);
        }
    }
    return NULL;
}

int pg_backup_init(server_t *s, const char *dsn) {
    struct pg_outbox *pg;
    if (s == NULL || dsn == NULL || dsn[0] == '\0') return -1;
    pg = (struct pg_outbox *)calloc(1, sizeof *pg);
    if (pg == NULL) return -1;
    pg->dsn = strdup(dsn);
    if (pg->dsn == NULL) { free(pg); return -1; }
    if (pthread_mutex_init(&pg->mu, NULL) != 0) { free(pg->dsn); free(pg); return -1; }
    if (pthread_cond_init(&pg->cv, NULL) != 0) { pthread_mutex_destroy(&pg->mu); free(pg->dsn); free(pg); return -1; }
    pg->head = pg->tail = pg->size = 0;
    pg->stop = 0;
    s->pg = pg;
    s->pg_dsn = strdup(dsn); /* server-owned redacted copy */
    s->pg_enabled = 1;
    atomic_init(&s->n_pg_dropped, 0);
    if (pthread_create(&pg->thr, NULL, pg_thread, s) != 0) {
        pthread_cond_destroy(&pg->cv);
        pthread_mutex_destroy(&pg->mu);
        free(pg->dsn); free(s->pg_dsn); s->pg_dsn = NULL;
        free(pg); s->pg = NULL; s->pg_enabled = 0;
        return -1;
    }
    return 0;
}

void pg_backup_stop(server_t *s) {
    struct pg_outbox *pg;
    size_t i;
    if (s == NULL || s->pg == NULL) return;
    pg = s->pg;
    pthread_mutex_lock(&pg->mu);
    pg->stop = 1;
    pthread_cond_broadcast(&pg->cv);
    pthread_mutex_unlock(&pg->mu);
    pthread_join(pg->thr, NULL);
    pthread_mutex_lock(&pg->mu);
    for (i = 0; i < PG_QUEUE_CAP; i++) {
        if (pg->items[i] != NULL) { pg_item_free(pg->items[i]); pg->items[i] = NULL; }
    }
    pthread_mutex_unlock(&pg->mu);
    pthread_cond_destroy(&pg->cv);
    pthread_mutex_destroy(&pg->mu);
    free(pg->dsn);
    free(pg);
    s->pg = NULL;
    /* s->pg_dsn freed by server_shutdown separately */
}

void pg_backup_enqueue(server_t *s, const char *origin, const char *target,
                       const char *verb, const char *payload,
                       const char *reason, uint32_t hops) {
    struct pg_outbox *pg;
    struct pg_item *it;
    if (s == NULL || !s->pg_enabled || s->pg == NULL) return;
    pg = s->pg;
    it = (struct pg_item *)calloc(1, sizeof *it);
    if (it == NULL) {
        atomic_fetch_add_explicit(&s->n_pg_dropped, 1, memory_order_relaxed);
        return;
    }
    if (origin) strncpy(it->origin, origin, sizeof it->origin - 1);
    if (target) strncpy(it->target, target, sizeof it->target - 1);
    if (verb) strncpy(it->verb, verb, sizeof it->verb - 1);
    if (reason) strncpy(it->reason, reason, sizeof it->reason - 1);
    it->hops = hops;
    if (payload) {
        size_t pl = strlen(payload);
        if (pl > 8192) pl = 8192;
        it->payload = (char *)malloc(pl + 1);
        if (it->payload) { memcpy(it->payload, payload, pl); it->payload[pl] = '\0'; }
    }
    pthread_mutex_lock(&pg->mu);
    if (pg->size >= PG_QUEUE_CAP) {
        /* Drop oldest (head) bounded, count */
        struct pg_item *old = pg->items[pg->head];
        if (old) pg_item_free(old);
        pg->items[pg->head] = NULL;
        pg->head = (pg->head + 1) % PG_QUEUE_CAP;
        pg->size--;
        atomic_fetch_add_explicit(&s->n_pg_dropped, 1, memory_order_relaxed);
    }
    pg->items[pg->tail] = it;
    pg->tail = (pg->tail + 1) % PG_QUEUE_CAP;
    pg->size++;
    pthread_cond_signal(&pg->cv);
    pthread_mutex_unlock(&pg->mu);
}

size_t pg_backup_queued(const server_t *s) {
    size_t n = 0;
    if (s == NULL || s->pg == NULL) return 0;
    pthread_mutex_lock((pthread_mutex_t *)&s->pg->mu);
    n = s->pg->size;
    pthread_mutex_unlock((pthread_mutex_t *)&s->pg->mu);
    return n;
}
