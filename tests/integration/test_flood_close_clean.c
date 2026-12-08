/* test_flood_close_clean.c -- issue #776: a flooded connection ends with FIN,
 * never RST, and the 417 arrives before it.
 *
 * The mark stops all reads, so a flooder's kilobytes sit unread in the
 * server's receive buffer while the 417 waits behind the PONG backlog. The
 * reaper used to close() with those bytes unread, and a close with unread
 * received data sends RST on Linux -- which discards everything the client
 * had not read yet, including the reason. The fix drains the receive side in
 * server_close_conn() before close(), so the close is a FIN and the whole
 * backlog, 417 included, arrives first.
 *
 * The whole blast goes out as ONE write with no reads until it is out: one
 * syscall lands every byte before the server can read 257 lines (two
 * 128-line ticks minimum) and reap, so thousands of lines are guaranteed
 * unread server-side when the limiter fires -- the RST shape pre-fix. Small
 * lines so the 45 KB fits the receive buffer without blocking the send.
 * BSD stacks may FIN without the drain, so on macOS this pins the property
 * without being able to fail -- required CI is Linux, where a missing drain
 * RSTs and fails loudly. Both legs because both close paths RST: N=0
 * (mark-time flush, same-tick reaper) and N=4 (writer drain, deferred
 * reaper).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness/irc_client.h"
#include "harness/node_fixture.h"
#include "harness/test_util.h"

#define T_IO_MS 15000
/* N=4 close: writer drain plus reaper ticks, the same bound the reap-flush
 * test uses for its deferred close. A hang-guard, not the expected path. */
#define T_CLOSE_MS 120000
#define FLOOD_LINES 3000

static void flood_leg(int port, int writers_n4)
{
    test_client_t flood;
    static const char one[] = "PING :flood\r\n";
    char *big;
    size_t each;
    size_t total;
    size_t off;
    int i;

    tc_init(&flood);
    TF_CHECK_MSG(tc_connect(&flood, port) == 0, "flood connect failed");
    TF_CHECK_MSG(tc_send(&flood, "NICK flooder") == 0, "flood NICK failed");
    TF_CHECK_MSG(tc_send(&flood, "USER flooder 0 * :Flooder") == 0,
                 "flood USER failed");
    TF_CHECK_MSG(tc_expect(&flood, " 001 ", T_IO_MS) == 0,
                 "the flooding client never registered");
    each = strlen(one);
    total = each * (size_t)FLOOD_LINES;
    big = (char *)malloc(total);
    TF_CHECK_MSG(big != NULL, "blast buffer malloc failed");
    for (off = 0, i = 0; i < FLOOD_LINES; i++, off += each) {
        memcpy(big + off, one, each);
    }
    TF_CHECK_MSG(tc_send_raw(&flood, big, total) == 0,
                 "the blast did not go out");
    free(big);
    TF_CHECK_MSG(tc_expect(&flood, " 417 ", T_IO_MS) == 0,
                 "no 417 after %d PINGs with no reads", FLOOD_LINES);
    {
        int rc = tc_expect_eof(&flood, writers_n4 ? T_CLOSE_MS : T_IO_MS);

        /* STRICTLY clean: -3 is RST, which is this test's whole subject --
         * the flood's reason must arrive over a FIN, not die in a reset. */
        TF_CHECK_MSG(rc == 0, "the flood close was not clean (rc=%d): "
                     "the reaper RST with bytes unread", rc);
    }
    tc_close(&flood);
}

static void run_node(const char *writers)
{
    char a0[] = "irc-serve";
    char a1[] = "0";
    char a2[] = "--name";
    char a3[] = "irc.test";
    char a4[] = "--writers";
    char a5[8];
    char *argv[7];
    nf_node_t n;
    int argc = 0;

    (void)snprintf(a5, sizeof a5, "%s", writers);
    argv[argc++] = a0;
    argv[argc++] = a1;
    argv[argc++] = a2;
    argv[argc++] = a3;
    argv[argc++] = a4;
    argv[argc++] = a5;
    argv[argc++] = NULL;
    TF_CHECK_MSG(nf_spawn_binary_argv(&n, argv) == 0,
                 "node with --writers %s did not start", writers);

    flood_leg(n.port, writers[0] != '0');

    TF_CHECK_MSG(nf_stop(&n) == 0, "node did not exit cleanly");
    nf_free(&n);
}

int main(void)
{
    run_node("0");
    run_node("4");

    tf_done("flood_close_clean");
    return 0;
}
