/* node_main.c -- the node binary: bring the listener up and drive the loop.
 *
 * Phase 2 is the first phase in which this executable does something real.
 * Before it opened a socket, accepted one connection, printed the peer address
 * and closed it immediately; that is gone. The loop in core/poll_loop.c now
 * owns the node's lifetime: it accepts, frames, parses, drains write queues and
 * reaps.
 *
 * ---------------------------------------------------------------------------
 * THE PORT IS AN ARGUMENT, AND 0 IS MEANINGFUL
 * ---------------------------------------------------------------------------
 *   irc-serve [port]
 *
 * The port used to be the literal 6667 compiled into main(). It is an argument
 * now, and `port 0` is explicitly supported: the kernel picks an unused
 * ephemeral port, and this executable reports which one via server_port() so a
 * caller can connect to it. That is what lets the integration tests run in
 * parallel without a port table and without a retry loop.
 *
 * ---------------------------------------------------------------------------
 * AND NOW THE OPTIONS, WHICH MUST NOT BREAK THAT
 * ---------------------------------------------------------------------------
 *   --name NAME            --secret S            --peer NAME,HOST,PORT
 *   --sasl-store PATH      --account-store PATH
 *
 * `irc-serve 6667` behaves EXACTLY as it did before this phase: same default
 * name, same default port, same default (empty) secret, same stdout. The bare
 * port argument is still accepted, in any position, and it is still the only
 * positional argument -- a second one is an error rather than an ignored word,
 * because silently dropping a second port would be a node listening somewhere
 * other than the operator asked for.
 *
 * ONE QUALIFICATION on "behaves exactly as it did", and it is about the empty
 * secret rather than about the command line: the default secret is still "", but
 * it now means this node ACCEPTS NO INBOUND PEER rather than this node's peers
 * are unauthenticated. A node with no --secret serves clients exactly as before
 * and refuses every inbound FEDERATE. The startup line is unchanged in shape
 * (`secret=none`), --help says what `none` means, and
 * NODE_DEFAULT_SECRET below carries the argument.
 *
 * ---------------------------------------------------------------------------
 * PEER ADDRESSES ARE RESOLVED HERE, IN main(), BEFORE THE LOOP
 * ---------------------------------------------------------------------------
 * 3.4: "Any getaddrinfo in the loop stalls every client on the node", and
 * core/server.h is explicit that server_dial() must take a struct sockaddr so
 * that no resolution helper can be added next to it later. So the only
 * getaddrinfo in this tree is resolve_peer() below, it is called from main()
 * before the loop is armed, and the address it produces is handed to
 * fed_link_configure() as a struct sockaddr. The resolution is a STEP here
 * rather than something a loop could do, and that is the whole reason the
 * --peer argument is NAME,HOST,PORT rather than something this file is
 * tempted to re-resolve later.
 *
 * The first result is taken and the rest are freed: a peer address is a
 * configured address, and a host with several A records is a configuration
 * question (which one? round-robin?) rather than something to answer silently
 * by taking the first. The alternative -- collecting them all -- is Phase 9's
 * peer-discovery problem, and doing half of it here would be worse than not
 * doing it.
 *
 * ---------------------------------------------------------------------------
 * [observable] OUTPUT IS PART OF THE CONTRACT
 * ---------------------------------------------------------------------------
 * The lines below are how the node reports what it did, and the integration
 * tests parse them. Two properties matter and both are deliberate:
 *
 *   - stdout is set LINE BUFFERED before anything is printed. The default is
 *     full buffering when stdout is a pipe, which would leave a parent reading
 *     this output blocked until the process exits -- and this process is
 *     supposed to keep running.
 *   - the readiness line is emitted only once poll() is about to be armed, so a
 *     caller that waits for it is waiting for a node that is actually serving.
 *     6.2 requires the same handshake for the two-node fixture, where each
 *     child writes one line once its loop is armed; this is that line.
 *
 * ---------------------------------------------------------------------------
 * WHAT THE NODE ANSWERS
 * ---------------------------------------------------------------------------
 * Phase 3: the client command surface, installed as srv.dispatch just below.
 * PASS, NICK, USER, MOTD, PING, PONG and QUIT, the 001-005 welcome burst, and
 * 451/421 for everything else. The numerics are built and queued in
 * core/reply.c and nowhere else, which is what keeps them off a peer link
 * (3). Phase 6 adds the peer link -- the FEDERATE exchange and the tick that
 * keeps it alive -- and the node still answers 421 for client verbs it does
 * not have.
 */
#include <errno.h>
#include <grp.h>
#include <netdb.h>
#include <pwd.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <stdio.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "core/commands.h"
#include "core/poll_loop.h"
#include "core/server.h"
#include "federation/link.h"
/* Phase 9: the stats line reports the 2.1 remote-nick registry's size, which is
 * the only way a test can tell a table that is working from one that never
 * learned anything. */
#include "core/resume.h"
#include "federation/nickreg.h"
/* Phase 10.1: the credential store and the ACCOUNT REGISTRY, loaded once each,
 * before the loop, in the same place and for the same reason (3.4 forbids a
 * blocking call inside it). Two files, two questions -- see account_store.h. */
#include "account_store.h"
#include "core/secret_util.h"
#include "sasl_framework.h"
/* Phase 12: the TLS backend seam. The only two things this file asks of it are
 * "load a certificate" and nothing else; everything about TLS itself is behind
 * it, which is what keeps the zero-dependency build the default one. */
#include "tls_backend.h"
#include "core/pg_backup.h"
#include "node_opts.h"

/* MT 1.5 (issue #239): the node the loop is driving, so the stop handler can
 * set its per-node flag alongside the process latch. Set once server_init()
 * succeeds; signal handlers never touch it before then. */
static server_t *g_srv_for_stop = NULL;

/* SIGTERM and SIGINT stop the loop; SIGUSR1 exists so the EINTR path is
 * reachable from outside. Neither sets SA_RESTART: the handlers must interrupt
 * poll() rather than have it silently restarted, because an EINTR that the
 * loop does not observe is an EINTR path that is never tested. */
static void on_stop_signal(int sig)
{
    (void)sig;
    poll_loop_request_stop();
    /* The per-node half: this process runs one node, so the signal names it. */
    poll_loop_request_stop_for(g_srv_for_stop);
}

static void on_usr1_signal(int sig)
{
    (void)sig;
    /* Deliberately empty. The point is that the signal interrupts poll() and
     * the loop survives it; the handler must not request a stop. */
}

static int install_handler(int sig, void (*handler)(int))
{
    struct sigaction sa;

    memset(&sa, 0, sizeof sa);
    sa.sa_handler = handler;
    /* sigemptyset() cannot fail: POSIX specifies it as always returning 0, and
     * the whole mask is already zero from the memset above. Its return value is
     * deliberately not checked, because a branch on it would be dead code. */
    (void)sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* no SA_RESTART: poll() must return EINTR */
    return sigaction(sig, &sa, NULL);
}

static void usage(FILE *out, const char *argv0)
{
    /* THE VERSION, FIRST LINE, FROM THE SAME MACRO THE STARTUP LINE USES.
     *
     * IT IS HERE BECAUSE A FLAG SURFACE THAT DOES NOT SAY WHAT IT IS has to be
     * cross-referenced against something else to find out, and this project has
     * already shipped a version it could not answer that question from: the
     * README said v1.0.0 while the binary and the build both said 0.1.0, and
     * `--help` said nothing at all, so there was no way to tell from the tool
     * which of the three was true. One macro, printed in both places, is the
     * whole fix; tests/integration/test_version_truth.c asserts the three agree --
     * this text, the startup line, and the number CMake parsed out of the same
     * header. */
    fprintf(out, "%s\n", IRC_SERVE_VERSION);
    fprintf(out, "usage: %s [port] [--name NAME] [--secret S] [--secret-file PATH]\n", argv0);
    fprintf(out, "            [--sasl-store PATH] [--account-store PATH]\n");
    fprintf(out, "            [--peer NAME,HOST,PORT]... [--peer-tls NAME]...\n");
    fprintf(out, "            [--tls-cert PATH --tls-key PATH] [--tls-ca PATH]\n");
    fprintf(out, "            [--tls-ocsp-staple PATH] [--tls-staple-permissive]\n");
    fprintf(out, "            [--tls-sts-duration SECONDS] [--writers N] [--proxy-protocol] [--pg-dsn DSN]\n");
    fprintf(out, "  port   TCP port to listen on, 0-%d; 0 asks the kernel for\n"
                 "         an ephemeral port and reports which one it chose\n",
            65535);
    fprintf(out, "\n");
    fprintf(out, "  --name NAME\n"
                 "         this node's server name (2.4 tag grammar: letters,\n"
                 "         digits, '-' and '.'; must start with a letter or\n"
                 "         digit). Default: %s\n", NODE_NAME);
    fprintf(out, "\n");
    fprintf(out, "  --user NAME\n"
                 "         the account to run as once the listeners are bound.\n"
                 "         Default: %s. A node started by root REFUSES to run\n"
                 "         without an explicit --user, because a network-facing\n"
                 "         process keeping root after bind is a misconfiguration\n"
                 "         rather than a default. A node started by anyone else\n"
                 "         ignores --user and runs as itself. There is no\n"
                 "         daemonize and no chroot: the node stays in the\n"
                 "         foreground, in the same filesystem, with fewer\n"
                 "         privileges. Files read after the drop (--sasl-store,\n"
                 "         --account-store, --secret-file) must be readable by\n"
                 "         NAME: chown them to it.\n",
             NODE_DEFAULT_USER);
    fprintf(out, "\n");
    fprintf(out, "  --secret S\n"
                 "         the shared federation secret a peer must present in\n"
                 "         FEDERATE. Default: empty, which means this node\n"
                 "         REFUSES inbound peers -- it federates with nobody,\n"
                 "         and a claim is rejected as reason=NO_SECRET rather\n"
                 "         than as a wrong secret. Set one to federate at all.\n"
                 "         At least 16 bytes (shorter is refused; set\n"
                 "         IRC_SERVE_ALLOW_SHORT_SECRET=1 to keep a legacy one)\n"
                 "         and at most %d bytes. A command line is visible to\n"
                 "         every local user in `ps`: prefer --secret-file. --secret\n"
                 "         stays for compatibility and is reported as\n"
                 "         secret_source=argv_warn.\n",
            IRC_FED_MAX_SECRET - 1);
    fprintf(out, "\n");
    fprintf(out, "  --secret-file PATH\n"
                 "         read the federation secret from PATH instead of the\n"
                 "         command line. Same file rules as --sasl-store: a\n"
                 "         regular file, unreadable by group or other, at most\n"
                 "         %d bytes; one trailing newline is stripped. Refused\n"
                 "         together with --secret.\n",
            IRC_FED_MAX_SECRET - 1);
    fprintf(out, "\n");
    fprintf(out, "  --peer NAME,HOST,PORT\n"
                 "         a peer to link with, repeatable up to %d. NAME is the\n"
                 "         peer's server name and must satisfy the same grammar\n"
                 "         as --name; HOST and PORT are resolved to an address\n"
                 "         ONCE, at startup, and never inside the event loop.\n",
            NODE_MAX_PEERS);
    fprintf(out, "\n");
    fprintf(out, "  --sasl-store PATH\n"
                 "         the credential store SASL PLAIN verifies against,\n"
                 "         one `authcid<TAB>password` record per line. A file\n"
                 "         that is unreadable, world-readable, malformed or\n"
                 "         empty is REFUSED and this node advertises no sasl\n"
                 "         capability. Replace it atomically (temp file +\n"
                 "         fsync + rename): a half-written file reads as\n"
                 "         malformed and refuses the whole store. Default: none.\n");
    fprintf(out, "\n");
    fprintf(out, "  --account-store PATH\n"
                 "         the ACCOUNT REGISTRY: `name<TAB>password<TAB>created`\n"
                 "         per line, which says which account names EXIST. It is\n"
                 "         a SEPARATE file from --sasl-store on purpose: the first\n"
                 "         says who may authenticate, the second says who\n"
                 "         exists. A client is identified to an account only when\n"
                 "         BOTH files agree on its name and password, so a node\n"
                 "         with neither keeps exactly the behaviour it has today.\n"
                 "         Same secret-file rules, same refusals; replace it\n"
                 "         atomically too (temp file + fsync + rename).\n");
    fprintf(out, "\n");
    fprintf(out, "  --peer-tls NAME\n"
                 "         require that the link to peer NAME carries TLS. The\n"
                 "         requirement is STICKY for the life of the link: a link\n"
                 "         configured for TLS re-dials with TLS or does not come\n"
                 "         back. A mesh may MIX TLS and plaintext links; what is\n"
                 "         not permitted is one silently changing mode. Repeatable\n"
                 "         up to %d, and a NAME with no matching --peer is an\n"
                 "         error rather than a setting that does nothing.\n"
                 "\n"
                 "         The dial direction is enforced on the socket: this\n"
                 "         node starts a handshake on it, verifies the peer's\n"
                 "         certificate against --tls-ca AND against the link's\n"
                 "         server name, and closes the link rather than\n"
                 "         continuing in the clear if either fails. The accept\n"
                 "         direction is enforced on the handshake: a FEDERATE\n"
                 "         that arrives on a PLAINTEXT connection for a peer\n"
                 "         with --peer-tls is refused as reason=TLS_REQUIRED,\n"
                 "         before the secret is compared, because the line\n"
                 "         carries the shared federation secret and honouring\n"
                 "         it would trust a sniffable credential. This node\n"
                 "         still cannot tell a peer from a client before the\n"
                 "         handshake, and it will not sniff the plain port for\n"
                 "         a ClientHello -- any client that sends something\n"
                 "         else first defeats the detector, and a detector\n"
                 "         that guesses is a downgrade waiting to be asked\n"
                 "         for. A mesh may still MIX TLS and plaintext links:\n"
                 "         a plaintext FEDERATE for a peer WITHOUT --peer-tls\n"
                 "         is accepted exactly as before. TO CLOSE EVERY\n"
                 "         PLAINTEXT CONNECTION, use --tls-require, which\n"
                 "         refuses them at accept; or point peers at\n"
                 "         --tls-port, where every byte is TLS before anything\n"
                 "         is interpreted. A link with require_tls set is\n"
                 "         never dialled without TLS: if this node has none,\n"
                 "         the dial is refused as reason=TLS_REQUIRED and no\n"
                 "         FEDERATE is sent. The startup line reports which\n"
                 "         half each --peer-tls enforces as\n"
                 "         enforced=outbound_dial or use_tls_port_or_tls_require.\n",
            NODE_MAX_PEERS);
    fprintf(out, "\n");
    fprintf(out, "  --tls-cert PATH, --tls-key PATH\n"
                 "         the server certificate and its private key, PEM. BOTH\n"
                 "         are required to enable TLS, and both are refused\n"
                 "         unless they load and the key MATCHES the certificate.\n"
                 "         The key must not be readable by group or other: a\n"
                 "         private key a group account can read has been shared,\n"
                 "         and that is the whole defeat of a server certificate.\n"
                 "         Without both, this node has no TLS at all: no `tls` and\n"
                 "         no `sts` capability, and STARTTLS is answered 691.\n");
    fprintf(out, "\n");
    fprintf(out, "  --tls-ca PATH\n"
                 "         the CA store used to verify PEER certificates. Without\n"
                 "         it, a peer link that requires TLS is REFUSED rather than\n"
                 "         verified against system roots -- an operator who has\n"
                 "         configured no trust anchor has configured no peer\n"
                 "         authentication. It is not used to verify CLIENT\n"
                 "         certificates: this node asks clients for none.\n"
                 "\n"
                 "         A peer's certificate name is checked against the\n"
                 "         link's server NAME as well as against this store, and a\n"
                 "         name that can be checked as neither an address nor a\n"
                 "         hostname is a REFUSAL -- the link never starts a\n"
                 "         handshake rather than starting one with no name check\n"
                 "         configured at all.\n"
                 "\n"
                 "         REVOCATION is checked separately: see\n"
                 "         --tls-ocsp-staple and --tls-staple-permissive below,\n"
                 "         and the `tls_init` startup line, which reports\n"
                 "         revocation= and ocsp_staple= together so one line of node\n"
                 "         output shows the whole peer-certificate policy.\n"
                 "\n"
                 "         GIVE A MESH A REAL CA. Two nodes that trust each\n"
                 "         other's certificate directly, as this project's own tests\n"
                 "         do, have no issuer -- so there is nobody who could have\n"
                 "         issued a revocation status, and revocation checking\n"
                 "         refuses the link with NO_ISSUER. That is a true statement\n"
                 "         about the configuration rather than a fault in the check.\n");
    fprintf(out, "\n");
    fprintf(out, "  --tls-insecure\n"
                 "         accept a peer certificate this node cannot verify. An\n"
                 "         EXPLICIT opt-in for exactly that: the default is a\n"
                 "         refusal with a named reason, and this flag is the thing\n"
                 "         an operator types when they mean it. Every link it\n"
                 "         affects prints mode=INSECURE when it is established.\n");
    fprintf(out, "\n");
    fprintf(out, "  --tls-ocsp-staple PATH\n"
                 "         an OCSP RESPONSE for this node's own certificate, DER\n"
                 "         or PEM, stapled on every handshake this node performs.\n"
                 "         It is read ONCE at startup and NEVER refreshed and\n"
                 "         never fetched: no HTTP, no DNS, no blocking call anywhere\n"
                 "         in the event loop. Replace the file and restart to\n"
                 "         refresh it.\n"
                 "\n"
                 "         THE FAILURE POLICY IS THIS ONE BOOLEAN, and it FAILS\n"
                 "         CLOSED BY DEFAULT: an outbound peer link is REFUSED unless\n"
                 "         the peer staples a status this node can verify, that is\n"
                 "         still inside its nextUpdate, and that says GOOD. Missing,\n"
                 "         stale, unverifiable and revoked are all refusals. The\n"
                 "         weakening direction is --tls-staple-permissive, which has\n"
                 "         to be typed.\n"
                 "\n"
                 "         BOTH SIDES OF A MESH NEED IT. A node with no staple has\n"
                 "         nothing to staple, so a strict peer's handshake gets no\n"
                 "         status and is refused with MISSING_STAPLE. Upgrading ONE\n"
                 "         side of a running mesh therefore stops peer links until\n"
                 "         both are configured; the startup line's ocsp_staple= field\n"
                 "         is where an operator checks that. A peer whose certificate\n"
                 "         is SELF-SIGNED is refused with NO_ISSUER whatever this flag\n"
                 "         says, because nobody could have issued a status for it --\n"
                 "         that one needs a CA in --tls-ca.\n"
                 "\n"
                 "         This is the OUTBOUND PEER-LINK path only. There is no\n"
                 "         inbound client-certificate authentication in this program\n"
                 "         at all -- the server never asks a client for a certificate\n"
                 "         -- so revocation is moot inbound rather than implemented\n"
                 "         inbound.\n");
    fprintf(out, "\n");
    fprintf(out, "  --tls-staple-permissive\n"
                 "         do NOT refuse a peer link whose stapled revocation\n"
                 "         status is missing, stale or unverifiable: log the\n"
                 "         reason and continue. A REVOKED certificate is still\n"
                 "         REFUSED -- the flag waives proof the certificate is\n"
                 "         still good, never proof it is bad -- which is why a\n"
                 "         revoked peer fails closed under either policy. Every\n"
                 "         link this affects prints policy=permissive on the\n"
                 "         tls_peer_revocation line, so a reader of the log can\n"
                 "         tell a checked link from a tolerated one without\n"
                 "         reading the command line.\n");
    fprintf(out, "\n");
    fprintf(out, "  --tls-port PORT\n"
                 "         bind a SECOND listener on which every byte is TLS from\n"
                 "         the first -- implicit TLS, RFC 7194's 6697 in practice.\n"
                 "         IRCv3's `sts` requires it: `sts` is incompatible with a\n"
                 "         node that offers TLS only via STARTTLS on an insecure\n"
                 "         port. Refused if TLS is not configured. 0 asks the\n"
                 "         kernel for a port, like the plain port's 0.\n");
    fprintf(out, "\n");
    fprintf(out, "  --tls-require\n"
                 "         refuse PLAINTEXT client connections. The plain listener\n"
                 "         is still bound -- so the startup line still reports a\n"
                 "         port -- and each connection to it is closed at accept\n"
                 "         with reason=TLS_REQUIRED. Refusing at accept rather\n"
                 "         than after registration is the point: a client refused\n"
                 "         late would have a working, unencrypted session.\n");
    fprintf(out, "\n");
    fprintf(out, "  --tls-sts-duration SECONDS\n"
                 "         the `sts=duration=` persistence policy. Default 0, which\n"
                 "         the specification recommends as a shipped default so an\n"
                 "         administrator DELIBERATELY chooses an expiry rather than\n"
                 "         inheriting one. 0 advertises no persistence policy; it\n"
                 "         does not disable TLS or STARTTLS.\n");
    fprintf(out, "\n");
    fprintf(out, "  --writers N\n"
                 "         writer threads for the write drain (MT 2.1). Default: auto\n"
                 "         (effective CPUs, cgroup-aware so a container's limit\n"
                 "         is honoured; 0 selects the single-threaded inline drain,\n"
                 "         any N is honoured verbatim).\n");
    fprintf(out, "  --proxy-protocol\n"
                 "         expect HAProxy PROXY protocol v1/v2 on every inbound\n"
                 "         TCP connection (nginx stream proxy_protocol, haproxy\n"
                 "         send-proxy). When on, the first bytes must be a valid\n"
                 "         PROXY header and c->host becomes the proxied source;\n"
                 "         when off (default) a PROXY prefix is a plain IRC line.\n"
                 "         Fail-closed: a missing or malformed header closes the\n"
                 "         connection before registration, and a VIP never doubles\n"
                 "         as a FEDERATE peer address.\n");
    fprintf(out, "\n");
    fprintf(out, "  --pg-dsn DSN\n"
                 "         postgres DSN for the stale-message backup (cold copy\n"
                 "         only, never authoritative). Off by default; when set\n"
                 "         a bounded off-loop thread archives stale/undelivered\n"
                 "         messages (offline nick, WQ overflow, 437 orphan) with\n"
                 "         an in-memory queue cap 4*CONN_WQ_MAX (~1 MiB, 512\n"
                 "         messages). Loop never blocks on it; overflow drops\n"
                 "         oldest and counts n_pg_dropped. DSN is redacted in\n"
                 "         startup (host only). Zero required dep when off.\n");
    fprintf(out, "\n");
    fprintf(out, "  --help  print this text and exit\n");
    fprintf(out, "\n");
    fprintf(out, "A link exists once a peer is configured and establishes when\n"
                 "EITHER side connects, so two nodes that both list each other\n"
                 "as a peer will both dial and neither will accept. Configure\n"
                 "each pair in ONE direction.\n");
}

/* ---------------------------------------------------------------------------
 * A PRIVATE KEY'S PERMISSIONS, and this is a security boundary
 * ---------------------------------------------------------------------------
 * A PRIVATE KEY IS THE ONE FILE IN THIS PROJECT WHERE "group or other can read it"
 * IS THE WHOLE DEFEAT. The federation secret this node already protects
 * (account_store.c's and sasl_framework.c's checks) leaks one mesh's peering; the
 * server key leaks the ability to IMPERSONATE this node to every client that
 * verifies a certificate -- which, once an `sts` policy is advertised, is every
 * client that has ever connected to it, for as long as the policy lasts.
 *
 * SO THE RULE IS STRICTER THAN THOSE TWO FILES USE, and the difference is
 * deliberate: S_IRWXG | S_IRWXO is refused, which means a key readable by its
 * OWNER'S GROUP is refused too. A private key a group account can read has been
 * shared with a group account. There is no deployment this hurts that is not a
 * deployment that has already given the key away. A fault injection on this file
 * confirmed why the distinction is worth a test: reducing the check to S_IRWXO alone
 * left every world-readable-key case green, because a 0644 key still trips the
 * other bits. Only a 0640 key -- group-readable, not world-readable -- tells the
 * two rules apart, so that is the mode tests/integration/test_tls.c asserts with.
 *
 * WHY IT IS HERE AND NOT IN THE TLS BACKEND, which is not where a reader would
 * look. It was in the backend, and a fault injection showed the cost: the check was
 * COMPILED OUT of a `-DWITH_TLS=OFF` build along with the rest of that file, so the
 * DEFAULT build -- the one every CI runner compiles -- could not refuse an unsafe
 * key at all. This is a statement about the OPERATOR'S CONFIGURATION and it belongs
 * where the configuration is decided. A node with no TLS library still refuses to
 * accept a key other people can read, which is the right answer to "here is a
 * private key that is not private" whether or not this node was going to load it.
 *
 * OPEN-THEN-fstat, for account_store.c's reason and in the same order: stat() then
 * open() leaves a window in which the file judged is not the file read, and this
 * file's content is the ability to impersonate a server. fstat() on the descriptor
 * cannot race. The open itself is the shared secret_file_open(), so a FIFO at this
 * path is refused instead of wedging startup, and a symlink is refused at open
 * rather than followed -- the same decision those two loaders make.
 *
 * OpenSSL will not do this for us: the file's mode is not part of the PEM format
 * and there is nowhere in the library to report it.
 */
static int key_file_is_private(const char *path)
{
    secret_open_status_t open_status = SECRET_OPEN_FAIL_OPEN;
    unsigned open_mode = 0u;
    FILE *f;

    if (path == NULL || path[0] == '\0') {
        return -1;
    }
    /* Same shared open as the two store loaders: O_NONBLOCK keeps a FIFO at
     * this path from wedging startup; the S_ISREG check inside refuses it. */
    f = secret_file_open(path, &open_status, &open_mode);
    if (f == NULL) {
        if (open_status == SECRET_OPEN_FAIL_FSTAT) {
            printf("[observable] tls_key: state=REFUSED path=%s reason=fstat\n",
                   path);
        } else if (open_status == SECRET_OPEN_NOT_REGULAR) {
            printf("[observable] tls_key: state=REFUSED path=%s reason=not_regular\n",
                   path);
        } else if (open_status == SECRET_OPEN_BAD_MODE) {
            printf("[observable] tls_key: state=REFUSED path=%s reason=mode_%03o "
                   "(a private key readable by group or other has been shared)\n",
                   path, open_mode);
        } else {
            printf("[observable] tls_key: state=REFUSED path=%s reason=open\n", path);
        }
        return -1;
    }
    (void)fclose(f);
    return 0;
}

/* Read the federation secret from a file (--secret-file), because a command
 * line is visible to every local user in `ps` and a secret is not a thing to
 * show them (issue #165). OPEN-THEN-fstat in the same order and for the same
 * reason as key_file_is_private() above, with the same mode rule: a secret a
 * group account can read has been shared. At most cap-1 bytes; one trailing
 * newline is stripped because operators write the file with echo. Returns 0
 * with buf NUL-terminated, -1 with the refusal already reported. */
static int load_secret_file(const char *path, char *buf, size_t cap)
{
    secret_open_status_t open_status = SECRET_OPEN_FAIL_OPEN;
    unsigned open_mode = 0u;
    FILE *f;
    size_t len;

    if (path == NULL || path[0] == '\0' || buf == NULL || cap < 2u) {
        return -1;
    }
    /* The shared open with the two store loaders, so a symlink at the final
     * component is refused at open rather than followed. */
    f = secret_file_open(path, &open_status, &open_mode);
    if (f == NULL) {
        if (open_status == SECRET_OPEN_FAIL_FSTAT) {
            printf("[observable] secret_file: state=REFUSED path=%s reason=fstat\n",
                   path);
        } else if (open_status == SECRET_OPEN_NOT_REGULAR) {
            printf("[observable] secret_file: state=REFUSED path=%s "
                   "reason=not_regular\n", path);
        } else if (open_status == SECRET_OPEN_BAD_MODE) {
            printf("[observable] secret_file: state=REFUSED path=%s reason=mode_%03o\n",
                   path, open_mode);
        } else {
            printf("[observable] secret_file: state=REFUSED path=%s reason=open\n",
                   path);
        }
        return -1;
    }
    len = fread(buf, 1, cap - 1u, f);
    if (ferror(f)) {
        printf("[observable] secret_file: state=REFUSED path=%s reason=read\n",
               path);
        (void)fclose(f);
        return -1;
    }
    /* A full buffer with bytes still behind it is a secret fed_open() would
     * refuse as SECRET_TOO_LONG; refusing it here names the file, not the
     * handshake. A file of exactly cap-1 bytes reads EOF on the probe. */
    if (len == cap - 1u && fgetc(f) != EOF) {
        printf("[observable] secret_file: state=REFUSED path=%s reason=too_long\n",
               path);
        (void)fclose(f);
        return -1;
    }
    (void)fclose(f);
    if (len > 0u && buf[len - 1u] == '\n') {
        len--;
    }
    if (len > 0u && buf[len - 1u] == '\r') {
        len--;
    }
    buf[len] = '\0';
    return 0;
}


/* Resolve one configured peer and hand the address to the link table.
 *
 * THE ONLY getaddrinfo IN THIS TREE, and that is the point of it being a
 * function with a name rather than a call: 3.4 forbids a lookup in the event
 * loop, core/server.h forbids a resolution helper anywhere near server_dial(),
 * and this one is called from main() before poll() is armed. It is `static`, so
 * a future caller inside the loop would have to be written in this file --
 * which is the only place in src/ that has a before-the-loop step.
 *
 * The hints ask for a stream socket and nothing else, so a service the operator
 * did not name cannot be chosen: AI_PASSIVE is deliberately NOT set (there is
 * no wildcard peer here) and a numeric host still goes through the same path as
 * a name, so a `127.0.0.1` peer is not special-cased into a shortcut that a
 * future caller might copy for a hostname.
 *
 * The first result is used and the rest freed; see the header for why. */
/* ---------------------------------------------------------------------------
 * THE PRIVILEGE DROP, and it runs exactly once: after all listeners are bound
 * and before any store, secret or peer state is read (issue #182).
 * ---------------------------------------------------------------------------
 * Binding is the one step that can need privilege (a low port), and everything
 * after it -- file reads, the handshake, the loop -- does not. So the order is
 * parse -> bind plain -> TLS init -> bind TLS -> drop -> load stores ->
 * fed_open -> loop, and the drop is setgroups-clear, then setgid(), then
 * setuid() to --user, with NO
 * daemonize and NO chroot: the node stays in the foreground, in the same
 * filesystem, with fewer privileges.
 *
 * TLS INIT SITS BEFORE THE DROP, between the two binds, and that exception is
 * load-bearing rather than incidental: server_listen_tls() REFUSES a port it
 * cannot encrypt (srv.tls == NULL), so the certificate has to be loaded before
 * the TLS listener is bound -- and both binds need privilege, so both precede
 * the drop. Reading the key as root is also what lets a root-owned 0600 key
 * work: after the drop the node is `nobody` and could not open it. Stores,
 * the secret file and peers stay AFTER the drop, so those files must be
 * readable by --user (chown them to it); a store that cannot be read is
 * refused without failing startup, but an unreadable --secret-file is fatal.
 *
 * Root without an explicit --user is a REFUSAL, not a default: the default is
 * `nobody`, but a default the operator did not type is not consent to have run
 * the privileged half of startup as root, and silently dropping would bless a
 * command line the operator never meant. Not root is a SKIP: there is nothing
 * to shed, --user is ignored, and the start is exactly what it was before the
 * option existed.
 *
 * Every outcome prints one [observable] line, because a test cannot watch a uid
 * change from outside -- the refusal and the drop have to be readable off the
 * node's own output. No secret bytes appear in any of them. */
static int drop_privileges(const node_opts_t *o)
{
    const char *name;
    struct passwd *pw;

    if (o == NULL) {
        return -1;
    }
    name = (o->user != NULL) ? o->user : NODE_DEFAULT_USER;
    if (geteuid() != 0) {
        printf("[observable] priv_drop: state=SKIPPED_NOT_ROOT user=%s\n",
               name);
        return 0;
    }
    if (!o->have_user) {
        printf("[observable] priv_drop: state=REFUSED "
               "reason=root_without_user\n");
        fprintf(stderr, "irc-serve: running as root requires --user NAME; "
                        "refusing to start rather than keep root after bind\n");
        return -1;
    }
    pw = getpwnam(name);
    if (pw == NULL) {
        printf("[observable] priv_drop: state=REFUSED reason=unknown_user "
               "user=%s\n", name);
        fprintf(stderr, "irc-serve: --user %s names no local account\n", name);
        return -1;
    }
    /* Primary group next: after setuid() the process could no longer change its own
     * group. A setgid() that succeeded and a setuid() that failed must still
     * refuse -- half-dropped privilege is the state this function exists to
     * prevent, so either failure is fatal. */
    /* Supplementary groups FIRST (issue #227): setgid()/setuid() leave the
     * inherited group list untouched, so without this the node keeps root's
     * group access after the drop. Clearing needs privilege, so it precedes
     * both -- and like a setid failure, a setgroups failure refuses startup
     * rather than running half-dropped. */
    if (setgroups(0, NULL) != 0) {
        printf("[observable] priv_drop: state=REFUSED reason=setgroups_failed "
               "user=%s\n", name);
        fprintf(stderr, "irc-serve: could not clear supplementary groups: %s\n",
                strerror(errno));
        return -1;
    }
    if (setgid(pw->pw_gid) != 0 || setuid(pw->pw_uid) != 0) {
        printf("[observable] priv_drop: state=REFUSED reason=setid_failed "
               "user=%s\n", name);
        fprintf(stderr, "irc-serve: could not drop to %s: %s\n", name,
                strerror(errno));
        return -1;
    }
    printf("[observable] priv_drop: state=DROPPED user=%s uid=%lu gid=%lu\n",
           name, (unsigned long)pw->pw_uid, (unsigned long)pw->pw_gid);
    return 0;
}

static int resolve_peer(server_t *s, const node_peer_t *peer)
{
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    int rc;

    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    rc = getaddrinfo(peer->host, peer->port, &hints, &res);
    if (rc != 0 || res == NULL) {
        fprintf(stderr, "irc-serve: cannot resolve peer %s (%s:%s): %s\n",
                peer->name, peer->host, peer->port, gai_strerror(rc));
        return -1;
    }
    if (fed_link_configure(s, peer->name, res->ai_addr,
                           (socklen_t)res->ai_addrlen) == NULL) {
        fprintf(stderr, "irc-serve: cannot configure peer %s "
                        "(bad server name, duplicate, or no memory)\n",
                peer->name);
        freeaddrinfo(res);
        return -1;
    }
    /* LB multi-host HA: remember HOST:PORT for T7 DNS re-resolution. */
    {
        server_link_t *pl = server_find_link(s, peer->name);
        if (pl != NULL) {
            size_t hl = strlen(peer->host);
            size_t pll = strlen(peer->port);
            if (hl < sizeof pl->peer_host) {
                memcpy(pl->peer_host, peer->host, hl + 1);
            }
            if (pll < sizeof pl->peer_port) {
                memcpy(pl->peer_port, peer->port, pll + 1);
            }
        }
    }
    freeaddrinfo(res);
    return 0;
}

/* The run phase: arm the loop, pump it, then shut down and report. Takes the
 * initialised server only; everything it prints comes from server state.
 * Returns the process exit code: 0 after a clean loop, 1 after a loop
 * error (the error itself is already on stdout). */
static int run_node(server_t *srv)
{
    int rc;

    /* Readiness: emitted after the listener is up and immediately before the
     * loop is armed, so anything waiting on this line is talking to a serving
     * node. */
    printf("[observable] loop_running: listener_fd=%d tick_ms=%d state=ARMED\n",
           srv->listen_fd, POLL_TICK_MS);
    fflush(stdout);

    rc = poll_loop_run(srv);
    if (rc != 0) {
        printf("[observable] loop_error: state=FAILED\n");
    }

    /* Shutdown BEFORE reporting. server_shutdown() closes every connection
     * still registered, so the numbers printed here describe the node as it
     * actually finished, not a snapshot taken mid-teardown with connections
     * still open. */
    server_shutdown(srv);

    /* `dial_connected` AND `dial_failed` ARE HERE BECAUSE PHASE 12 ADDED A WAY FOR A
     * DIAL TO FAIL, and this line is the only place the shipped binary reports
     * anything.
     *
     * They were here before this phase and were REMOVED at the same time, because
     * the harness's inline children were the only thing that ever printed them and
     * the shipped binary had no peer to dial. Phase 12 gave it one -- and gave the
     * counter a second failure mode, since a TCP connect can now succeed and the
     * CERTIFICATE still be refused. A node whose peer links are all failing on
     * certificates produces `dial_failed=0`, `fed_dead=0` and no established links,
     * and without these two numbers that combination is indistinguishable from a
     * node with no peers configured.
     *
     * THE PAIR IS DISTINGUISHABLE AND THAT IS WHY BOTH ARE HERE. `dial_connected=1`
     * with `dial_failed=0` and no link established says the socket worked and the
     * handshake did not, which is a certificate problem with a completely
     * different fix from a refused port. test_peer_tls.c asserts exactly that
     * reading, and it could not before these two numbers were published. */
    printf("[observable] loop_stats: ticks=%llu eintr=%llu accepted=%llu "
           "closed=%llu lines=%llu parse_reject=%llu frame_error=%llu "
           "writeq_overflow=%llu write_error=%llu partial_writes=%llu "
           "rejected_fd=%llu dial_connected=%llu dial_failed=%llu "
           "pass_seen=%llu reply_refused=%llu msg_stripped=%llu "
           "fed_rejected=%llu fed_duplicate=%llu fed_hs_timeout=%llu "
           "fed_dead=%llu fed_retry_exhausted=%llu "
           "fed_preauth_drop=%llu fed_hop_drop=%llu "
           "fed_own_origin=%llu fed_untagged_relay=%llu "
           "fed_unknown_verb=%llu fed_verb_deferred=%llu fed_malformed=%llu "
           "fed_dup_drop=%llu fed_dedup_dup=%llu fed_dedup_error=%llu fed_squit_self=%llu "
           "nickreg_known=%zu nickreg_evicted=%llu "
           "resume_noted=%llu resume_applied=%llu resume_expired=%llu "
           "resume_rejected=%llu resume_evicted=%llu resume_swept=%llu "
           "resume_chan_gone=%llu resume_chan_taken=%llu resume_held=%zu "
           "burst_refused=%llu burst_abandoned=%llu burst_truncated=%llu "
           "topic_cache_full=%llu sasl_ok=%llu sasl_fail=%llu "
           "tls_handshake_failed=%llu tls_client_refused=%llu pg_dropped=%llu\n",
           (unsigned long long)srv->n_ticks, (unsigned long long)srv->n_eintr,
           (unsigned long long)srv->n_accepted, (unsigned long long)srv->n_closed,
           (unsigned long long)srv->n_lines,
           (unsigned long long)srv->n_parse_reject,
           (unsigned long long)srv->n_frame_error,
           (unsigned long long)srv->n_writeq_overflow,
           (unsigned long long)atomic_load_explicit(&srv->n_write_error, memory_order_relaxed),
           (unsigned long long)atomic_load_explicit(&srv->n_partial_writes, memory_order_relaxed),
           (unsigned long long)srv->n_rejected_fd,
           (unsigned long long)srv->n_dial_connected,
           (unsigned long long)srv->n_dial_failed,
           (unsigned long long)srv->n_pass_seen,
           (unsigned long long)atomic_load_explicit(&srv->n_reply_refused, memory_order_relaxed),
           (unsigned long long)srv->n_msg_stripped,
           (unsigned long long)srv->n_link_rejected,
           (unsigned long long)srv->n_link_duplicate,
           (unsigned long long)srv->n_fed_hs_timeout,
            (unsigned long long)srv->n_fed_dead,
            (unsigned long long)srv->n_fed_retry_exhausted,
            (unsigned long long)srv->n_fed_preauth_drop,
           (unsigned long long)srv->n_fed_hop_drop,
           (unsigned long long)srv->n_fed_own_origin,
           (unsigned long long)srv->n_fed_untagged_relay,
           (unsigned long long)srv->n_fed_unknown_verb,
           (unsigned long long)srv->n_fed_verb_deferred,
           (unsigned long long)srv->n_fed_malformed,
           (unsigned long long)srv->n_fed_dup_drop,
           (unsigned long long)srv->n_fed_dedup_dup,
           (unsigned long long)srv->n_fed_dedup_error,
           (unsigned long long)srv->n_fed_squit_self,
            (size_t)fed_nickreg_count(srv),
            (unsigned long long)srv->n_rnick_evicted,
            (unsigned long long)srv->n_resume_noted,
            (unsigned long long)srv->n_resume_applied,
            (unsigned long long)srv->n_resume_expired,
            (unsigned long long)srv->n_resume_rejected,
            (unsigned long long)srv->n_resume_evicted,
            (unsigned long long)srv->n_resume_swept,
            (unsigned long long)srv->n_resume_chan_gone,
            (unsigned long long)srv->n_resume_chan_taken,
            (size_t)resume_count(srv),
           (unsigned long long)srv->n_burst_refused,
           (unsigned long long)srv->n_burst_abandoned,
           (unsigned long long)srv->n_burst_truncated,
           (unsigned long long)srv->n_topic_cache_full,
           (unsigned long long)srv->n_sasl_ok,
           (unsigned long long)srv->n_sasl_fail,
           (unsigned long long)srv->n_tls_handshake_failed,
           (unsigned long long)srv->n_tls_client_refused,
           (unsigned long long)atomic_load_explicit(&srv->n_pg_dropped, memory_order_relaxed));

    /* The link table itself, and last, after the counters: 8 asks for "a way to
     * dump peers and their FSM states" and the state is what the counters are
     * about. It is printed at shutdown as well as on every event, so a node that
     * exits cleanly still leaves a record of what it was linked to. */
    fed_dump(srv, "shutdown");

    /* exit 0 even after a loop error: a clean shutdown is what a test asserts,
     * and a failed loop has already said so on stdout. */
    printf("[observable] server_shutdown: state=STOPPED\n");
    return (rc == 0) ? 0 : 1;
}

/* The runtime phase: drop privilege, then load everything the loop needs --
 * stores, the federation secret, peers -- and print the startup banner.
 * Returns 0 once the node is ready to run, 1 on any refusal (already
 * reported). Mutates opts only for the secret handover (see below). */
static int init_runtime(server_t *srv, node_opts_t *opts)
{
    int i;
    int rc;
    int bound;
    /* What the startup line reports about the secret. Captured BEFORE fed_open()
     * takes a copy and the file's buffer is wiped, because after the wipe the
     * buffer reads as empty and the line would say `none` for a node that has
     * one. `secret=` keeps its shape (`none` for NO_SECRET); `secret_source=`
     * names where it came from, with argv flagged so `ps` exposure is visible. */
    const char *secret_state = "none";
    const char *secret_source = "none";

    /* THE DROP, after both binds and before any store, secret or peer state is
     * read. Root without an explicit --user refuses here; anything else sheds
     * to --user or skips, with one [observable] line either way. */
    if (drop_privileges(opts) != 0) {
        server_shutdown(srv);
        return 1;
    }

    /* ------------------------------------------------------------------------
     * THE CREDENTIAL STORE, loaded here and nowhere else.
     * ------------------------------------------------------------------------
     * It is loaded BEFORE the loop is armed and that is the whole of the design:
     * 3.4 forbids a blocking call inside the event loop, and reading a file is
     * array on server_t and every AUTHENTICATE is a bounded linear scan of at
     * most ACCOUNT_MAX_RECORDS records -- the ONE user table (#538), loaded
     * here from the legacy two-field file, and the same table core/account.c
     * verifies logins against.
     *
     * A STORE THAT FAILED TO LOAD IS NOT A STARTUP FAILURE. The node comes up,
     * says so on stderr and in the startup line, and advertises no `sasl`. The
     * alternative -- refusing to start -- would turn a typo in a path into a
     * node that will not serve anybody, over a feature most deployments of this
     * design do not use. And a node that WILL NOT ADVERTISE what it cannot do is
     * the rule cap.c exists to enforce, so "no store" has to be a state this
     * binary can be in, and it is.
     */
    if (opts->sasl_store != NULL) {
        srv->sasl_store = sasl_store_load(opts->sasl_store);
        if (srv->sasl_store == NULL) {
            fprintf(stderr, "irc-serve: --sasl-store %s was refused; this node "
                            "will advertise no sasl capability\n", opts->sasl_store);
        }
    }

    /* ------------------------------------------------------------------------
     * THE ACCOUNT REGISTRY, loaded here for the same two reasons the credential
     * store above is: 3.4 forbids a blocking call inside the event loop, and a
     * node's configuration is read once, before the loop is armed.
     *
     * IT IS A SEPARATE FILE AND IT IS LOADED SEPARATELY, deliberately. The two
     * files answer different questions -- "may this client authenticate" and
     * "does this account exist" -- and a node started with neither, or with
     * either, has to be a state this binary can be in. Loading one file and
     * splitting it on a per-record flag would make the meaning of the FILE a
     * property of a byte inside a line, and a credential file whose rows mean
     * different things is a file whose blast radius is one bad edit wide.
     *
     * A REGISTRY THAT FAILED TO LOAD IS NOT A STARTUP FAILURE, for the same
     * reason the credential store's is not: the node comes up, says so on stderr
     * and in the startup line, and identifies nobody. Crucially this is NOT the
     * same as refusing the client -- a client that authenticates against
     * --sasl-store is still authenticated, and is simply not identified to an
     * account, which is the state it is already in when it declines to
     * authenticate at all. That equivalence is what makes the account subsystem
     * ADDITIVE: nothing a deployment did before this option changes.
     */
    if (opts->account_store != NULL) {
        srv->account_store = account_store_load(opts->account_store);
        if (srv->account_store == NULL) {
            fprintf(stderr, "irc-serve: --account-store %s was refused; this node "
                            "will identify no client to an account\n",
                    opts->account_store);
        }
    }

    /* The peer link, AFTER the stores and the drop (issue #182: the order is
     * parse -> bind -> drop -> load stores -> fed_open -> loop), and the ORDER
     * of these three assignments is the order the federation module has to be
     * built up in:
     *
     *   srv.dispatch = commands_dispatch  first, because fed_open() WRAPS
     *       whatever dispatch is there. The reverse order would wrap NULL and
     *       then throw away the client surface, which is the one part of this
     *       node that already works.
     *   fed_open()     then, for the secret and the inbound FEDERATE seam.
     *   srv.on_tick = fed_tick  last, and as a VISIBLE assignment rather than
     *       something fed_open() did behind a door. 3.4's file map puts link
     *       liveness on the tick, and a reader of this function should be able
     *       to see that without opening another file -- the same reason the
     *       command surface is assigned here rather than in a helper.
     *
     * fed_open() is called even with no --peer, because a node with no
     * configured peers still has to be able to be DIALLED: 2.3 says a link
     * establishes when EITHER side connects, and the accepting side is the one
     * half that needs no configuration.
     *
     * The secret is read here, before the loop, for 3.4's reason: reading a
     * file is a blocking call. fed_open() copies it, so the file's buffer is
     * wiped the moment the copy exists. */
    {
        char file_secret[IRC_FED_MAX_SECRET];
        volatile char *wipe;
        size_t k;
        /* Local, never written back to opts->secret: file_secret dies at the
         * block end, and a stored address would outlive it. */
        const char *secret = opts->secret;

        if (opts->secret_file != NULL) {
            if (load_secret_file(opts->secret_file, file_secret,
                                 sizeof file_secret) != 0) {
                fprintf(stderr, "irc-serve: --secret-file %s was refused; "
                                "refusing to start rather than federating "
                                "with no secret\n", opts->secret_file);
                server_shutdown(srv);
                return 1;
            }
            secret = file_secret;
        } else if (opts->have_secret) {
            fprintf(stderr, "irc-serve: --secret is visible in `ps`; prefer "
                            "--secret-file\n");
        }
        if (opts->secret_file != NULL || opts->have_secret) {
            secret_source = (opts->secret_file != NULL) ? "file" : "argv_warn";
        }
        if (secret[0] != '\0') {
            secret_state = "set";
        }
        rc = fed_open(srv, secret);
        /* fed_open() copied the secret, so the buffers it came from must not
         * outlive it -- wiped HERE, before the verdict is checked, so the
         * failure path needs no second copy of either. The file's buffer is
         * always wiped, exactly as before. The argv slot is wiped only when
         * the secret came from --secret: it is the operator's command line,
         * visible in `ps` to every local user, and only the bytes the secret
         * occupied (strlen, bounded by the slot) -- never the argv pointer
         * itself, and never --secret-file's path. Volatile, so the wipe is
         * not optimised away. */
        wipe = file_secret;
        for (k = 0; k < sizeof file_secret; k++) {
            wipe[k] = 0;
        }
        /* Only the slot --secret's value came from: secret_argv is NULL for
         * the default and for --secret-file, so neither the empty default
         * nor the file's PATH is touched. The scan stops at the NUL, so at
         * most the bytes the secret occupied are cleared -- the slot is a
         * whole argv element and the secret filled it exactly, which is why
         * a strlen-bounded wipe cannot touch a neighbour. */
        if (opts->secret_argv != NULL) {
            volatile char *slot = opts->secret_argv;
            size_t n = 0;

            while (n < (size_t)IRC_FED_MAX_SECRET && slot[n] != '\0') {
                n++;
            }
            for (k = 0; k < n; k++) {
                slot[k] = 0;
            }
        }
        if (rc != 0) {
            printf("[observable] server init failed: name=%s "
                   "reason=federation_open\n", opts->name);
            server_shutdown(srv);
            return 1;
        }
    }
    srv->on_tick = fed_tick;

    /* Resolve and configure the peers, still before the loop. */
    for (i = 0; i < opts->npeers; i++) {
        if (resolve_peer(srv, &opts->peers[i]) != 0) {
            server_shutdown(srv);
            return 1;
        }
    }

    /* --peer-tls, AFTER the links exist and BEFORE the loop can dial them. A
     * freshly configured link has retry_at_ms == 0, which fed_tick()'s T7 arm
     * treats as DUE NOW -- so a require_tls set after the first tick would be set
     * after the first plaintext attempt, which is the whole downgrade this flag
     * exists to prevent. */
    for (i = 0; i < opts->ntls_peers; i++) {
        if (fed_link_set_tls(srv, opts->tls_peers[i], 1) != 0) {
            fprintf(stderr, "irc-serve: --peer-tls %s names no configured peer. "
                            "Each --peer-tls must match a --peer.\n",
                    opts->tls_peers[i]);
            server_shutdown(srv);
            return 1;
        }
    }
    /* PG stale-message backup: off-loop bounded outbox. OFF by default.
     * Loop never blocks on it; overflow is counted. */
    if (opts->pg_dsn != NULL) {
        if (pg_backup_init(srv, opts->pg_dsn) != 0) {
            fprintf(stderr, "irc-serve: --pg-dsn %s failed to init; continuing without backup\n",
                    opts->pg_dsn);
        }
    }

    /* Read the port back rather than echoing the argument: with port 0 the
     * argument is not the port, and a caller that cannot learn the real one
     * cannot connect. */
    bound = server_port(srv);
    if (bound < 0) {
        printf("[observable] server startup failed: reason=getsockname\n");
        server_shutdown(srv);
        return 1;
    }
    printf("[observable] tcp_bind: port=%d fd=%d state=LISTENING\n",
           bound, srv->listen_fd);
    /* THE STARTUP BANNER (issue #182): version, name, port and whether a secret
     * is set -- and never the secret itself, which must not appear in `ps`-visible
     * output or in any log this line is copied to. One line, after bind and the
     * drop, so a reader can tell what is running, where, and whether it
     * federates, without reading the command line. `writers=` names the drain
     * the loop will use, so a default start is distinguishable from `--writers 0`. */
    int startup_writers = (opts->writers < 0) ? node_effective_cpus() : opts->writers;
    const char *proxy_state = opts->proxy_protocol ? "on" : "off";
    const char *pg_state = (opts->pg_dsn != NULL) ? "on" : "off";
    char pg_host[64] = {0};
    if (opts->pg_dsn != NULL) {
        const char *at = strrchr(opts->pg_dsn, '@');
        const char *hs = at ? at + 1 : strstr(opts->pg_dsn, "://");
        if (hs && !at) hs += 3; else if (!hs) hs = opts->pg_dsn;
        size_t ii = 0;
        while (hs[ii] && hs[ii] != ':' && hs[ii] != '/' && hs[ii] != '?' && ii < sizeof pg_host - 1) {
            pg_host[ii] = hs[ii];
            ii++;
        }
        pg_host[ii] = '\0';
        if (pg_host[0] == '\0') { strncpy(pg_host, "set", sizeof pg_host - 1); }
    } else {
        strncpy(pg_host, "none", sizeof pg_host - 1);
    }
    printf("[observable] startup: version=%s name=%s port=%d secret=%s writers=%d proxy=%s pg=%s pg_host=%s\n",
           IRC_SERVE_VERSION, opts->name, bound, secret_state, startup_writers, proxy_state, pg_state, pg_host);
    /* `sasl=` is the startup line's half of "advertise only what you have": a
     * reader comparing two nodes' startup output can tell which one offers
     * authentication without opening either one's credential file. */
    /* `tls=` is four states and not two, because a node that cannot encrypt and a
     * node that will encrypt but has not been told to require it are different
     * nodes and an operator reading two startup lines must be able to tell them
     * apart:
     *
     *   absent     this build or this node has no certificate. No `tls`, no `sts`,
     *              and STARTTLS is answered 691.
     *   configured a certificate and key loaded and the key MATCHED the
     *              certificate. `tls` is advertised, and `sts` is advertised ONLY
     *              if --tls-port gave this node a secure port -- see the paragraph
     *              below, which is why these two are not always the same state.
     *   insecure   as above, AND --tls-insecure: an unverifiable peer certificate
     *              is accepted. Named here as well as on each link, because this is
     *              the line an operator reads once.
     *   required   as above, and PLAINTEXT client connections are refused at
     *              accept.
     *
     * `tls_port` and `sts_duration` are printed so a reader can check what clients
     * will be told without having to know the formatting rule. A negative tls_port
     * means there is no implicit-TLS listener, and THAT IS WHY `sts` IS NOT
     * ADVERTISED AT ALL ON SUCH A NODE.
     *
     * It used to be advertised with a duration and no port, and this comment used
     * to say that was fine because "the specification makes that key REQUIRED on an
     * insecure connection, so without a secure port `sts` is advertised with a
     * duration only and an insecure client correctly ignores it". The
     * specification's rule is the opposite of "correctly ignores": "If any
     * required part is missing, clients MUST continue as if no STS policy was
     * advertised" -- so the client was not ignoring a policy, it was being told to
     * behave as though this node had none, which is indistinguishable from a node
     * that has no downgrade protection. And `sts` is by definition "incompatible
     * with servers that offer secure connections only via STARTTLS on an insecure
     * port", which is exactly a node with a certificate and no --tls-port.
     *
     * So `sts_duration` here is the value that WOULD be stated, not a promise that
     * one is: a reader comparing two startup lines can tell which node offers the
     * policy by whether tls_port is positive. cap.c's sts_possible() is what
     * withholds the name. */
    {
        const char *tls_state = "absent";

        if (srv->tls != NULL) {
            tls_state = opts->tls_insecure ? "insecure"
                                          : (srv->tls_require ? "required"
                                                             : "configured");
        }
        printf("[observable] server initialized: name=%s epoch=%llu peers=%d "
               "secret=%s secret_source=%s sasl=%s accounts=%s tls=%s tls_port=%d "
               "sts_duration=%u proxy=%s pg=%s pg_host=%s\n",
               opts->name, (unsigned long long)srv->epoch,
               (int)server_link_count(srv),
               secret_state,
               secret_source,
               account_store_count(srv->sasl_store) > 0u ? "loaded" : "none",
               account_store_count(srv->account_store) > 0u ? "loaded" : "none",
               tls_state, server_tls_port(srv),
               (unsigned)srv->sts_duration, proxy_state, pg_state, pg_host);
    }
    return 0;
}

/* The TLS phase: validate and load the certificate between the two binds,
 * then bind the implicit-TLS listener. Still privileged (a root-owned 0600
 * key loads here), before the drop. Returns 0 when TLS is settled -- absent
 * or bound -- 1 on any refusal (already reported). */
static int init_tls(server_t *srv, const node_opts_t *opts)
{
    /* ------------------------------------------------------------------------
     * PHASE 12: TLS, and WHERE it is configured matters more than it looks
     * ------------------------------------------------------------------------
     * Here, between the two binds and before the drop, for two reasons at once:
     * 3.4 forbids a blocking call inside the event loop, and reading a
     * certificate is as blocking as reading a file; AND server_listen_tls()
     * below REFUSES a port it cannot encrypt, so srv.tls has to exist before
     * the TLS listener is bound. Both binds need privilege, so both precede
     * the drop -- which is also what lets a root-owned 0600 key load: after
     * the drop the node is `nobody` and could not open it. (Stores, the secret
     * file and peers stay after the drop; see the drop's comment.)
     *
     * THE ORDER inside this block is load-bearing and each step refuses rather
     * than degrades:
     *
     *   1. The cert/key PAIR is checked before either is opened. Half a
     *      configuration is not a state this binary can be in.
     *   2. tls_backend_node_init() checks the KEY'S PERMISSIONS before loading
     *      anything, so a world-readable key refuses the whole configuration
     *      rather than producing a node that offers a certificate whose private
     *      half is on a shared filesystem.
     *   3. --peer-tls is applied only after the peers exist and only if TLS
     *      exists, and a name that matches no peer is a STARTUP ERROR: a flag that
     *      quietly does nothing on a security option is worse than no flag.
     */
    if ((opts->tls_cert == NULL) != (opts->tls_key == NULL)) {
        fprintf(stderr, "irc-serve: --tls-cert and --tls-key are a pair; "
                        "supplying one is not a configuration this node has\n");
        server_shutdown(srv);
        return 1;
    }
    if (opts->tls_cert != NULL) {
        /* THE KEY'S MODE IS CHECKED BEFORE ANYTHING IS LOADED, and it is a refusal
         * of the whole CONFIGURATION rather than of the file: a node that cannot
         * prove its key is private must not come up offering a certificate, because
         * half-configured TLS that looks configured is the worst of the three
         * states -- an operator reading `tls=configured` would believe in it. */
        if (key_file_is_private(opts->tls_key) != 0) {
            fprintf(stderr, "irc-serve: the TLS private key is readable by group "
                            "or other; refusing to start\n");
            server_shutdown(srv);
            return 1;
        }
        if (tls_backend_node_init(&srv->tls, opts->tls_cert, opts->tls_key,
                                  opts->tls_ca, opts->tls_insecure,
                                  opts->tls_ocsp_staple,
                                  (opts->tls_staple_permissive != 0) ? 0 : 1)
            != 0) {
            /* A CERTIFICATE THAT DID NOT LOAD IS A STARTUP FAILURE, and this is
             * the one configuration error in the phase that is. The reasoning is
             * cap.h's rule applied to the node rather than to a capability: a node
             * that was told to serve TLS and cannot must NOT come up as a node
             * that does not, because "my node has no `sts` in CAP LS" is a thing
             * an operator has to go looking for and "TLS is on and broken" is
             * worse than either. Compare --sasl-store, whose failure is NOT
             * fatal: there, a node without a store refuses every AUTHENTICATE and
             * says so, which is a correct node. Here, a node without a
             * certificate would serve plaintext on the port the operator believes
             * is encrypted. */
            fprintf(stderr, "irc-serve: TLS was configured and could not be "
                            "loaded; refusing to start rather than serving "
                            "plaintext\n");
            server_shutdown(srv);
            return 1;
        }
        srv->tls_require = opts->tls_require;
        srv->sts_duration = opts->tls_sts_duration;
    } else {
        /* Every TLS option without a certificate pair is an ERROR rather than a
         * silent no-op, for the same reason: `--tls-port 6697 --tls-require` on a
         * node with no certificate is a command line that says "this node is
         * encrypted" and is not. --tls-insecure is included in the test because
         * it says the same thing: "accept unverifiable peers" on a node that can
         * have no peers is a configuration an operator believes in and does not
         * have. */
        if (opts->have_tls_port || opts->tls_require != 0 ||
            opts->tls_ca != NULL || opts->tls_sts_duration != 0u ||
            opts->tls_insecure != 0 || opts->tls_ocsp_staple != NULL ||
            opts->tls_staple_permissive != 0) {
            fprintf(stderr, "irc-serve: TLS options were given without "
                            "--tls-cert and --tls-key\n");
            server_shutdown(srv);
            return 1;
        }
        if (opts->ntls_peers > 0) {
            fprintf(stderr, "irc-serve: --peer-tls was given but this node has "
                            "no TLS\n");
            server_shutdown(srv);
            return 1;
        }
    }

    /* THE IMPLICIT-TLS LISTENER, second and after the plain one. Its failure is
     * FATAL rather than a warning, and that is a different decision from the
     * certificate's: an operator who asked for --tls-port has said clients will be
     * encrypted from the first byte, and a node that could not bind that port and
     * said nothing would leave those clients on a plaintext port they were told
     * not to use. A REFUSAL here is the honest answer. The certificate is already
     * loaded above, so the no_tls_configured arm below is unreachable through
     * this binary -- defence in depth, for a future caller that is not main(). */
    if (opts->have_tls_port) {
        if (server_listen_tls(srv, opts->tls_port) != 0) {
            printf("[observable] server startup failed: tls_port=%d reason=%s\n",
                   opts->tls_port,
                   (srv->tls == NULL) ? "no_tls_configured" : strerror(errno));
            server_shutdown(srv);
            return 1;
        }
        printf("[observable] tls_bind: port=%d fd=%d state=LISTENING\n",
               server_tls_port(srv), srv->tls_listen_fd);
    }
    return 0;
}

/* The base init phase: signals, server state, the writer pool, the command
 * surface, and the plaintext listener bind. Returns 0 once the node holds a
 * bound port, 1 on any refusal (already reported). */
static int init_base(server_t *srv, const node_opts_t *opts)
{
    printf("%s initializing...\n", IRC_SERVE_VERSION);

    if (install_handler(SIGTERM, on_stop_signal) != 0 ||
        install_handler(SIGINT, on_stop_signal) != 0 ||
        install_handler(SIGUSR1, on_usr1_signal) != 0) {
        perror("sigaction");
        return 1;
    }
    /* A write to a peer that has already gone must surface as EPIPE from
     * send(), which is what MSG_NOSIGNAL in connection.c relies on. */
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
        perror("signal");
        return 1;
    }

    if (server_init(srv, opts->name) != 0) {
        printf("[observable] server init failed: name=%s reason=invalid_name\n",
               opts->name);
        return 1;
    }
    g_srv_for_stop = srv;
    /* Observable per-line framing/parse output. The node's own [observable]
     * lines are the contract described at the top of this file, so the trace
     * flag is on for the shipped binary. */
    srv->trace = 1;
    srv->proxy_protocol = opts->proxy_protocol;
    /* MT: auto writers (default) leverages the full host, cgroup-aware so a
     * container's limit is honoured. An explicit --writers N is honoured
     * verbatim, 0 keeps the inline drain. */
    int effective_writers = (opts->writers < 0) ? node_effective_cpus() : opts->writers;
    /* MT 2.2 (#241): store the count, then start the pool. A start failure
     * refuses startup rather than degrading silently: writers owned the drain
     * from this point on, so a half-started pool is a node that cannot send. */
    server_set_writer_threads(srv, effective_writers);
    if (server_writers_start(srv) != 0) {
        fprintf(stderr, "irc-serve: writer pool failed to start\n");
        server_shutdown(srv);
        return 1;
    }
    /* The command surface. Phase 2 installed nothing here, which was the
     * honest state of a node with no vocabulary: the loop accepted, framed and
     * parsed and then said nothing at all. This is the assignment rather than a
     * commands_install() helper so that what the shipped binary answers with is
     * visible at the point where it decides it. */
    srv->dispatch = commands_dispatch;

    /* THE PLAIN LISTENER IS BOUND HERE, before the drop (issue #182:
     * parse -> bind plain -> TLS init -> bind TLS -> drop -> load stores ->
     * fed_open -> loop). Binding is the one step that can need privilege -- a
     * low port -- and the TLS listener cannot be bound until the certificate
     * is loaded (server_listen_tls() refuses a port it cannot encrypt), so the
     * TLS configuration is validated and loaded between the two binds, still
     * as root. Stores, the secret file and peers are read after the drop. */
    if (server_listen(srv, opts->port) != 0) {
        printf("[observable] server startup failed: port=%d reason=%s\n",
               opts->port, strerror(errno));
        server_shutdown(srv);
        return 1;
    }
    return 0;
}

/* The parse phase: argv into opts, with --help/usage handled. Returns -1 to
 * proceed, or the process exit code: 0 after --help, 2 after a usage error.
 * (Help exits 0, so 0 cannot mean "proceed" -- hence the sentinel.) */
static int parse_opts(int argc, char **argv, node_opts_t *opts)
{
    int rc = node_parse_args(argc, argv, opts);

    if (rc != 0) {
        if (rc > 0) {
            usage(stdout, argv[0]);
            return 0;
        }
        usage(stderr, argv[0]);
        return 2;
    }
    return -1;
}

/* main() is orchestration only: parse, then base init, then TLS, then the
 * runtime (drop, stores, federation, banner), then the loop. Each phase is a
 * static function above with value-in/value-out shape, so a future unit seam
 * can drive one without a process; main itself only maps phase results to
 * exit codes. Order is load-bearing (see init_tls); do not reorder. */
int main(int argc, char **argv)
{
    node_opts_t opts;
    server_t srv;
    int rc;

    /* Before any output: see the note on line buffering above. */
    setvbuf(stdout, NULL, _IOLBF, 0);

    rc = parse_opts(argc, argv, &opts);
    if (rc >= 0) {
        return rc;
    }
    rc = init_base(&srv, &opts);
    if (rc != 0) {
        return rc;
    }
    rc = init_tls(&srv, &opts);
    if (rc != 0) {
        return rc;
    }
    rc = init_runtime(&srv, &opts);
    if (rc != 0) {
        return rc;
    }
    return run_node(&srv);
}
