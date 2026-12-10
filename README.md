<h1 align="center">irc-serve</h1>

<p align="center"><strong>Federated IRC server in C11, with no required dependencies</strong></p>

<p align="center">
  <a href="https://github.com/tweak-wiki/irc-serve/actions/workflows/ci.yml"><img src="https://github.com/tweak-wiki/irc-serve/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue.svg" alt="License: AGPL-3.0"></a>
  <a href="CMakeLists.txt"><img src="https://img.shields.io/badge/C-C11-00599B.svg" alt="C11"></a>
</p>

irc-serve is an IRC server where running more than one node is a configuration change, not a rewrite. Nicks are scoped per server (`nick@server`), channels are owned by the node that created them, and nodes resync roster and state over a `SBURST` protocol when links form. It drains writes on writer threads by default (auto — effective CPUs, cgroup-aware; `--writers 0` selects the single-threaded inline drain, `--writers N` an exact count).

## Get started

Download the tarball for your platform from the
[releases page](https://github.com/tweak-wiki/irc-serve/releases):

- **Linux x64:** `irc-serve-1.0.5-linux-amd64.tar.gz`
- **macOS ARM64:** `irc-serve-1.0.5-darwin-arm64.tar.gz`

```sh
tar xzf irc-serve-1.0.5-linux-amd64.tar.gz
cd irc-serve-1.0.5-linux-amd64

# integrity: checks every asset against the aggregated list
sha256sum -c SHA256SUMS

# authenticity: the tarball was built by GitHub Actions, provably
gh attestation verify irc-serve-1.0.5-linux-amd64.tar.gz --owner tweak-wiki

./irc-serve 6667
```

Or Docker (`ghcr.io/tweak-wiki/irc-serve`, distroless, non-root, TLS baked in):

```sh
docker pull ghcr.io/tweak-wiki/irc-serve:1.0.5
docker run -p 6667:6667 -p 6697:6697 ghcr.io/tweak-wiki/irc-serve:1.0.5
```

Each release is tagged `latest`, `1.0.5`, `1.0`, and `1`; pre-releases ship
only their exact version, never `latest`.

> [!NOTE]
> **Linking nodes?** Peers must run the exact same version — the `FEDERATE`
> handshake refuses anything else. A mixed-version mesh never forms a link.

Or build from source (CMake 3.20+, a C11 compiler, nothing else):

```sh
git clone https://github.com/tweak-wiki/irc-serve.git
cd irc-serve
cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

## Why irc-serve?

- **Federation is the data model:** per-server nick scoping means no cluster-wide lock; origin-owned channels mean a join on a remote channel costs one message, not a roster sync
- **One dispatch path:** a line from a client and a line from a peer differ only by a field on the connection
- **Refuse, don't queue:** a node never applies a channel change it cannot route to that channel's origin — it answers `437`, and the disagreement clears on the next resync
- **No dependencies:** the default build links libc and pthread only; TLS is the one optional extra
- **Tested on the wire:** 161 tests asserting bytes, return values, and state transitions, plus a live two-node staging mesh for everything federated
- **Strict C11:** three compilers, zero warnings, ASan/UBSan/LeakSanitizer clean

## Status

| | |
|---|---|
| Tests | **161 passing, 0 skipped**, 0 failing |
| Warnings | **0**, on gcc 16, upstream Clang 23 and Apple clang 21 (`-Weverything`), Release **and** Debug |
| Sanitizers | ASan + UBSan clean locally; **ASan + LeakSanitizer + UBSan clean on Linux** |
| Code scanning | **0 open alerts** (CodeQL) |
| Language | strict C11, **no required third-party libraries**; TLS (`-DWITH_TLS=ON`) adds the optional one |
| Size | ~54,900 lines of C (`src/` only) |

A green suite means every test did what it says it does. It is **not** a
coverage claim — see [docs/SPEC_TRACKING.md](docs/SPEC_TRACKING.md) for
per-feature status. It does **not** mean hardened for the open internet —
see the limits below and [SECURITY.md](SECURITY.md).

## FAQ

### How do I link two nodes?

Give each node a name and a shared secret, and declare the peer on one side only:

```sh
# node A only listens -- it will accept an inbound peer
./build/src/irc-serve 6667 --name irc.a --secret shared

# node B declares A as its peer and dials it
./build/src/irc-serve 6668 --name irc.b --secret shared \
  --peer irc.a,127.0.0.1,6667
```

Both print `link_established` once the link is up, then exchange `SBURST`
resyncs. If both nodes list each other, both dial and each rejects the
other's inbound claim with `NAME_IN_USE`, leaving no link.

### What happens when a node restarts?

The survivor purges that origin's roster entries, renders one `QUIT` per
departed nick to local members sharing a channel with them, and redials:
fast (one ladder below the retry base) after a clean `SHUTDOWN`, on the
backoff ladder after a silent death. The re-linking node bursts its full
state, which **replaces** what the survivor holds — a resync never merges.

### Do clients need anything special for a mesh?

No. Nicks stay bare: a `PRIVMSG` to a nick held on another node routes to
its holder, and `nick@server` works wherever a nick does. `WHOIS` answers
for remote nicks; `NAMES` shows remote members with their `+o`/`+v` sigils.

### Is there TLS?

As an optional build (`-DWITH_TLS=ON`, the only third-party dependency):
implicit TLS on its own port (6697 by convention), `STARTTLS` on plaintext,
peer links that can require TLS, and an `sts` policy. Peer certificates are
checked against stapled OCSP, failing closed. The default build is plaintext
only and answers `STARTTLS` with `691`.

### Which IRCv3 capabilities?

`multi-prefix`, `message-ids`, `account-tag`, `account-notify`,
`extended-join`, `userhost-in-names`, `setname`, `echo-message`,
`standard-replies`, `away-notify`, `batch`, `labeled-response`,
`invite-notify`, `tls`, `sts`, SASL PLAIN, and `message-tags` with `TAGMSG`
relay. See [docs/SPEC_TRACKING.md](docs/SPEC_TRACKING.md) for the full matrix.
There is no official server-side conformance suite; coverage is hand-written
tests against spec text.

### Why no NickServ or IRCop?

Scope. There is no operator model (`CHOPER` answers `464`, `KILL` answers
`421`) and no services: accounts exist but are operator-created by editing a
file, and `REGISTER` is refused `482`. Account state is per node and
deliberately does not cross a link.

### How far does it scale?

Accepted ceiling: `FD_SETSIZE` (1024) descriptors per node — every accept
and dial site rejects above it rather than truncating. Channels have a
per-connection join cap (`405`); connections have a flood token bucket
(`417`). There is no global connection-rate limit.

### Where is the protocol documented?

[docs/SERVER_DESIGN.md](docs/SERVER_DESIGN.md) is the architecture and the
phase plan. [docs/RFC2812_CONFORMANCE.md](docs/RFC2812_CONFORMANCE.md) lists
every numeric and what this node does with each one.

## Performance

Measured on loopback on an Apple M4 Mac, 50 clients on one channel:

| Load | `--writers 0` (inline) | auto (`--writers N` exact) |
|---|---|---|
| 50 × 40 msgs (100k deliveries) | 5.4M deliveries/sec, all delivered | 1.6M/sec, all delivered |
| 50 × 200 burst (500k deliveries) | sheds 21/50 readers (queues trip caps) | 1.9M/sec, all delivered |

The inline drain is faster unloaded; threads absorb bursts the loop alone
must shed. That tradeoff is why 2 is the default: availability first.
Reproduce with `tests/benchmark/bench_writer_drain.c` (drain oracle) and a
burst script; per-line parse cost is ~0.3µs (`bench_throughput`).

## Not implemented, and why

Deliberate scope decisions, each documented where it is excluded:

| Missing | Why |
|---|---|
| Services (NickServ, ChanServ) | none, see above; `REGISTER` refused `482` |
| Operator (IRCop) model | none; `CHOPER`/`KILL`/`KNOCK` refused by design |
| Account federation | per-node registries would disagree; `+account` does not cross a link |
| `chathistory` | needs per-client history, which conflicts with §2.2's disposal rule |
| `JOIN 0` (part-all) | answered `403`; the bulk-leave special case is not implemented |
| User `MODE <nick>` | answered `403`; user modes are not implemented |
| WebSocket transport | a second `core/transport.h` implementation, not written |
| `sasl-3.2` (SCRAM/EXTERNAL) | authentication mechanisms beyond PLAIN, not built |
| epoll | the `FD_SETSIZE` ceiling is accepted instead |
| Inbound mTLS / CRL revocation | the node never asks clients for certificates; peer revocation uses stapled OCSP only |
| `oper-tag`, `account-extban` | blocked on subsystems that do not exist |
| Cross-server `TAGMSG` | relayed to channel members with `message-tags` only; no forward, sender excluded |

Client-only IRCv3 specs (`react`, `typing`, `reply`) are N/A for a server;
the server half (`TAGMSG` relay, `msgid` stamping) is implemented. There is
no official IRCv3 conformance suite, so IRCv3 support here is hand-written
tests against spec text.

## Development

```sh
make local-ci        # strict flags + full suite, one compiler
make gate            # 3 compilers x Release/Debug x WITH_TLS ON/OFF + ASan
```

Branch from `main`, keep the suite green, assert on observable behaviour
(bytes, return values, state transitions) — never struct fields. No
`sleep()` in tests; no platform-specific assertions. Full rules:
[CONTRIBUTING.md](CONTRIBUTING.md).

| Document | Contents |
|---|---|
| [`docs/SERVER_DESIGN.md`](docs/SERVER_DESIGN.md) | Architecture and the phase plan. Start here. |
| [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md) | Branching, what `main` enforces, runner setup, rollback |
| [`docs/SPEC_TRACKING.md`](docs/SPEC_TRACKING.md) | Per-feature status against RFC 1459 / 2812 / IRCv3 |
| [`docs/RFC2812_CONFORMANCE.md`](docs/RFC2812_CONFORMANCE.md) | Every numeric, what this node does with each one and why |
| [`docs/DEPLOY.md`](docs/DEPLOY.md) | Staging/stable slots, the deploy workflow, sudoers allowlist |
| [`SECURITY.md`](SECURITY.md) | Threat model, what TLS does and does not cover |

## Layout

```
src/core/         message, connection, server_*, poll_loop, reply, channel,
                  chan_verbs*, commands_*, fanout_*, cap, batch, resume, strtab
src/federation/   link*, dispatch, encode, burst, dedup, verbs*, state,
                  membership, tick, departure, advertise, notify, nickreg
src/              node_main, ircv3_tags, sasl_framework, account_store, tls_*
tests/            integration, federation, protocol, compliance, contracts,
                  fuzz, benchmark, harness
docs/             SERVER_DESIGN, DEVELOPMENT, SPEC_TRACKING, RFC2812_CONFORMANCE,
                  DEPLOY, STATS
openspec/specs/  channels, auth, messaging, federation, tls, server-core,
                  threading, usage
packaging/        systemd units, debian, arch, homebrew
```

## License

[AGPL-3.0](LICENSE). See [`NOTICE`](NOTICE) for attribution requirements.

## Credits

- [RFC 1459](https://datatracker.ietf.org/doc/html/rfc1459),
  [RFC 2812](https://datatracker.ietf.org/doc/html/rfc2812) — the protocol
- [IRCv3](https://ircv3.net/) and
  [modern.ircdocs.horse](https://modern.ircdocs.horse/) — current specification
