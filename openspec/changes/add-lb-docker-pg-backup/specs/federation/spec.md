# Federation (delta: multi-host HA + LB separation)

## ADDED Requirements

### Requirement: LB-independent mesh

`VIP` and `FEDERATE` addresses SHALL be disjoint; peers SHALL dial backends directly so the mesh spans hosts without the LB.

#### Scenario: VIP not a peer
- **WHEN** an operator configures `--peer NAME,HOST,PORT` and a `VIP:6667` for clients
- **THEN** no `HOST:PORT` equal to the `VIP` ever appears as a peer; a check (`check-vip-not-peer.sh`) fails if it does, and `deploy/lb/*.conf` examples keep streams `6667` separate from peer `HOST:PORT`s.

#### Scenario: Peers across hosts
- **WHEN** nodes run on distinct hosts (compose services `irc-a:6667` or `host-b:6697` or k8s DNS `irc-serve-0.irc-serve:6667`)
- **THEN** each pair is configured in one direction `usage/spec.md` `one-direction dialing` and the mesh forms the same as on one host (same `FEDERATE` handshake `INIT->ESTABLISHED`, same `SBURST` replace `burst.h:361`).

### Requirement: Cross-host HA (N-1)

The mesh SHALL stay available for clients via the `VIP` when one host is down; channel state SHALL fail-closed per channel rather than whole-mesh.

#### Scenario: Host down, VIP still serves
- **WHEN** one host (and its `irc-*` nodes) is down while `VIP` `least_conn` has healthy backends
- **THEN** new `VIP` clients still register and `JOIN`/`PRIVMSG` on owned channels, and existing `VIP` clients on healthy hosts stay connected; only actions that must route to the down origin are refused `437` `channel.h:94` locally-orphaned, not dropped globally.

#### Scenario: Restart and resync
- **WHEN** the down host's node restarts and its peer links re-establish
- **THEN** `fed_burst_send()` replaces the rejoining peer's view atomically at `SBURSTE` and `dedup` `dedup.c:178` converges, with no operator step beyond the link re-dial.

### Requirement: DNS re-resolution on retry

Peer hostnames SHALL be re-resolved on the retry tick so compose/k8s DNS changes heal without a node restart.

#### Scenario: Re-resolve at T7
- **WHEN** a peer `T7` dial is due `link.h:88` `retry_at_ms` with `retries`/`gave_up` backoff `IRC_FED_RETRY_BASE_MS/MAX_MS` `link.h:133`
- **THEN** the dial re-`getaddrinfo`s `HOST` off-loop and dials the fresh address; a transient DNS race that changes a container IP is healed on the next backoff.

### Requirement: Retry budget visibility

A link that exhausts its retry budget SHALL be observable and reset only by operator action, unless the HA profile disables the budget.

#### Scenario: Exhausted reported
- **WHEN** a peer exceeds `IRC_FED_RETRY_BUDGET` `link.h:145`
- **THEN** the node logs `link_retry_exhausted` and the peer stays `INIT` until `fed_link_reset()`/restart; the `HA` multi-host profile may run indefinite capped backoff instead (documented, off default, never auto-resets `gave_up` without a signal).

## MODIFIED Requirements

### Requirement: Link lifecycle

Links SHALL authenticate fail-closed and recover with backoff, and `fed_close()` SHALL restore dispatch unconditionally.

#### Scenario: Close/reopen
- **WHEN** `fed_close()` runs with any saved dispatch including NULL
- **THEN** dispatch is restored unconditionally, so reopening never wraps the hook in itself — peers on different hosts close/reopen the same way as on one host.

#### Scenario: Weak secret
- **WHEN** the node is configured with a secret under 16 bytes (outside tests)
- **THEN** startup refuses with `link_open_refused: reason=SECRET_SHORT` — a warning alone is not enough.

#### Scenario: Plaintext peer auth
- **WHEN** a peer is TLS-required and `FEDERATE` arrives on plaintext
- **THEN** the handshake is refused rather than authenticating in the clear.
