# Server core (delta: LB)

## ADDED Requirements

### Requirement: PROXY protocol ingress

The accept path SHALL optionally recover the real client address from a `PROXY protocol` header before the connection enters the loop.

#### Scenario: Flag-gated parse
- **WHEN** `--proxy-protocol` is given and a new `TCP` connection arrives
- **THEN** the first bytes are parsed as `PROXY v1` (`PROXY TCP4 ...\r\n` / `TCP6`) or `v2` binary; `inet_pton` validates the address; on success `c->host` is set to the proxied source and the connection proceeds; on malform or timeout (`~2s`) the connection closes without being registered.

#### Scenario: Fail-closed default
- **WHEN** `--proxy-protocol` is not given
- **THEN** the accept path never consumes a `PROXY` prefix and never overrides `c->host`; any `PROXY` string is a regular IRC line handled by the parser.

#### Scenario: Observable host
- **WHEN** a proxied client registers (`NICK`/`USER` -> `001` `RPL_WELCOME <nick>!<user>@<host>`)
- **THEN** `@host` is the proxied source, and `353` `host-in-names` renders that host for other members on the same capability negotiation.

