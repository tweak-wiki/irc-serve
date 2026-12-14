# Distribution (delta: LB + Docker)

## ADDED Requirements

### Requirement: Single VIP via L4 LB

The project SHALL document and test a single exposed endpoint behind an `L4` `TCP` load balancer while the `FEDERATE` mesh stays direct.

#### Scenario: Stream, not http
- **WHEN** an operator puts a `VIP:6667` in front of `N` `irc-serve` nodes
- **THEN** the examples use `L4` stream (`nginx stream{}` / `caddy-l4` / `haproxy mode tcp`), never `http` `reverse_proxy`; the `FEDERATE` links dial backends directly, never the `VIP`.

#### Scenario: PROXY mode documented
- **WHEN** `--proxy-protocol` is off (default)
- **THEN** a `PROXY` prefix is treated as a plain line (and refused), and `c->host` stays the observed `getpeername` `server_conns.c:49`; when `on`, the first bytes must be `PROXY v1/v2` and `c->host` becomes the proxied source on success, else the connection closes fail-closed.

### Requirement: Docker compose + health shape

The distroless image SHALL stay minimized and gain a compose shape plus a `TCP` health that a `LB` can probe.

#### Scenario: Minimized image
- **WHEN** the image builds
- **THEN** it remains distroless `cc-debian12` bookworm multi-stage with builder `libssl` copy, non-root `65532`, `EXPOSE 6667 6697`, exec `ENTRYPOINT`, pinned bases, `linux/amd64,arm64` via `buildx` with `SBOM`+`provenance`, size bound checked.

#### Scenario: TCP health
- **WHEN** the image runs or `docker compose` is used
- **THEN** `HEALTHCHECK` is a `TCP` dial to `6667` (not `--help`), compose `healthcheck:` mirrors it, and an `LB` `proxy_timeout` example covers IRC idle `600s`.

#### Scenario: Compose shape
- **WHEN** `docker-compose.yml` is present
- **THEN** it brings `lb + irc-a/b/c` federated (one-direction `--peer`) and `cgroup --cpus` writers honoured `node_opts.c:32`, verifiable by `docker compose config` and `writers=<limit>` startup line.

## MODIFIED Requirements

### Requirement: Release artifacts

Each stable release SHALL ship binary tarballs for every supported platform, named and laid out per convention, and the container image SHALL carry `SBOM` + provenance.

#### Scenario: Asset matrix
- **WHEN** a `v*` tag is pushed
- **THEN** the release carries `irc-serve-<ver>-<os>-<arch>.tar.gz` for linux-amd64, linux-arm64, darwin-arm64 — GOOS-GOARCH spellings (`amd64`, not `x64`; `darwin`, not `macos`), dash-separated, no vendor string, no TLS qualifier (TLS is always on — see TLS surface).

#### Scenario: Tarball contents
- **WHEN** a user extracts a tarball
- **THEN** it yields one prefixed directory `irc-serve-<ver>-<os>-<arch>/` containing the `irc-serve` binary, LICENSE, NOTICE, and README.md — never a bare binary polluting cwd.

#### Scenario: TLS is not a variant
- **WHEN** any release binary is built
- **THEN** TLS is compiled in (links libssl/libcrypto); there is no `tlsOFF`/`tlsON` matrix. Upstream TLS variants are extinct (Caddy, Prometheus, etcd ship one binary); the OFF build survives only as a CI cell proving the zero-dependency claim, never as a release artifact.

#### Scenario: Version truth
- **WHEN** a release binary runs `--help` or registers
- **THEN** the first line / 002 / 004 report exactly the release tag (`irc-serve-1.0.0` for tag `v1.0.0`); CI fails on mismatch (`test_version_truth`).

#### Scenario: Container provenance
- **WHEN** the release publishes the container to `ghcr.io/tweak-wiki/irc-serve`
- **THEN** the image carries `SBOM` and Sigstore provenance verifiable with `gh attestation verify`, alongside the tarball `SHA256SUMS`.
