# Docker

## Quickstart

```sh
docker compose up -d --build
docker compose ps
# single VIP: clients connect to localhost:6667 (lb -> irc-a/b/c)
printf "NICK alice\r\nUSER alice 0 * :Alice\r\n" | nc localhost 6667 | head -20
# cgroup writers proof
docker run --cpus 2 ghcr.io/tweak-wiki/irc-serve:dev --help
# or: docker compose run --cpus 2 irc-a --name irc.test --secret file
# startup line shows writers=2 not host count
```

## Images

`Dockerfile` is distroless `cc-debian12` multi-stage, pinned bookworm builder `libssl` copy, `USER 65532`, `EXPOSE 6667 6697`, `exec` entrypoint, `HEALTHCHECK` `TCP` via `/usr/local/bin/health-check` (builder `RUN` verifies `--help`). Multi-arch `linux/amd64,arm64` via `docker buildx` `release.yml` with `SBOM`+`provenance` `ghcr.io/tweak-wiki/irc-serve:1.0.5`.

## Compose shapes

- `docker-compose.yml`: single-host `lb (nginx stream least_conn proxy_timeout 600s)` + `irc-a/b/c` federated one-direction `--peer` (`usage/spec.md` one-direction dialing), each `healthcheck` `TCP` `health-check`.
- `docker-compose.multi-host.yml`: per-host example listing other hosts' DNS (`host-b:6667`), not `VIP`. `FEDERATE` `HOST:PORT` is the backend `HOST:PORT`; re-resolved on `T7` `link.h:88`.

## LB

`deploy/lb/nginx.stream.conf` / `haproxy.cfg` / `caddy-l4.json` + `deploy/lb/README.md` topology. `VIP:6667` client-only, `FEDERATE` direct. Use `--proxy-protocol` when `LB` `send-proxy` is on.

## Check

```sh
./scripts/check-compose.sh # validates `docker compose config` renders + healthcheck exists
./scripts/check-vip-not-peer.sh
hadolint Dockerfile
docker images ghcr.io/tweak-wiki/irc-serve:dev --format "{{.Size}}"
```
