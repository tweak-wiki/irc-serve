# irc-serve — distroless runtime image, TLS baked in.
# Build: docker buildx build --platform linux/amd64,linux/arm64 -t ghcr.io/tweak-wiki/irc-serve:dev .
# Builder and base track the same Debian release (bookworm = debian12) so the
# libssl/libcrypto copied below match the runtime loader.

FROM debian:bookworm-slim AS builder
RUN apt-get update -qq \
 && apt-get install -y --no-install-recommends build-essential cmake libssl-dev ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY . /src
RUN cmake -S /src -B /src/build -DCMAKE_BUILD_TYPE=Release -DWITH_TLS=ON -DBUILD_TESTING=OFF \
 && cmake --build /src/build --parallel "$(nproc)" \
 && mkdir -p /runtime/lib \
 && ldd /src/build/src/irc-serve | grep -E 'libssl|libcrypto' | sed 's/.*=> \([^ ]*\).*/\1/' | xargs cp -Lt /runtime/lib \
 && cc -O2 -static -o /runtime/health-check /src/src/health_check.c 2>/dev/null || cc -O2 -o /runtime/health-check /src/src/health_check.c \
 && /src/build/src/irc-serve --help >/dev/null # builder stage verify, not runtime health

FROM gcr.io/distroless/cc-debian12
LABEL org.opencontainers.image.source="https://github.com/tweak-wiki/irc-serve"
COPY --from=builder /src/build/src/irc-serve /usr/local/bin/irc-serve
COPY --from=builder /runtime/health-check /usr/local/bin/health-check
COPY --from=builder /runtime/lib/* /usr/lib/
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
USER 65532:65532
EXPOSE 6667 6697
ENTRYPOINT ["/usr/local/bin/irc-serve"]
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s CMD ["/usr/local/bin/health-check", "127.0.0.1", "6667"]
