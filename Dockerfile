# PAS relay. Multi-stage: compile with the Rust toolchain, run on distroless (no shell).
# Builds natively on amd64 and arm64.
FROM rust:1-slim-bookworm AS build
WORKDIR /src
# Cache dependencies: build once with a stub main, then with the real source.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && touch src/lib.rs \
 && cargo build --release --locked && rm -rf src target/release/deps/pas-* target/release/deps/libpas-* target/release/.fingerprint/pas-*
COPY migrations migrations
COPY template template
COPY src src
# COPY keeps old mtimes; touch so cargo rebuilds over the stub.
RUN touch src/main.rs src/lib.rs && cargo build --release --locked && mkdir -p /out/data/backups

FROM gcr.io/distroless/cc-debian12:nonroot
# PAS_USER=root suits hosts that mount volumes owned by root (Fly, Render): PAS starts as
# root, hands /data to uid 65532, and drops to it before serving. Default: never root.
ARG PAS_USER=nonroot
LABEL org.opencontainers.image.title="PAS relay" \
      org.opencontainers.image.description="A memory you own, shared with your personal agents" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /src/target/release/pas /usr/local/bin/pas
# A new named volume copies this directory, so the database dir is writable by nonroot (65532).
COPY --from=build --chown=65532:65532 /out/data /data
# Listens on $PORT when the host sets it (Railway, Render), else 8080. PAS_BIND overrides both.
ENV PAS_DATA_DIR=/data PAS_DB_PATH=/data/pas.db PAS_BACKUP_DIR=/data/backups
EXPOSE 8080
USER ${PAS_USER}
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/usr/local/bin/pas", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/pas"]
