# PAS relay. Multi-stage: compile with the Rust toolchain, run on distroless (no shell).
# Builds natively on prajnode (aarch64); also builds on amd64.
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
COPY --from=build /src/target/release/pas /usr/local/bin/pas
# A new named volume copies this directory, so the database dir is writable by nonroot (65532).
COPY --from=build --chown=65532:65532 /out/data /data
ENV PAS_BIND=0.0.0.0:8080 PAS_DB_PATH=/data/pas.db PAS_BACKUP_DIR=/data/backups
EXPOSE 8080
USER nonroot
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/usr/local/bin/pas", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/pas"]
