FROM rust:1-bookworm AS rust
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY tests/live_round_trip.rs ./tests/live_round_trip.rs
RUN cargo build --locked --release \
    && cargo test --locked --release --test live_round_trip --no-run \
    && find target/release -type f -name 'live_round_trip-*' \
       -executable -exec cp {} /live-round-trip \; \
    && test -x /live-round-trip

FROM node:22-bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates chromium openssl \
    && rm -rf /var/lib/apt/lists/* \
    && npm install --global @bitwarden/cli@2025.12.0 puppeteer-core@24.31.0 selfsigned@3.0.1 \
    && npm cache clean --force
COPY --from=rust /build/target/release/mirrorvault /usr/local/bin/mirrorvault
COPY --from=rust /live-round-trip /usr/local/bin/live-round-trip
COPY tests/docker/run.mjs /opt/run.mjs
ENTRYPOINT ["node", "/opt/run.mjs"]
