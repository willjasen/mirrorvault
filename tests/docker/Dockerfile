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
    && apt-get install -y --no-install-recommends ca-certificates chromium curl openssl unzip xauth xvfb \
    && rm -rf /var/lib/apt/lists/* \
    && npm install --global @bitwarden/cli@2025.12.0 puppeteer-core@24.31.0 selfsigned@3.0.1 \
    && npm cache clean --force
ARG BITWARDEN_EXTENSION_VERSION=2025.12.0
ARG BITWARDEN_EXTENSION_SHA256=05995be5922ee1322b62d7c3d6f98f8e39217f37bed598f210d8c533cd3493b7
RUN curl -fsSL "https://github.com/bitwarden/clients/releases/download/browser-v${BITWARDEN_EXTENSION_VERSION}/dist-chrome-${BITWARDEN_EXTENSION_VERSION}.zip" \
        -o /tmp/bitwarden-chrome.zip \
    && printf '%s  %s\n' "${BITWARDEN_EXTENSION_SHA256}" /tmp/bitwarden-chrome.zip | sha256sum -c - \
    && mkdir -p /opt/bitwarden-extension \
    && unzip -q /tmp/bitwarden-chrome.zip -d /opt/bitwarden-extension \
    && rm /tmp/bitwarden-chrome.zip
COPY --from=rust /build/target/release/mirrorvault /usr/local/bin/mirrorvault
COPY --from=rust /live-round-trip /usr/local/bin/live-round-trip
COPY tests/docker/run.mjs /opt/run.mjs
RUN chown -R node:node /opt/run.mjs /work 2>/dev/null || true
ENV TMPDIR=/tmp
USER node
ENTRYPOINT ["sh", "-c", "Xvfb :99 -screen 0 1280x1024x24 -nolisten tcp >/tmp/xvfb.log 2>&1 & exec env DISPLAY=:99 node /opt/run.mjs"]
