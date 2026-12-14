FROM rust:1-bookworm AS rust-builder

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src/ src/
RUN cargo build --release --locked

FROM node:22-bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        openssl \
        python3 \
    && rm -rf /var/lib/apt/lists/*

RUN npm install --global @bitwarden/cli

COPY --from=rust-builder /build/target/release/mirrorvault /usr/local/bin/mirrorvault

RUN bw --version >/dev/null \
    && mirrorvault --help >/dev/null

WORKDIR /app
COPY scripts/web_frontend.py /app/scripts/web_frontend.py
COPY scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 755 /usr/local/bin/docker-entrypoint.sh \
    && mkdir -p /state /exports /run/mirrorvault \
    && chown -R node:node /state /exports /run/mirrorvault \
    && chmod 755 /state /exports /run/mirrorvault

ENV HOME=/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    BITWARDENCLI_APPDATA_DIR=/state \
    MIRRORVAULT_OUTPUT_DIR=/exports \
    MIRRORVAULT_TEMP_DIR=/run/mirrorvault/temp \
    MIRRORVAULT_KEY_DIR=/run/mirrorvault/keys \
    MIRRORVAULT_CLI=/usr/local/bin/mirrorvault

EXPOSE 8765

USER node
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["python3", "scripts/web_frontend.py", "--host", "0.0.0.0", "--port", "8765"]
