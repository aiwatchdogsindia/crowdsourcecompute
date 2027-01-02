# Hardened multi-stage self-hosting container for CrowdsourceCompute Hub
# Supports both local SQLite WAL (/app/data) and PostgreSQL (DATABASE_URL),
# plus optional manifests (/app/projects) and custom SPA frontend (/app/web/dist).

FROM rust:1.100.1-bookworm AS builder

# Pass `--build-arg CARGO_FEATURES=--no-default-features` for a SQLite-only image with zero sqlx/Postgres code.
ARG CARGO_FEATURES=""

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src/ ./src/

RUN cargo build --release --locked --bin crowdsourcecompute ${CARGO_FEATURES} \
    && /app/target/release/crowdsourcecompute --version

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl jq \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

ENV CSC_ENV=production \
    CSC_DB_PATH=/app/data/crowdsourcecompute.db \
    CSC_MANIFESTS_DIR=/app/projects \
    CSC_HOST=0.0.0.0 \
    PORT=8787 \
    RUST_LOG=info,crowdsourcecompute=info,sqlx=warn

COPY --from=builder --chown=root:root /app/target/release/crowdsourcecompute /usr/local/bin/crowdsourcecompute
COPY --chown=root:root LICENSE /app/LICENSE

RUN groupadd --gid 1000 csc \
    && useradd --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin csc \
    && mkdir -p /app/data /app/projects /app/web \
    && chown -R csc:csc /app/data \
    && chmod 0700 /app/data

USER csc

EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD sh -c 'curl -fsS --connect-timeout 2 --max-time 3 "http://127.0.0.1:${PORT:-8787}/health" | grep -Eq "\"db_ok\":true.*\"status\":\"ok\"|\"status\":\"ok\".*\"db_ok\":true"'

CMD ["crowdsourcecompute", "serve", "--host", "0.0.0.0"]
