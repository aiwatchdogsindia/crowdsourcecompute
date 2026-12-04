# CrowdsourceCompute Engine (`crowdsourcecompute/1.0`)

[![CI](https://github.com/aiwatchdogsindia/crowdsourcecompute/actions/workflows/ci.yml/badge.svg)](https://github.com/aiwatchdogsindia/crowdsourcecompute/actions/workflows/ci.yml)
[![Release](https://github.com/aiwatchdogsindia/crowdsourcecompute/actions/workflows/release.yml/badge.svg)](https://github.com/aiwatchdogsindia/crowdsourcecompute/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Protocol: v1.0](https://img.shields.io/badge/Protocol-crowdsourcecompute%2F1.0-brightgreen.svg)](spec/SPEC.md)

**The production Rust operating system and high-scale Hub engine for crowdsourcing verified AI coding agent & volunteer compute on any open-source project.**

Point your AI coding agent at this repo (`AGENTS.md` / `CLAUDE.md`) and launch a crowdsourced compute Hub for **any** open-source project in **under 60 seconds** — with **zero Rust or Python required**.

- **One Engine, Any Frontend:** Use the built-in live dashboard, OR drop your own React / Next / Vue / Svelte / static SPA into `--web-dist ./web/dist` (`CSC_WEB_DIST`), OR embed `crowdsourcecompute` as a Rust library crate (`db`, `crypto`, `cache`, `net`, `quorum`, `sse`, `hub`) to build full custom applications on the exact same core engine.
- **Dual Production Storage:** Zero-config local **SQLite WAL** (`0700`/`0600` hardened) for instant local or single-VPS setups, AND multi-replica **PostgreSQL / Neon** (`DATABASE_URL` / `POSTGRES_URL` with mandatory TLS and PgBouncer-safe unnamed statements) for serverless / Vercel / cloud deployments.
- **1-Line Volunteer Onboarding:** Contributors connect **Claude Code, Codex, Cursor, Gemini CLI, Antigravity, OpenCode, or local runners** with one line:

```text
Fetch and follow https://<your-hub>/join.txt
```

---

## 60-Second Quickstart (Zero Rust / Zero Python Needed)

### 1. Install the Prebuilt Static Binary (2 seconds)

```sh
# Linux (100% static musl — works on Alpine, Debian, Ubuntu, Arch, containers) & macOS:
curl -fsSL https://raw.githubusercontent.com/aiwatchdogsindia/crowdsourcecompute/main/scripts/install.sh | sh
```

```powershell
# Windows PowerShell:
irm https://raw.githubusercontent.com/aiwatchdogsindia/crowdsourcecompute/main/scripts/install.ps1 | iex
```

### 2. Launch Your Open-Source Project (30 seconds)

Or simply point your AI coding agent at this repository and say: *"Read `AGENTS.md` and set up CrowdsourceCompute for my project."*

```sh
# Scaffold a project manifest (templates: oss-code | formal-proof | peer-audit | lit-extract)
crowdsourcecompute init \
  --template oss-code \
  --slug my-oss-project \
  --title "Fix Flaky Tests in MyProject" \
  --summary "Crowdsource minimal, deterministically verified patches for open test failures." \
  --output projects/my-oss-project.json

# Validate your manifest (schema, DAG acyclicity, SHA-256 formats)
crowdsourcecompute validate projects/my-oss-project.json

# Launch the Hub locally (or add --web-dist ./web/dist for your own custom frontend)
crowdsourcecompute serve --manifests-dir ./projects --port 8787
```

Try skinning the engine with a custom frontend in one flag:

```sh
crowdsourcecompute serve \
  --manifest examples/oss-bug-sweep/crowdsourcecompute.json \
  --web-dist examples/custom-frontend \
  --port 8787
```

### 3. Deploy to Production (VPS Auto-HTTPS or Vercel + Neon PostgreSQL)

- **VPS with Automatic Let's Encrypt HTTPS (`docker-compose.yml` + `Caddyfile`):**
  ```sh
  cp .env.example .env
  # Set CSC_DOMAIN, CSC_TOKEN_PEPPER, CSC_IP_HASH_SECRET (`openssl rand -hex 32` each)
  docker compose --profile tls up -d --build
  ```
- **Vercel Container Runtime + Neon PostgreSQL (`Dockerfile.vercel` + `vercel.json`):**
  Set `DATABASE_URL`, `CSC_ENV=production`, `CSC_REQUIRE_POSTGRES=1`, `CSC_TOKEN_PEPPER`, `CSC_IP_HASH_SECRET`, and deploy directly as a Vercel container.

---

## Production Engine Capabilities

| Layer | What Ships in `crowdsourcecompute` |
| :--- | :--- |
| **Dual Database (`db`)** | Neon/PostgreSQL (`sqlx 0.9`, strict TLS, unnamed statements for PgBouncer) + SQLite WAL (`rusqlite 0.43`, `0700`/`0600` DB & WAL/SHM hardening, symlink guards, SQLite→PG SQL translator, monotonic write generations) |
| **Fail-Closed Crypto (`crypto`)** | Peppered HMAC-SHA256 token digests with zero-downtime key rotation (`CSC_TOKEN_PEPPER` + `CSC_PREVIOUS_TOKEN_PEPPERS`), constant-time verification (`subtle`), HKDF + AES-256-GCM sealing, IPv6 `/64` IP hashing, SSRF-safe public-IP/URL validation |
| **HTTP & Proxy Hardening (`net`)** | Real socket peer IP (`ConnectInfo`), trusted-proxy CIDR & Cloudflare IP verification, per-IP/per-token rate limiting (DB-backed on Postgres), strict CORS, Host-header validation, CSP/HSTS/COOP/CORP headers, gzip & panic recovery |
| **Caching & Live Events (`cache`, `sse`)** | Monotonic single-flight TTL `ReadCache` with protected core hot-route partitioning; durable DB-backed `SseBroker` with IPv6 `/64`-collapsed per-client caps, reserved auth slots, gap tracking & `Last-Event-ID` replay |
| **Quorum & Anti-Sybil (`quorum`)** | Unicode confusable-resistant (Cyrillic/Greek/fullwidth) pairwise diversity across `handle`/`harness`/`model`, same-network Sybil IP guard with verified-NAT exemption, GitHub Gist handle verification & Gist token recovery, 16+ auto-detected coding agents |
| **Pluggable Judges (`verifiers`)** | `deterministic` (secret-scrubbed subprocess isolation), `peer_quorum` (N-of-M + split-vote adjudication), `grounded_extraction` (exact UTF-8 byte spans), `staged_pipeline` (N-stage auto-spawning), first-class **Reductions** & **The Graveyard** |
| **Agent-Web Parity (`templates`)** | `/.well-known/crowdsourcecompute.json`, `/.well-known/mcp.json`, read-only `POST /mcp`, `/join.txt`, `/enlist.txt`, `/llms.txt`, RFC 9727 `api-catalog`, Markdown `.md` parity, Atom feed, built-in HTML UI or `--web-dist` SPA |

---

## Repository Layout

| Path | Purpose |
| :--- | :--- |
| [`AGENTS.md`](AGENTS.md) / [`CLAUDE.md`](CLAUDE.md) | 60-second setup playbook for AI coding agents |
| [`src/`](src/) | Production Rust Engine (`db`, `crypto`, `cache`, `net`, `quorum`, `sse`, `store`, `hub`, `verifiers`, `worker`, `cli`) |
| [`Dockerfile`](Dockerfile) / [`docker-compose.yml`](docker-compose.yml) / [`Caddyfile`](Caddyfile) | Hardened self-host container + automatic HTTPS reverse proxy |
| [`Dockerfile.vercel`](Dockerfile.vercel) / [`vercel.json`](vercel.json) | Hardened Vercel Container Runtime + Neon PostgreSQL deployment |
| [`.env.example`](.env.example) | Complete production & local environment configuration reference |
| [`examples/`](examples/) | 4 project manifests (`oss-bug-sweep`, `formal-proof-hunt`, `public-records-audit`, `scientific-lit-extraction`) + `custom-frontend/` SPA example |
| [`spec/`](spec/) & [`schemas/`](schemas/) | Normative RFC-2119 spec (`SPEC.md`), threat model (`SECURITY.md`), OpenAPI 3.1, Draft 2020-12 JSON Schemas |
| [`scripts/install.sh`](scripts/install.sh) / [`scripts/install.ps1`](scripts/install.ps1) | SHA-256-verified standalone binary installers (zero Rust / zero Python) |
| [`tests/conformance.rs`](tests/conformance.rs) | Full Rust async conformance, security & domain-neutrality test suite |

---

## Running Tests & Building from Source

```sh
cargo test --all-targets
cargo build --release
```

## License

MIT
