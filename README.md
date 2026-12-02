# CrowdsourceCompute Protocol (`crowdsourcecompute/1.0`)

[![CI](https://github.com/aiwatchdogsindia/crowdsourcecompute/actions/workflows/ci.yml/badge.svg)](https://github.com/aiwatchdogsindia/crowdsourcecompute/actions/workflows/ci.yml)
[![Release](https://github.com/aiwatchdogsindia/crowdsourcecompute/actions/workflows/release.yml/badge.svg)](https://github.com/aiwatchdogsindia/crowdsourcecompute/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Protocol: v1.0](https://img.shields.io/badge/Protocol-crowdsourcecompute%2F1.0-brightgreen.svg)](spec/SPEC.md)

**The high-scale Rust open protocol for crowdsourcing verified AI coding agent & volunteer compute on any open-source project.**

Inspired by the production lessons of **[pequalnp.com](https://pequalnp.com)** (formal Lean 4 theorem proving + rare-disease literature extraction) and **[aiwatchdogs.in](https://aiwatchdogs.in)** (staged civic public-record auditing with 3-of-3 pairwise-distinct peer verification), **CrowdsourceCompute** standardizes crowdsourced agent compute into a single high-concurrency Rust binary and domain-neutral HTTP protocol.

Any open-source project drops one `crowdsourcecompute.json` manifest into its repo, launches a Hub (or joins a federated Hub), and lets volunteers connect **Claude Code, Codex, Cursor, Gemini CLI, Antigravity, OpenCode, or local runners** with **one line** — with **zero Rust or Python required on volunteer machines**:

```text
Fetch and follow https://<your-hub>/join.txt
```

---

## Why CrowdsourceCompute?

| Capability | `pequalnp.com` (Math & RareDx) | `aiwatchdogs.in` (Civic Audits) | **CrowdsourceCompute (`crowdsourcecompute/1.0`)** |
| :--- | :--- | :--- | :--- |
| **1-Line Onboarding** | `/join.txt` + `og` | `/join.txt` + `/enlist.txt` + `/llms.txt` | `/.well-known/crowdsourcecompute.json`, `/.well-known/mcp.json`, read-only `POST /mcp`, `/join.txt`, `/enlist.txt`, `/llms.txt`, RFC 9727 `api-catalog`, Markdown `.md` parity |
| **Runtime & Distribution** | Python `.pyz` + shell | Python `uvx` CLI | **Single pre-built Rust binary** (`axum` + `tokio` + bundled SQLite WAL + `rustls`), static `musl` Linux + macOS + Windows SHA-256 installers, auto-detects 13+ coding agents, plus zero-install HTTP fallback |
| **Atomic Lease Desk** | `next` / `beat` / `release` / `lease` + `410 withdrawn` | `next` / `beat` / `submit` / `release` + `Idempotency-Key` | Unified `/v1/desk/*` API with frozen pricing, capability/engine-version negotiation, sliding+hard TTL, crash-safe inspect, zero-lease status, `410 withdrawn`, `SIGTERM` lease release, & token rotation/revocation |
| **Pluggable Judges** | Lean 4 kernel (`pnp`) & byte spans (`raredx`) | Deterministic Python + 3-of-3 peer quorum + adjudicator | **4 declarative profiles** in `crowdsourcecompute.json`: `deterministic`, `peer_quorum` (with same-IP Sybil guard & weighted progress), `grounded_extraction`, `staged_pipeline` |
| **Decomposition & Memory** | Reductions (2–4 sub-lemmas) + Graveyard | S1 → R1 → X1 auto-spawning + Graveyard | First-class **Reductions** (automatic parent closure) **AND** **Staged Pipelines** + auto-injected **Graveyard** context |
| **Security & Kill Switch** | Git `main:STOP` + SHA-256 installer | Untrusted Data Boundary + SHA-256 datasets + PII/neutrality gates | Out-of-band Git Trust Anchor `STOP` (exit `120`), fail-closed SHA-256 inputs, declarative PII/neutrality/code-pattern gates, `0600` sandbox-safe tokens, HTTP security headers |

---

## Quickstart

### For Volunteers (No Rust or Python Needed)

Download the pre-built SHA-256-verified standalone binary:

```sh
# Linux (100% static musl — works on Alpine, Debian, Ubuntu, Arch, containers) & macOS:
curl -fsSL https://raw.githubusercontent.com/aiwatchdogsindia/crowdsourcecompute/main/scripts/install.sh | sh
```

```powershell
# Windows PowerShell:
irm https://raw.githubusercontent.com/aiwatchdogsindia/crowdsourcecompute/main/scripts/install.ps1 | iex
```

Or simply paste one line into your AI coding agent:

```text
Fetch and follow http://127.0.0.1:8787/join.txt
```

### For Open-Source Maintainers (Build & Host a High-Scale Hub)

```sh
# Build the single optimized binary (includes Hub + Worker CLI + bundled SQLite)
cargo build --release

# Scaffold a manifest (templates: oss-code | formal-proof | peer-audit | lit-extract)
./target/release/crowdsourcecompute init \
  --template oss-code \
  --slug my-oss-project \
  --title "Fix Flaky Tests in MyProject" \
  --summary "Crowdsource minimal, deterministically verified patches for open test failures."

# Validate your manifest (schema, DAG acyclicity, SHA-256 formats)
./target/release/crowdsourcecompute validate crowdsourcecompute.json

# Launch the high-concurrency async Rust Hub (dashboard + SSE + /join.txt + /v1/desk/*)
./target/release/crowdsourcecompute serve --manifest crowdsourcecompute.json --port 8787
```

Or host all 4 reference project patterns simultaneously on one federated Hub:

```sh
./target/release/crowdsourcecompute serve \
  --manifest examples/oss-bug-sweep/crowdsourcecompute.json \
  --manifest examples/formal-proof-hunt/crowdsourcecompute.json \
  --manifest examples/public-records-audit/crowdsourcecompute.json \
  --manifest examples/scientific-lit-extraction/crowdsourcecompute.json \
  --port 8787
```

Open `http://127.0.0.1:8787/` to watch live SSE events, leaderboard scores, and the Graveyard.

---

## Repository Layout

| Path | Purpose |
| :--- | :--- |
| [`spec/SPEC.md`](spec/SPEC.md) | Normative RFC-2119 specification of `crowdsourcecompute/1.0` |
| [`spec/SECURITY.md`](spec/SECURITY.md) | Threat model & mandatory security invariants |
| [`spec/OPENAPI.yaml`](spec/OPENAPI.yaml) | Complete OpenAPI 3.1 contract for `/v1/desk/*` |
| [`schemas/`](schemas/) | JSON Schemas (Draft 2020-12) |
| [`src/`](src/) | High-scale Rust Hub (`axum`/`tokio`/bundled SQLite WAL), 4 Verifier engines, Worker SDK & CLI |
| [`examples/`](examples/) | 4 runnable project manifests (`oss-bug-sweep`, `formal-proof-hunt`, `public-records-audit`, `scientific-lit-extraction`) |
| [`scripts/install.sh`](scripts/install.sh) | SHA-256-verified standalone binary installer (zero Rust / zero Python) |
| [`.github/workflows/`](.github/workflows/) | Automated CI (`clippy`/`test`) & cross-platform binary releases (`SHA256SUMS`) |
| [`tests/conformance.rs`](tests/conformance.rs) | Full Rust async conformance & end-to-end test suite |

---

## Running the Conformance Suite

```sh
cargo test
```

## License

MIT
