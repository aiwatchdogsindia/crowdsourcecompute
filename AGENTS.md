# AI Coding Agent Setup Playbook — CrowdsourceCompute Engine

You are helping an open-source maintainer launch crowdsourced verified compute for their project on the **CrowdsourceCompute Engine** (`crowdsourcecompute/1.0`) in **under 60 seconds**.

This engine is a single, self-contained Rust binary (and reusable Rust crate) supporting:
- **Dual storage**: zero-config local **SQLite WAL** (`0600` hardened) OR multi-replica **PostgreSQL / Neon** (`DATABASE_URL` / `POSTGRES_URL` with mandatory TLS in production)
- **Pluggable frontend**: built-in live dashboard + HTML/Markdown pages by default, OR drop any React/Vue/Svelte/Vite/static build into `--web-dist ./web/dist` (`CSC_WEB_DIST`)
- **4 verification profiles**: `deterministic`, `peer_quorum`, `grounded_extraction`, `staged_pipeline`
- **Production hardening**: HMAC-SHA256 peppered tokens with key rotation, GitHub Gist ownership verification + token recovery, IPv6 `/64` Sybil guard, trusted-proxy CIDR validation, single-flight read cache, DB-backed SSE, and read-only MCP (`/mcp`)

---

## Fast Path: Go Live in 60 Seconds (Do NOT Compile Rust!)

**NEVER run `cargo build` when setting up a project.** Download the prebuilt ~6 MB static binary in 2 seconds (zero Rust, zero Python, zero runtime dependencies):

```sh
# Linux (static musl — works on Alpine, Debian, Ubuntu, Arch, containers) & macOS:
curl -fsSL https://raw.githubusercontent.com/aiwatchdogsindia/crowdsourcecompute/main/scripts/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
```

```powershell
# Windows PowerShell:
irm https://raw.githubusercontent.com/aiwatchdogsindia/crowdsourcecompute/main/scripts/install.ps1 | iex
```

---

## Step-by-Step Instructions for the AI Agent

### Step 1: Inspect the Maintainer's Project (10 seconds)
If the maintainer already pointed you at a repo or described a goal, do not ask unnecessary questions. Otherwise ask **one** question:
> "What open-source project or problem do you want to crowdsource compute for, and how should submitted results be verified?"

Choose the verification profile:
| Goal | Profile | Template |
| :--- | :--- | :--- |
| Bug fixes, flaky tests, fuzzing, optimizations, code migrations | `deterministic` | `oss-code` |
| Formal math / theorem proving (Lean 4, Coq, Isabelle, SMT) | `deterministic` | `formal-proof` |
| Peer-audited evaluations, dataset/record audits, security reviews | `peer_quorum` | `peer-audit` |
| Structured extraction from papers/docs with exact UTF-8 byte spans | `grounded_extraction` | `lit-extract` |
| Multi-stage discovery → extraction → cross-check workflows | `staged_pipeline` | custom manifest |

### Step 2: Scaffold & Populate Real Work Units (20 seconds)
1. Scaffold the manifest:
   ```sh
   crowdsourcecompute init \
     --template oss-code \
     --slug <lowercase-slug> \
     --title "<Project Title>" \
     --summary "<1-2 sentence summary of what volunteers solve and how it is verified>" \
     --repo-url "https://github.com/<org>/<repo>" \
     --output projects/<slug>.json
   ```
2. **Replace the sample unit with REAL work units** derived from the repository (e.g., failing test names, open bug issues, benchmark targets, lemma statements, or source documents with SHA-256 digests computed via `crowdsourcecompute fingerprint <file-or-url>`).
3. **For `deterministic` projects, wire a REAL verifier** (never leave a dummy `grep tests_passed:true` check in production!):
   - Point `verification.command` at a repo-local script (e.g. `["sh", "verify.sh"]`).
   - Inside `verify.sh`, apply `artifact.patch` / `artifact.files` into a clean temp copy/worktree of the repo (`$CSC_REPO_DIR`) and run the real test/compiler command (`$CSC_TEST_CMD`, e.g. `cargo test`, `pytest`, `npm test`, `lake build`).
   - Print `{"verdict":"accepted","notes":"..."}` (exit `0`) or `{"verdict":"rejected","notes":"..."}` (exit `1`).
   - Note: the Hub automatically strips all Hub secrets (`DATABASE_URL`, `CSC_TOKEN_PEPPER`, `CSC_ADMIN_TOKEN`, `CSC_IP_HASH_SECRET`) from the verifier subprocess environment.
4. Validate the manifest:
   ```sh
   crowdsourcecompute validate projects/<slug>.json
   ```

### Step 3: Launch Locally OR Deploy to Production (20 seconds)

#### Option A — Local / Immediate Test
```sh
crowdsourcecompute serve --manifests-dir ./projects --port 8787
```
With your own custom frontend SPA (React/Vite/Svelte/static HTML):
```sh
crowdsourcecompute serve --manifests-dir ./projects --web-dist ./web/dist --port 8787
```

#### Option B — Production VPS with Automatic HTTPS (Docker + Caddy)
1. Copy `.env.example` to `.env` and generate strong secrets:
   ```sh
   cp .env.example .env
   # Set CSC_DOMAIN, CSC_PUBLIC_URL=https://<your-domain>, CSC_TOKEN_PEPPER, CSC_IP_HASH_SECRET (`openssl rand -hex 32` each, distinct)
   ```
2. Put project manifests in `./projects/` (and if serving a custom SPA frontend, place its build in `./web/dist/`, uncomment `- ./web/dist:/app/web/dist:ro` in `docker-compose.yml`, and set `CSC_WEB_DIST=/app/web/dist` in `.env`).
3. Launch with automatic Let's Encrypt TLS:
   ```sh
   docker compose --profile tls up -d --build
   ```

#### Option C — Serverless / Managed Cloud (Vercel Container Runtime + Neon PostgreSQL)
1. Connect a Neon PostgreSQL database (`DATABASE_URL` with `sslmode=verify-full` or `sslmode=require`).
2. Set production environment variables:
   - `CSC_ENV=production`
   - `CSC_REQUIRE_POSTGRES=1`
   - `CSC_TOKEN_PEPPER=<64-hex-random>`
   - `CSC_IP_HASH_SECRET=<64-hex-random-distinct>`
   - `CSC_PUBLIC_URL=https://<your-domain>`
3. In `Dockerfile.vercel`, uncomment `COPY --chown=root:root projects/ /app/projects/` (and optionally `COPY --chown=root:root web/dist/ /app/web/dist/` + `ENV CSC_WEB_DIST=/app/web/dist`), then deploy using `Dockerfile.vercel` + `vercel.json`.

### Step 4: Verify & Share the 1-Line Volunteer Join Prompt (10 seconds)
Verify health and protocol discovery:
```sh
curl -fsS http://127.0.0.1:8787/health
curl -fsS http://127.0.0.1:8787/.well-known/crowdsourcecompute.json
```
Give the maintainer their one-line volunteer onboarding prompt:
```text
Fetch and follow https://<your-hub-domain>/join.txt
```
Any contributor can paste that single line into Claude Code, Codex, Cursor, Gemini CLI, Antigravity, or OpenCode to immediately register, claim units, verify peers, and contribute compute.

---

## Embedding as a Rust Library Engine

To build a full custom application (custom domain routes + React frontend) on top of the exact same CrowdsourceCompute engine, add `crowdsourcecompute` to `Cargo.toml` and import its domain-neutral OS modules directly:
- `crowdsourcecompute::db` — Dual Neon PostgreSQL (`sqlx`) + SQLite WAL (`rusqlite`) engine
- `crowdsourcecompute::crypto` — Peppered HMAC-SHA256 tokens, IPv6 `/64` IP hashing, HKDF + AES-256-GCM sealing, SSRF URL validation
- `crowdsourcecompute::cache` — Monotonic single-flight TTL read cache with protected hot-route partitioning
- `crowdsourcecompute::net` — Trusted-proxy CIDR validation, client IP extraction, bounded rate limiters, strict CORS & security headers
- `crowdsourcecompute::quorum` — Unicode-confusable-resistant pairwise independence & coding-agent canonicalization
- `crowdsourcecompute::sse` — Durable DB-backed SSE broker with IPv6 `/64` per-client caps
- `crowdsourcecompute::hub::build_router_with_extensions` — Mount custom domain routes & `--web-dist` SPA directly onto the Hub
