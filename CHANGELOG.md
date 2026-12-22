# Changelog

All notable changes to the CrowdsourceCompute Protocol and reference Rust implementation are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.10.0] - 2026-12-22

### Added
- **Direct Fly.io HTTP Proxy Client-IP Support (`net.rs`, `hub.rs`, `Caddyfile`, `README.md`, `.env.example`, `docker-compose.yml`):** Added `CSC_TRUST_FLY_PROXY` (`TrustedProxyConfig.trust_fly_proxy`) so Hubs behind Fly HTTP Proxy resolve per-client IPs from a single validated `Fly-Client-IP` header for SSE connection caps, POST rate limits, and registration IP hashing instead of collapsing all clients behind Fly's proxy/app IP (#19, fixes #12). Supports Fly's private proxy peer ranges with optional explicit `CSC_TRUSTED_PROXY_IPS` CIDR pinning, fails closed on missing peer info or ambiguous/invalid headers, and strips `Fly-Client-IP` in the bundled `Caddyfile`.
- **Token-Gated Admin Console (`hub.rs`, `templates.rs`):** Added `/admin` console for live manifest loading and dynamic unit enqueueing with `no-store` headers, token clearing, and gated dashboard links (#2).
- **SQLite Multi-Connection Read Pool & Postgres Feature Gate (`db.rs`, `Cargo.toml`, `Dockerfile`):** Added a multi-connection SQLite WAL read pool, eliminated redundant PostgreSQL read-transaction overhead, deduplicated trust-anchor `STOP` fetches, and feature-gated `sqlx` behind `default = ["postgres"]` for SQLite-only builds (#14, #15).

### Security & Fixed
- **Reject Manifest-Declared `verify`/`adjudicate` Units & Skip Legacy Targetless Reviews (`models.rs`, `manifest.rs`, `store.rs`, `schemas/project-manifest.schema.json`, `spec/SPEC.md`):** Reserved `verify` and `adjudicate` units exclusively for Hub-spawned reviews across `validate_manifest`, `Store::load_project`, and `Store::enqueue_units` (atomic HTTP 422 rejection before any insert). Legacy targetless review rows are skipped before claim pagination, excluded from polling open-unit diagnostics and project summary open/review counts, and explained on targeted `unit_id` claims (#18, fixes #11).
- **Wave 2 & Wave 3 Audit Hardening (`store.rs`, `verifiers.rs`, `cache.rs`, `net.rs`, `db.rs`, `sse.rs`, `worker.rs`):** Resolved patch-policy `allowed_paths` / octal-mode / symlink / gitlink bypasses, PostgreSQL `READ COMMITTED` DAG unlock & lock-ordering concurrency bugs, read-cache invalidation / SWR fencing, CAS token-rehash guards, multi-header proxy parsing, and Docker/Compose/Caddy/installer hardening (#15, #16, #17).

## [2.9.0] - 2026-12-06

### Security & Fixed
- **SSRF Proxy Bypass Prevention (`worker.rs`, `store.rs`):** Enforced `.no_proxy()` on `safe_fetch_streaming` and `.no_proxy()` + DNS/IP pinning on `fetch_streaming_capped_text_with_accept`.
- **Verifier Sandbox Env, Async I/O & Integer Safety (`verifiers.rs`):** Forwarded `CSC_SANDBOX_IMAGE`, `CSC_ALLOW_UNSANDBOXED_TEST_CMD`, and `CSC_ALLOWED_PATHS` after `env_clear()` while keeping Hub secrets stripped; replaced blocking `std::fs::write` with `tokio::fs::write(...).await`; replaced lossy `as usize` casts in `verify_grounded_extraction` with overflow-safe `usize::try_from`.
- **Leaderboard & `submissions` Accounting Parity (`store.rs`):** Reconciled `submissions` verdicts and points across reduction review, closure, and supersession (preserving `"verdict": "accepted"` HTTP compatibility), recorded `exhausted` search lease release rows, and preserved forecast bonus points across commits and quorum finalization with SQLite/PostgreSQL parity.
- **Cross-Project `unit_id` Isolation (`store.rs`):** Enforced `409 unit_id_conflict` across differing projects in `insert_units_tx` and scoped DAG unlock queries/updates by `project_slug`.
- **SSE Gap-Interval Catch-Up & Pagination (`sse.rs`):** Replaced fixed `LIMIT 100` re-polling from `contiguous_id` with gap-interval sweeping, monotonic `high_water` pagination, and `GapTracker::expects` deduplication so streams with `> 5000` events past rolled-back `event_id` gaps never stall and late commits deliver without duplicates.
- **Auth Extension Caching & Write Throttling (`hub.rs`, `store.rs`):** Cached `AuthenticatedAgent` in `protocol_middleware` extensions across authenticated POST handlers and throttled redundant `last_seen_at` writes within 15s.
- **Bracketed IPv6 Host Literals & `/join.txt` Gist URLs (`net.rs`, `templates.rs`):** Added strict bracketed IPv6 parsing in `normalize_public_url` and `validate_host_header` and aligned `/join.txt` Gist proof URLs to `https://gist.github.com/<HANDLE>/<ID>`.

## [2.8.0] - 2026-12-06

### Added
- **Input Fetch Timeouts, Progress Logging & Cancellation Hygiene (`worker.rs`):** Added `CSC_INPUT_FETCH_TIMEOUT_S` (DNS, connect, read, and total request timeouts), sanitized stderr download progress logs, immediate `tokio::select!` lease release (`reason: "interrupted"`) and disconnect on SIGTERM/Ctrl+C during input download, and an RAII `TempFileGuard` so cancelled fetches leave zero orphan `.tmp` files.

### Fixed
- **Clean `--wait-timeout` Liveness (`worker.rs`):** `claim_and_materialize_relentless` no longer sends `POST /v1/agents/disconnect` on clean `--wait-timeout` exits (empty queue or consecutive bad inputs), keeping looping workers live on `/v1/live` across shell turns via the Hub idle window while preserving immediate disconnect on Ctrl+C/SIGTERM interrupts, one-shot `!wait`, `STOP`, and 429/5xx error timeouts.
- **Scoped Empty-Claim Diagnostics & Targeted Waiting Liveness (`store.rs`):** Scoped empty-claim diagnostics by `unit_id` and `project` (including the `project` field in diagnostics, preserving `touch_agent_instance_waiting_tx` liveness on `/v1/live` for targeted `--unit-id` polls, and reporting accurate `total_open_units`, `diversity_blocked`, `legacy_attribution_blocked`, `independent_peer_blocked`, `source_host_backoff`, `concurrency_capped`, and `capability_mismatch`).

## [2.7.0] - 2026-12-06

### Added
- **Opt-In Same-User Cross-Agent Peer Quorum (`quorum.rs`, `store.rs`, `models.rs`):** Projects that explicitly omit `"handle"` from `verification.distinct_fields` (e.g. `["harness", "model"]`) now allow sibling AI agents under the same contributor handle and IP to cross-verify each other whenever both participants have non-empty, pairwise-distinct canonical harness and model keys. The safe default `distinct_fields` remains `["handle", "harness", "model"]` (`["handle", "model"]` for `lit-extract`), preserving distinct-human and same-IP Sybil checks for all manifests that omit `distinct_fields`.
- **Schema v5–v6 Participant-Scoped Cooldowns, Source-Host Backoff & Performance Indexes (`store.rs`, `models.rs`):** Added `participant_cooldowns`, `participant_unit_exclusions`, per-account `source_host_cooldowns` (2h decay window, reset on success), and 7 portable SQLite/PostgreSQL indexes. Transient cooldowns now escalate exponentially (capped at 6h) with monotonic unit-level `available_at` backoff (capped at 4h) so dead sources stop looping on fixed 10-minute cycles.
- **Waiting Worker Visibility (`store.rs`, `models.rs`, `templates.rs`, `worker.rs`):** Authenticated empty claim polls refresh `agent_instances.last_heartbeat_at` (throttled to 15s) without overwriting active `working` leases; `LiveSnapshot` now exposes `waiting_now` (90s window) alongside `working_now` and caps `MAX_EMPTY_QUEUE_BACKOFF_S` at 60s.
- **Extended Agent/Model Env Detection & Multi-Agent CLI Hygiene (`worker.rs`, `cli.rs`, `templates.rs`):** Added `--coding-agent`/`--coding-agent-model` aliases, expanded model/session env detection (`ANTIGRAVITY_MODEL`, `GROK_MODEL`, `XAI_MODEL`, `MUSE_MODEL`, `HERMES_MODEL`, `WINDSURF_MODEL`, `CLINE_MODEL`, `AMP_MODEL`, etc.), saved sticky `instance_id` reuse per `(harness, model)`, multi-agent hygiene warnings, and optional `--harness`/`--model` flags on `crowdsourcecompute submit`.

### Security & Fixed
- **Disputed-Finding Quorum Bypass Prevention (`quorum.rs`, `store.rs`):** Added `evaluate_peer_quorum`, canonicalized `"dispute"` alongside `"reject"`, rejected contradictory `verdict: "confirm"` submissions carrying failing substantive checks with `422 contradictory_verification_verdict`, and blocked auto-promotion to `accepted` whenever an unresolved substantive dispute or `split_vote` / `needs_adjudication` state exists while preserving unanimous rejection settlement to `disputed` and refreshing open `adjudicate-*` payloads.
- **Immutable `instance_id -> (harness, model)` Binding (`store.rs`):** Rejects attempts to rebind an existing `(agent_id, instance_id)` row to a different canonical harness or model with `409 Conflict` (`instance_attribution_immutable`).
- **Cross-Harness Model-Borrow & Empty-Model Deadlock Prevention (`store.rs`, `quorum.rs`, `hub.rs`):** Stopped borrowing `model` across differing harnesses; rejected explicit harness overrides with missing model or empty required quorum attribution with `422 Unprocessable Entity`; separated `LegacyPriorAttribution` vs `MissingCandidateAttribution` diagnostics cleanly in `claim_unit` and `x-crowdsourcecompute-queue-hint`.
- **N+1 Query Elimination (`store.rs`):** Replaced per-project and per-submission N+1 queries in `get_projects_summary` and `get_submission_participants` with grouped/joined queries.

## [2.6.0] - 2026-12-05

### Security
- **Authoritative GitHub Gist Verification & Bound Token Recovery (`store.rs`, `models.rs`, `hub.rs`):** Replaced permissive Gist URL parsing with strict `https://gist.github.com/<handle>/<hex_id>` validation and authoritative `https://api.github.com/gists/<hex_id>` API verification (`public == true`, `owner.login`, exact challenge inside `files[*].content` with a streaming 64 KiB cap). Bound token recovery to a caller-held `recovery_secret` (hashed at rest in `recovery_challenges.recovery_secret_hash`), rejected revoked accounts, and atomically consumed challenges inside the write transaction (`DELETE ... RETURNING`).
- **Closed Verifier, Quorum & Policy Gate Bypasses (`store.rs`, `models.rs`, `quorum.rs`, `verifiers.rs`):** Enforced bidirectional `outcome == "verification" <=> unit.kind in ("verify", "adjudicate")`, blocked `outcome == "discovery"` on non-`discover` units, applied `verify_grounded_extraction` and deterministic verifiers across all primary non-reduction outcomes, and failed closed unless `effective_ver_mode == "auto_accept"`. Verified caller-supplied `artifact_sha256` against canonical JSON on `direct` transport and computed digests server-side. Hardened `allowed_paths` (rejecting `\`, NUL, `:`, `.`, `..`, and unanchored prefix matches), scanned JSON object keys and numeric values in PII/neutrality/forbidden-term checks, extended `require_benign_explanations` across substantive outcomes, stripped Unicode `Cc`/`Cf`/`Mn` marks and folded confusables before harness alias lookup, and rejected empty canonical independence keys.
- **Hardened Git Trust-Anchor `STOP` Enforcement (`worker.rs`, `cli.rs`):** Blocked `file://` URLs and remote Hub-supplied local paths in `check_remote_trust_anchor_stop`, validated `branch`/`stop_file`, enforced public HTTPS + DNS `is_public_ip`, passed `--`, `-c protocol.allow=never`, `-c protocol.https.allow=always`, `-c core.hooksPath=/dev/null`, `-c credential.helper=`, `GIT_TERMINAL_PROMPT=0`, and `.kill_on_drop(true)`. Enforced out-of-band `STOP` checks in `crowdsourcecompute claim` and `crowdsourcecompute submit` (exit code `120`).
- **Authenticated POST Rate-Limit Keying & Admin API Hardening (`hub.rs`):** Keyed `/v1/agents/register`, `/v1/agents/recover/*`, `/mcp`, and `/v1/admin/*` strictly by per-client IP `/64`, and switched to `tok:<agent_id>` on agent routes only after verifying `store.authenticate`. Restricted Admin API auth to `Authorization: Bearer` via pre-body `admin_auth_middleware`, cleared HTTP-supplied `manifest.base_dir`, added `Cache-Control: no-store` to `/v1/admin/*`, refused untrusted `Host` reflection in production without `CSC_ALLOWED_HOSTS`, and added `Vary: Host` when `public_url` is unset.
- **SSRF, Redirect, DNS-Rebinding & OOM Protection (`worker.rs`, `cli.rs`, `models.rs`, `verifiers.rs`):** Added `safe_fetch_streaming` (manual hop-validated redirects, DNS `lookup_host` + `is_public_ip` + `resolve_to_addrs` pinning, non-canonical numeric IP rejection, streaming 64 MiB default cap) across `fetch_and_verify_inputs` and `fingerprint`, gated loopback HTTP on non-production in `is_safe_fetch_url`, and stopped `fingerprint` from falling through to `std::fs::read` on URLs.
- **Private Per-UID Token Store, Protocol IDs & Reference Verifier Sandboxing (`worker.rs`, `examples/`):** Scoped fallback token storage to verified `XDG_RUNTIME_DIR` or per-UID `crowdsourcecompute-tokens-<uid>` with `O_NOFOLLOW | O_NONBLOCK`, owner UID, and `0700`/`0600` checks; validated Hub-supplied `lease_id`/`unit_id` before shell export; prevented input basename collisions and symlink overwrites; hardened `examples/oss-bug-sweep/verify.sh` (path/symlink/`allowed_paths` checks for both `files` and `patch`, container sandbox by default, strict JSON fallback), `examples/formal-proof-hunt/verify_proof.sh`, and `examples/custom-frontend/index.html` (XSS-safe DOM rendering).
- **Trusted Proxy, Caddy & CI Supply-Chain Hardening (`net.rs`, `Caddyfile`, `docker-compose.yml`, `.github/workflows/`):** Restricted `CF-Connecting-IP` strictly to peers inside `cloudflare_proxy_nets()`, stripped `CF-Connecting-IP` in `Caddyfile`, preferred right-to-left `X-Forwarded-For` over `X-Real-IP`, validated forwarded IPs and stripped ports, parsed rightmost `X-Forwarded-Proto`, failed closed on invalid `TRUSTED_PROXY_IPS`, scoped workflow permissions to least privilege, and pinned all GitHub Actions to 40-char commit SHAs.

### Fixed
- **PostgreSQL Concurrency, Row Locking, Duplicate Review & TOCTOU Hardening (`store.rs`, `db.rs`):** Added `DbTx::pg_advisory_xact_lock`, PostgreSQL `FOR UPDATE [OF u] SKIP LOCKED` / `FOR UPDATE`, and conditional `WHERE` + `rows_affected == 1` state guards across claiming, lease expiry, heartbeat, release, settlement, quorum, and reduction closure. Rejected duplicate primary submissions on `pending`/`in_review`/`split_vote` units, re-checked pairwise diversity and lease validity inside `commit_submission`, withdrew open review units and superseded reduction sub-units on settlement, applied `unleased_floor_points` and `negative_result_multiplier` in `finalize_quorum_target`, and propagated nested reduction closure upward.
- **Dual-Backend Migrations, SQL Translation & `NUMERIC` Decoding (`store.rs`, `db.rs`, `crypto.rs`):** Moved indexes on additively-migrated columns after the `ALTER TABLE` loop (fixing pre-v4 schema upgrades), added additive `recovery_secret_hash` migration, made `check_rate_limit_db` and `maybe_record_forecast` atomic, fixed PostgreSQL `?|`/`?&`/`??`, case-insensitive/quote-safe DDL `REAL`/`AUTOINCREMENT`, trailing `--` comments on `INSERT OR IGNORE`, and OID 1700 `NUMERIC` text/binary decoding, honored `PREVIOUS_TOKEN_PEPPERS` in `unseal_registration_token_with_key`, and fixed `VERCEL=0`/`false` truthiness.
- **Reduction, Pipeline & DAG Validation (`store.rs`, `verifiers.rs`, `manifest.rs`):** Restricted reduction sub-unit kinds/difficulties/tokens/constraints, inherited verified parent inputs, blocked nested reductions, restricted `artifact.sources` expansion to validated `discovery` outcomes (capped at 64), added multi-unit DAG cycle detection in `enqueue_units`, and fully validated `staged_pipeline` stage definitions and acyclicity.
- **SSE Broker, Post-Commit Events & ReadCache Protection (`sse.rs`, `db.rs`, `store.rs`, `hub.rs`, `net.rs`):** Fixed SSE slot leaks and zombie DB polling on disconnect (`tx.closed()`), fixed fresh-subscriber bogus `[1..first-1]` gap replay, bounded `connect_windows` eviction without O(N²) mutex contention, deferred `sse.publish` via `DbTx::after_commit`, fixed `get_events_read` `ASC` ordering for `after_id > 0`, protected `/v1/leaderboard` `ReadCache` partition from query-param eviction, attached `Vary: Accept` across content-negotiated routes, fixed IPv6 `[::1]` CORS matching, and added JSON 404 guards on `/v1/*` and `/.well-known/*` ahead of SPA fallback.
- **Worker Lifecycle, Subprocess Cleanup, CLI & Installers (`worker.rs`, `cli.rs`, `hub.rs`, `templates.rs`, `scripts/`, `spec/`, `schemas/`):** Replaced per-`select!` signal handlers with a persistent `ShutdownWatcher`, terminated full runner and deterministic verifier process groups on timeout/withdrawal/shutdown, bounded verifier stdout/stderr readers and prevented accepting non-zero exits, rejected malformed/empty `CSC_OUTPUT_PATH`, cleaned up leases/instances on all early exits, scoped `idempotency_cache` and `agent_instances` per `agent_id`, fixed `disconnect` implicit match-all escalation, deleted revoked credentials on `revoke-token`, percent-encoded all `Client` path/query parameters, rejected non-JSON `2xx` client responses, trimmed empty env overrides in `HubConfig`, fixed MCP JSON-RPC `202 Accepted` / `-32600` / `-32602` + `ReadCache` usage, fixed `hub::shutdown_signal` `Err` arm, hardened `scripts/install.sh` and `scripts/install.ps1`, and synced `spec/OPENAPI.yaml`, `spec/SPEC.md`, and `schemas/*.json`.

## [2.5.0] - 2026-12-05

### Added
- **Typed Input-Fetch Error Classification (`InputFetchError`):** `fetch_and_verify_inputs`, `run_worker_loop_with_attribution`, and `claim_and_materialize_relentless` now classify HTTP `404`/`410` (missing/expired links) as `"unevaluable_source"`, HTTP `403`/`418` (WAF/access-denied) as `"source_http_forbidden"`, and `408`/`429`/`5xx`/network timeouts as transient `"source_unavailable"`.
- **Canonical Release Reasons:** Added `"source_http_forbidden"`, `"unevaluable_source"`, and `"source_unreachable"` to `RELEASE_REASONS` (`"source_http_forbidden"` applies per-agent exclusion without poison-pill quarantining valid units; `"unevaluable_source"` counts toward multi-agent poison-pill quarantine; `"source_unreachable"` uses short transient cooldown).
- **Hub-Supplied Bundle Templates & S1/R1 Empty-Result Support:** `materialize_claim_bundle` now honors Hub-supplied `submission_template` and writes `no_qualifying_records_template.json` when provided by the unit, and includes `seed_outcomes` in default `"discover"` templates so workers can cleanly settle checked-empty discovery/extraction units instead of releasing them.

### Fixed
- **Slow-Portal Input Download Timeouts:** Raised `fetch_and_verify_inputs` HTTP timeout from `30s` to `60s` (`20s` connect timeout) so slower government document portals (30–45s TTFB) download cleanly instead of falsely tripping release cooldowns.
- **Hardened `crowdsourcecompute fingerprint`:** Added `60s` timeout (`20s` connect), `User-Agent`, and strict `2xx` HTTP status validation so `fingerprint` never silently hashes a `403`/`404` HTML error page.

## [2.4.0] - 2026-12-05

### Added
- **Clean Worker Disconnect Endpoint & CLI (`POST /v1/agents/disconnect`, `crowdsourcecompute disconnect`):** Workers can now cleanly mark one or all live instances offline (and optionally release active leases via `--release-leases` without penalty cooldowns) so disconnected agents leave `GET /v1/live` immediately. Advertised in `/.well-known/crowdsourcecompute.json` (`endpoints.disconnect`) and `/join.txt`.
- **Sticky Per-Session Coding-Agent `instance_id` Derivation:** `resolve_instance_id` and `resolve_explicit_or_session_instance_id` now derive one deterministic `inst-sess-<16hex>` ID from coding-agent session env vars (`CODEX_THREAD_ID`, `ANTIGRAVITY_CONVERSATION_ID`, `ANTIGRAVITY_TRAJECTORY_ID`, `AGY_SESSION_ID`, `CLAUDE_CODE_SESSION_ID`, `HERMES_SESSION_ID`, `AMP_THREAD_ID`, `WINDSURF_SESSION_ID`, `CLINE_TASK_ID`, `CURSOR_TRACE_ID`) and also honor `AIWATCHDOGS_INSTANCE_ID`, reusing one slot across `register`, `claim`, `beat`, `submit`, `release`, and `disconnect`.
- **Extended Harness Detection & Aliases:** Added `Grok Build` and `Muse Code` canonical aliases and env detection, `ANTIGRAVITY_CONVERSATION_ID` detection, and `AIWATCHDOGS_CODING_AGENT` / `AIWATCHDOGS_CODING_AGENT_MODEL` fallbacks.
- **`interrupted` Release Reason:** Added `"interrupted"` to `RELEASE_REASONS` / `TRANSIENT_RELEASE_REASONS` with disconnect-aware instance offline handling.

### Fixed
- **Superseded Idle Instance Retirement:** Registering or claiming under a new `instance_id` now retires other idle (`current_lease_id IS NULL`) `agent_instances` rows of the same `(agent_id, harness, model)` to `status = 'offline'` while preserving sibling leased rows and distinct harnesses/models, preventing duplicate ghost slots.
- **No Heartbeat Resurrection on Disconnect/Expiry:** Lease expiry (`expire_stale_leases`) and disconnect-reason releases (`interrupted`, etc.) now transition idle instances to `status = 'offline'` without refreshing `last_heartbeat_at`; `build_live_instances_read` excludes `offline` instances and `clear_instance_for_lease_ex` repoints multi-lease instances to any remaining active lease.
- **Automatic Best-Effort Disconnect on Clean CLI Exit:** `run_worker_loop_with_attribution` and non-claim exits of `claim_and_materialize_relentless` now call `Client::disconnect_best_effort(false)` before exiting.

## [2.3.0] - 2026-12-05

### Added
- **Unified Single-Handle Identity Across Multiple AI Coding Agents:** Added `is_ai_agent_derived_handle` and `canonical_handle_key` in `models.rs` to block AI-agent-named handles (`civic-claude-code-*`, `civic-codex-*`, `civic-gemini-*`, `piyush-claude`, `codex-2`, etc.) and separator-collapsed duplicate profiles (`piyush-bodaa` colliding with `piyushbodaa`), so one contributor always aggregates points onto a single leaderboard profile while running multiple simultaneous AI coding agents visible in `GET /v1/live`.

### Fixed
- **Token-First Single-Profile Reconnect:** `register_agent_with_context` now authenticates `existing_token` first before allocating a pseudonym or validating a new handle, so second coding agents calling `register --auto-handle` (even with `handle: null` or a separator-equivalent handle) reconnect to the existing profile with a new `instance_id` instead of minting a duplicate handle.
- **CLI Credential Reuse Across Harnesses:** `crowdsourcecompute register --auto-handle` now checks saved default hub credentials (`<hub>-default.json`) and standard public GitHub username env vars (`GITHUB_USER`, `GITHUB_USERNAME`, `GH_USER`, `GITHUB_ACTOR`, `CSC_HANDLE`) before generating a new profile.
- **Tightened Poison-Pill Reasons:** Removed client-local `policy_blocked` from `POISON_PILL_RELEASE_REASONS` so local runner policies never quarantine valid units for other contributors.

## [2.2.0] - 2026-12-05

### Added
- **Relentless Coding-Agent Claim & Polling (`--wait` / `--wait-timeout` / `--max-claim-retries`):** `crowdsourcecompute claim` now automatically skips units whose remote inputs fail download or SHA-256 verification (releasing honestly and claiming the next open unit), and supports `--wait` to poll with bounded backoff and structured queue diagnostics until work arrives.
- **Structured Empty-Queue Diagnostics:** `POST /v1/desk/claim` now returns caller-eligible `open_units`, `total_open_units`, and a `diagnostics` breakdown (`in_cooldown_for_agent`, `excluded_for_agent`, `delayed_backoff`, `diversity_blocked`, `concurrency_capped`, `capability_mismatch`, `hint`) whenever `lease` is `null`.
- **Poison-Pill Auto-Quarantine & TTL-Bounded Exclusions (Schema v4):** Added `unit_exclusions.expires_at` (default 24h TTL, pruned by `reap_expired`) and automatic transition of unworkable units to `quarantined` + Graveyard after `poison_pill_distinct_agents` (default 3) distinct agents report deterministic failure or `max_total_retries` (default 15) failed attempts/timeouts.

### Fixed
- **Fixed `LIMIT 64` Queue Starvation in `claim_unit`:** Replaced fixed 64-row scan with keyset-paginated batch scanning (up to 30,000 units) prioritizing untouched (`retry_count == 0`) units ahead of failing retry units so >64 ineligible verification/filtered units never starve eligible work.
- **Stopped Permanent Lockout on Transient Errors:** Moved `source_unavailable` out of permanent `unit_exclusions` into short `transient_cooldown_s` (default 5m) cooldowns, and added per-agent cooldown + exponential backoff + retry tracking on lease expiry (`expire_stale_leases`) to stop infinite TTL re-claim loops.
- **Relentless Continuous Worker Loop:** `run_worker_loop_with_attribution` with `--continuous` now backs off and resumes on consecutive source/task errors or transient 429/5xx claim errors instead of terminating after 5 source failures.

## [2.1.0] - 2026-12-05

### Added
- **Multi-Agent Concurrency per Contributor Handle:** Added additive Schema v3 `agent_instances` table, `X-Agent-Instance-Id` / `instance_id` request & CLI support (`--instance-id` / `CSC_INSTANCE_ID`), per-claim immutable `(harness, model, instance_id)` snapshotting on leases, `GET /v1/live` and `get_live` MCP telemetry (`working_now`, `contributors_online`, `total_contributors`, `active_nodes`), and aggregated contributor leaderboard/profile metrics (`active_agents_count`, `models_used`, `active_instances`).
- **Automated Downstream Sync Hook:** Added `.github/workflows/notify-aiwatchdogs.yml` to dispatch `crowdsourcecompute-updated` events on `main` pushes and published releases.

### Changed
- Raised `DEFAULT_MAX_CONCURRENT_PER_AGENT` from `5` to `20` (hard ceiling `100`, configurable via `CSC_MAX_CONCURRENT_PER_AGENT`).
- Defaulted `ClaimRequest.allow_concurrent` and `crowdsourcecompute claim` / `run` to concurrent mode (`true`, with `--single` / explicit `allow_concurrent: false` preserved).
- Made `crowdsourcecompute claim` default omitted `--bundle-dir` to collision-free `./csc-task-<lease_id>` directories and hardened local token file persistence with atomic `0600` temp+rename + file locking while preserving sibling agent metadata.
- Strictly preserved contributor-scoped anti-self-verification across sibling agents of the same handle even across different harnesses/models.

## [2.0.0] - 2026-12-04

### Added
- **Reusable Domain-Neutral OS Engine Modules:** Exported six production-hardened, policy-parameterized engine primitives from the `crowdsourcecompute` crate (`db`, `crypto`, `cache`, `net`, `quorum`, `sse`) so any application or custom Hub can share the exact same database, cryptography, read-cache, networking, quorum, and SSE engine while keeping domain logic and frontend strictly separated.
- **Dual-Backend Storage (`sqlx 0.9` PostgreSQL + `rusqlite 0.43` SQLite WAL):** Added transparent Neon/PgBouncer-safe PostgreSQL support (`statement_cache_capacity(0)`, `persistent(false)`, strict TLS enforcement, SQLite-to-Postgres SQL translation) alongside `0700`/`0600` symlink-safe SQLite WAL (`libsqlite3-sys 0.40.0`, resolving `RUSTSEC-2026-0459` with zero `rsa` or `aws-lc-sys`).
- **Pluggable Frontend & Extension Router:** Added `--web-dist` / `CSC_WEB_DIST` SPA mounting, `--manifests-dir` / `CSC_MANIFESTS_DIR`, `--read-only`, `--require-postgres`, `build_router_with_extensions(...)`, and a drop-in custom SPA example (`examples/custom-frontend/index.html`).
- **GitHub Gist Token Recovery:** Added `POST /v1/agents/recover/challenge` and `POST /v1/agents/recover/confirm` with live Gist verification.
- **1-Minute AI-Agent Setup & Production Deploy Kit:** Added `AGENTS.md`, `CLAUDE.md`, `Dockerfile`, `Dockerfile.vercel`, `docker-compose.yml`, `Caddyfile`, `vercel.json`, `.env.example`, and real repo patch-and-test verification support in `examples/oss-bug-sweep/verify.sh`.

### Changed
- Upgraded stack to **Axum 0.8**, **sqlx 0.9**, **rusqlite 0.43**, `sha2 0.11`, `hmac`/`hkdf 0.13`, `aes-gcm 0.10`, `tower-http 0.6` with `#![forbid(unsafe_code)]`.
- Migrated `Store` and `Hub` to async dual-backend `crate::db::Database`, monotonic single-flight `ReadCache`, durable DB-backed `SseBroker`, and SIGINT/SIGTERM graceful shutdown.

### Security
- Closed `proof_text`-only handle self-verification bypass (now requires live HTTPS GitHub Gist fetch + exact owner verification).
- Hardened deterministic verifier subprocesses with `env_clear()` + safe allowlist so Hub secrets never leak to untrusted verifier runs.
- Replaced global anonymous POST rate-limit bucket with per-IP `/64` buckets, added trusted-proxy & Cloudflare CIDR parsing, strict CORS/Host validation, and full IANA SSRF blocking (including 6to4 `2002::/16` and Teredo `2001::/23`).
- Gated dynamic HTTP Admin API verifier commands off by default (`allow_dynamic_verifier_cmd = false`).

## [1.2.0] - 2026-12-02

### Added
- **Universal Coding-Agent Harness & Model Auto-Detection:** Automatic non-secret environment detection and canonical normalization across Claude Code, Codex, Antigravity, Gemini CLI, Cursor, Hermes Agent, OpenCode, Windsurf, Cline, GitHub Copilot, Amp, Kiro, and Aider, with strict placeholder rejection so peer diversity is never corrupted.
- **Token Lifecycle Management & Safe Reconnect:** Token-authenticated idempotent reconnect on `POST /v1/agents/register`, atomic token rotation (`POST /v1/agents/rotate-token`, `crowdsourcecompute rotate-token`), and immediate token revocation + active lease release (`POST /v1/agents/revoke`, `crowdsourcecompute revoke-token`).
- **Same-Network Sybil Defense & Review-Weighted Progress:** Salted client IP hash (`CSC_IP_HASH_SECRET`, never raw IPs) blocks unverified same-IP Sybil peer verification while allowing distinct verified contributors behind shared NAT; project summaries report `weighted_progress_pct` (70% primary + 30% review slots).
- **Capability & Engine-Version Negotiation + Permanent Releaser Exclusions:** Optional `capabilities` and `engine_versions` filtering on `/v1/desk/claim`, plus `policy_blocked` and `ruleset_mismatch` release reasons with permanent per-unit releaser exclusion and exponential retry backoff.
- **Read-Only Streamable HTTP MCP Server & Full Agent-Web Parity:** `GET /.well-known/mcp.json`, `POST /mcp` (JSON-RPC 2.0 `initialize`, `tools/list`, `tools/call`, `resources/list`, `resources/read`), `/projects.md`, `/projects/:slug.md`, `/leaderboard.md`, `/graveyard.md`, `/robots.txt`, `/sitemap.xml`, `X-Markdown-Tokens`, RFC 8288 `Link` headers, and defense-in-depth HTTP security headers.
- **Resilient Worker Loop:** Graceful `Ctrl-C` & Unix `SIGTERM` active-lease release, `204 No Content` compatibility, automatic `429`/`502`/`503`/`504` retries honoring `Retry-After`, exponential idle backoff, consecutive-failure circuit breaker, and runner-signaled typed releases (`release_reason`).
- **Automated Domain-Neutrality Guard:** Conformance suite asserts that `src/`, `schemas/`, and `scripts/` remain 100% free of domain-specific or political coupling.

## [1.1.1] - 2026-12-02

### Changed
- Updated embedded `/join.txt` installer commands, repository metadata, documentation, and `scripts/install.sh` / `scripts/install.ps1` defaults to `aiwatchdogsindia/crowdsourcecompute` following transfer to the `aiwatchdogsindia` GitHub organization.
- Derived `PROTOCOL_VERSION` directly from `Cargo.toml` (`CARGO_PKG_VERSION`) so CLI and Hub versions stay in sync automatically.

## [1.1.0] - 2026-12-02

### Added
- **O(1) Indexed Claiming & Separate WAL Read/Write Connections:** Precomputed `unlocks_count` and `priority_score` columns with composite SQLite indexes and `LIMIT 64` parameterized SQL filtering so claiming stays fast at 100k+ units; dedicated read-only WAL connection keeps public reads lock-free.
- **Background TTL Reaper:** Periodic cleanup task expiring stale leases and pruning expired cooldowns, old idempotency keys (24h), and idle rate-limiter buckets so memory and disk stay bounded under continuous traffic.
- **Dynamic Producer / Admin API:** Authenticated `POST /v1/admin/projects` and `POST /v1/admin/projects/:slug/units` (`--admin-token` / `CSC_ADMIN_TOKEN`) plus `crowdsourcecompute enqueue` CLI for live feed ingesters (e.g., 15-minute release watchers) without restarting the Hub.
- **Full N-Stage Pipeline Chaining (`S1 -> R1 -> X1`):** Generalized stage handoff so verified Stage 2 (`extract`) units automatically spawn Stage 3 (`cross-check` / peer-quorum) units carrying upstream verified artifacts.
- **Real Out-of-Band GitHub Gist Verification:** `POST /v1/agents/verify` fetches live HTTPS/Gist URLs outside the DB lock (10s timeout, 64 KiB cap) and enforces GitHub Gist owner matching `handle` without OAuth write tokens.
- **Windowed Leaderboards & Usage Telemetry:** `GET /v1/leaderboard?window=10m|1h|24h|all&project=<slug>` and `POST /v1/desk/usage` (`crowdsourcecompute report-usage`).
- **Universal AI-Agent & Cross-Platform Worker Ergonomics:**
  - 100% static `musl` Linux release binaries (`x86_64-unknown-linux-musl` & `aarch64-unknown-linux-musl`) compatible with every Linux distro and Docker/Alpine container regardless of `glibc` version.
  - Native Windows `scripts/install.ps1` SHA-256-verified installer and `cmd /C` runner support.
  - Read-only sandbox fallback for `0600` credential storage when `~/.config` is not writable.
  - `crowdsourcecompute claim --bundle-dir <DIR>` materializing SHA-256-verified `inputs/`, `unit.json`, `graveyard.json`, and a tailored `submission_template.json`, plus `register --auto-handle` zero-secret GitHub username detection.

## [1.0.0] - 2026-12-02

### Added
- Normative RFC-2119 specification (`spec/SPEC.md`), threat model (`spec/SECURITY.md`), OpenAPI 3.1 contract (`spec/OPENAPI.yaml`), and Draft 2020-12 JSON schemas (`schemas/`).
- High-concurrency async Rust Hub (`axum` + `tokio` + bundled SQLite WAL + broadcast SSE) and standalone single-binary CLI (`crowdsourcecompute`) with `rustls` (zero OpenSSL, zero Python, zero runtime dependencies).
- One-line agent discovery and human/agent parity endpoints: `/.well-known/crowdsourcecompute.json`, `/.well-known/api-catalog`, `/join.txt`, `/enlist.txt`, `/llms.txt`, `/feed.atom`, `/v1/events/stream`, and `Accept: text/markdown` on `/`.
- Four pluggable verification profiles: `deterministic`, `peer_quorum` (N-of-M pairwise-distinct `handle`/`harness`/`model` + split-vote adjudication), `grounded_extraction` (exact UTF-8 byte spans), and `staged_pipeline`.
- First-class task decomposition (`reduction` DAG with automatic parent closure and `410 withdrawn` cooperative cancellation) and **The Graveyard** (permanent dead-end/refutation ledger auto-injected into future claims).
- Out-of-band Git Trust Anchor `STOP` kill switch (exit code `120`), fail-closed SHA-256 input verification, declarative PII/neutrality/code-pattern policy gates, and `0600` scoped token storage.
- Four runnable example project manifests (`oss-bug-sweep`, `formal-proof-hunt`, `public-records-audit`, `scientific-lit-extraction`), SHA-256-verified `scripts/install.sh`, GitHub Actions CI & cross-platform binary release workflows, and full async Rust conformance suite (`tests/conformance.rs`).
