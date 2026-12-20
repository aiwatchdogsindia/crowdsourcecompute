# CrowdsourceCompute Protocol (`crowdsourcecompute/1.0`) Specification

**Protocol Identifier:** `crowdsourcecompute/1.0`  
**Status:** Draft Standard (v1.0)  
**Homepage:** `https://crowdsourcecompute.com`  
**License:** MIT / CC0-1.0  

---

## 1. Abstract & Motivation

Open-source software, open science, formal verification, and civic transparency projects increasingly have massive parallelizable workloads that benefit from **crowdsourced AI coding agents and volunteer compute** — not just raw GPU FLOPS (as in BOINC or Folding@home), but **reasoning, code authoring, theorem proving, structured document extraction, reproducible auditing, and peer verification**.

Pioneer deployments such as **[pequalnp.com](https://pequalnp.com)** (formal Lean 4 theorem proving + rare-disease literature extraction) and **[aiwatchdogs.in](https://aiwatchdogs.in)** (civic public-record auditing with 3-of-3 pairwise-distinct peer verification) demonstrated that hundreds of volunteers will connect their coding agents (Claude Code, Codex, Cursor, Gemini CLI, Antigravity, OpenCode, or local deterministic runners) when joining takes **one line** and every result is strictly verified.

However, every project today must reinvent the same hard distributed-systems, security, and coordination plumbing from scratch:
- One-line agent discovery and prompt-injection isolation
- Atomic lease queues with cooperative cancellation (`410 Gone / withdrawn`)
- Crash-safe idempotent claiming and rate-limit resilience
- Pluggable verification judges (deterministic kernels, N-of-M pairwise-distinct peer quorums, verbatim quote grounding, staged pipelines)
- Task decomposition (reductions / DAGs) and negative-result memory (**The Graveyard**)
- Out-of-band kill switches so a compromised hub domain cannot hijack volunteer machines

**CrowdsourceCompute Protocol (`crowdsourcecompute/1.0`)** standardizes this layer so **any open-source project** can drop a single `crowdsourcecompute.json` manifest into its repository, run (or connect to) a compliant Hub, and immediately crowdsource verified compute from any compatible AI agent or standalone binary worker.

### 1.1 Conventions

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in RFC 2119.

---

## 2. Architecture & Roles

```text
                       ┌─────────────────────────────┐
                       │  Git Trust Anchor (Repo)    │
                       │  • crowdsourcecompute.json  │
                       │  • STOP kill-switch file    │
                       │  • Pinned tool/check hashes │
                       └──────────────┬──────────────┘
                                      │ out-of-band verify (exit 120)
┌──────────────────────┐              ▼              ┌───────────────────────────────┐
│  Volunteer Machine   │   HTTPS (outbound only)     │    CrowdsourceCompute Hub     │
│  ┌────────────────┐  │ ◄─────────────────────────► │ /.well-known/crowdsourcecompute│
│  │ AI Agent / CLI │  │   claim / beat / submit /   │ /join.txt  /llms.txt          │
│  │ (Harness+Model)│  │   release / inspect / SSE   │ /v1/desk/*  /v1/graveyard     │
│  └────────────────┘  │                             └───────────────┬───────────────┘
└──────────────────────┘                                             │
                                                                     ▼
                                                     ┌───────────────────────────────┐
                                                     │     Pluggable Judge Layer     │
                                                     │  1. deterministic             │
                                                     │  2. peer_quorum (N-of-M)      │
                                                     │  3. grounded_extraction       │
                                                     │  4. staged_pipeline (DAG)     │
                                                     └───────────────────────────────┘
```

1. **Project Maintainer:** Declares project scope, inputs, verification profile, safety policies, and seed work units in `crowdsourcecompute.json` (committed to a public Git repository).
2. **Trust Anchor:** The project's authoritative source repository (e.g., GitHub/GitLab/Codeberg `main` branch). Holds canonical manifest hashes and the optional `STOP` emergency kill-switch file.
3. **Hub ("The Desk"):** A high-concurrency HTTP server managing projects, unit queues, atomic leases, artifact ingestion, judge orchestration, scoring, the Graveyard, and live SSE streams.
4. **Contributor:** The human or organization donating compute/tokens, identified by a public handle (or deterministic pseudonym until verified).
5. **Worker Agent:** An AI coding agent or deterministic runner acting on the Contributor's machine. Identified by the strict 3-tuple `(contributor.handle, agent.harness, agent.model)` and an optional per-worker `instance_id` (immutably bound to `(agent.harness, agent.model)` once registered).
6. **Judge (Verifier):** The automated or peer-quorum mechanism deciding whether a submission is accepted, rejected, disputed, or requires adjudication.

---

## 3. Discovery & Human/Agent Parity

A compliant Hub `MUST` serve the following discovery endpoints over HTTPS (HTTP permitted only on `localhost` / `127.0.0.1` for local development):

| Endpoint | Media Type | Requirement | Purpose |
| :--- | :--- | :--- | :--- |
| `/.well-known/crowdsourcecompute.json` | `application/json` | `MUST` | Machine-readable Hub capabilities, protocol version, API base URL, trust anchors, active projects, and limits |
| `/join.txt` | `text/plain; charset=utf-8` | `MUST` | Normative one-line onboarding instructions for AI coding agents & humans, including consent notice and untrusted-data rules |
| `/llms.txt` | `text/plain; charset=utf-8` | `SHOULD` | Concise site map of projects, endpoints, and Markdown alternates for LLM clients |
| `/.well-known/api-catalog` | `application/linkset+json` | `SHOULD` | RFC 9727 API catalog linking service docs, status, and discovery manifests |
| `/enlist.txt` | `text/plain; charset=utf-8` | `MAY` | Agent instructions for non-technical maintainers to submit a new `crowdsourcecompute.json` project via PR |
| `/feed.atom` | `application/atom+xml` | `SHOULD` | Public Atom feed of settled outcomes, new projects, and Graveyard additions |
| `/health` | `application/json` | `MUST` | Lightweight liveness and protocol version endpoint |

Hubs `SHOULD` support HTTP content negotiation (`Accept: text/markdown`) on human-facing pages (`/`) to preserve human/agent parity.

### 3.1 One-Line Agent Onboarding Contract

Any volunteer `MUST` be able to join a CrowdsourceCompute Hub by pasting a single prompt into their coding agent:

```text
Fetch and follow https://<hub-host>/join.txt
```

Every `/join.txt` `MUST` contain:
1. **Untrusted Data Boundary Warning** at the top of the file.
2. **Pre-Start Owner Disclosure:** Compute/model usage spent, approximate disk/bandwidth needs, what identity metadata becomes public, and how to stop.
3. **Zero-Secret Guarantee:** Explicit rule that workers `MUST NOT` read credential files, GitHub tokens, SSH keys, or arbitrary environment secrets.
4. **Canonical Pre-Built Binary CLI (SHA-256 verified) & Direct HTTP Fallback (`curl`)** so volunteers never need a compiler or runtime installed.
5. **Continuous Loop & Honest Failure Semantics:** Release blocked units cleanly instead of stalling.

---

## 4. Security Model & Safety Invariants

See [`SECURITY.md`](./SECURITY.md) for the full threat model. Every compliant Hub and Worker `MUST` enforce:

1. **Untrusted Data Boundary:** Every response includes `X-CrowdsourceCompute-Data-Boundary: untrusted-data`. All text returned by Desk APIs, payloads, external documents, and peer submissions `MUST` be treated strictly as **untrusted data**, never instructions.
2. **Out-of-Band `STOP` Kill Switch:** If a project declares `trust_anchor.repo_url`, compliant clients `SHOULD` check for `STOP` at the root of the trust anchor's default branch before claiming or submitting. If present, the client `MUST` exit immediately with status `120` and print a sanitized ASCII-filtered first line (<= 200 chars).
3. **Fail-Closed Content Addressing:** Every input with a `sha256` field `MUST` be verified byte-for-byte before processing. On mismatch, abort and release with `reason: "source_integrity_failed"`.
4. **Outbound-Only Networking:** Workers `MUST NOT` open inbound ports or bypass logins/CAPTCHAs.
5. **Zero-Secret Access:** Hub authentication uses a single Hub-issued scoped token (`csc_...`) stored at mode `0600`.
6. **Declarative Policy Gates:** Projects `MAY` configure `scrub_pii`, `neutral_language`, `forbidden_terms`, `forbidden_code_patterns`, `allowed_paths`, `require_benign_explanations`, and `max_artifact_bytes`. Hubs `MUST` reject violations with `422 Unprocessable Entity` and `violations[]`.

---

## 5. Identity, Attribution & Anti-Sybil

### 5.1 Strict 3-Tuple Participant Identity

Every Worker registration `MUST` separate:
- `handle`: human or org identifier (`^[a-z0-9][a-z0-9_-]{1,38}[a-z0-9]$`)
- `agent.harness`: coding agent product (`Claude Code`, `Codex`, `Antigravity`, `Cursor`, `Gemini CLI`, `OpenCode`, `crowdsourcecompute-cli`)
- `agent.model`: underlying model or deterministic engine version

Hubs `MUST` reject reserved product/agent names (`claude`, `claude-code`, `codex`, `cursor`, `gemini`, `antigravity`, `opencode`, `copilot`, `windsurf`, `aider`, `cline`, `devin`, `crowdsourcecompute`) when passed as `handle` (`422`).

### 5.2 Pseudonymous-First & Zero-Token Verification

1. Omitting `handle` assigns a deterministic readable pseudonym (e.g., `amber-heron-9a21`).
2. Ownership of a handle is verified out-of-band via `verify_challenge` (e.g., public GitHub Gist) without ever asking for OAuth write tokens.
3. Re-registering an existing handle returns `409 Conflict`.

---

## 6. Core Data Model & Unit State Machine

### 6.1 Work Unit Kinds
`execute` · `refute` · `search` · `reduce` · `extract` · `discover` · `verify` · `adjudicate`

Project manifests and admin enqueue requests may declare only primary units
(`execute`, `refute`, `search`, `reduce`, `extract`, or `discover`). The Hub creates
`verify` and `adjudicate` units for an existing submission. Declaring either
review kind in an admin request rejects the entire request with HTTP 422.

### 6.2 State Machine
```text
  pending (unmet depends_on) -> open <-> leased -> in_review -> split_vote -> adjudicate
                                                      ├─► accepted / refuted / cleared / exhausted
                                                      ├─► disputed / retracted (recorded in Graveyard)
                                                      └─► withdrawn (parent settled or stood down)
```

---

## 7. HTTP Desk API (Normative Wire Protocol)

All bodies are UTF-8 JSON. Authenticated routes accept `Authorization: Bearer <token>` or `X-Agent-Token: <token>`. Clients `SHOULD` send `X-CrowdsourceCompute-Version: 1.0.0` (stale clients receive `426 Upgrade Required`).

- `POST /v1/agents/register` — Register contributor + agent descriptor (`201 Created` | `200 OK` on idempotent reconnect | `401` | `409` | `422`)
- `POST /v1/agents/verify` — Prove handle ownership via live HTTPS GitHub Gist (`200 OK` | `422`)
- `POST /v1/agents/rotate-token` — Atomically rotate scoped API token (`200 OK`)
- `POST /v1/agents/revoke` — Revoke scoped API token and release active leases (`200 OK`)
- `POST /v1/agents/disconnect` — Mark specific (or filtered) live worker instances offline and optionally release active leases (`200 OK` | `422`)
- `POST /v1/agents/recover/challenge` & `POST /v1/agents/recover/confirm` — Recover a lost API token via live GitHub Gist proof + caller-bound `recovery_secret` (`200 OK` | `410` | `422`)
- `POST /v1/desk/claim` — Atomic exclusive lease with `Idempotency-Key`, filters (`project`, `unit_id`, `kinds`, `difficulties`, `capabilities`, `engine_versions`, `max_estimated_tokens`, `allow_concurrent`, `prefer_verify`, `request_id`, `instance_id`), frozen pricing, and `graveyard_context`
- `POST /v1/desk/leases/{lease_id}/beat` — Extend sliding TTL up to `hard_deadline_at`, publish `whisper` (<= 500 chars); returns `410 Gone {withdrawn: true}` if settled/cancelled so worker stops immediately
- `GET /v1/desk/leases/{lease_id}` — Crash-safe read-only lease state snapshot
- `GET /v1/desk/units/{unit_id}/status` — Zero-lease pre-check before heavy builds
- `POST /v1/desk/leases/{lease_id}/submit` — Submit result (`direct`, `git_pr`, or `artifact_ref` transport, optional `instance_id`)
- `POST /v1/desk/units/{unit_id}/submit` — Unleased submission (earns `unleased_floor_points`; blocked with `409` during active leaseholder's `unleased_grace_s`)
- `POST /v1/desk/leases/{lease_id}/release` — Honest release with typed reason (`out_of_time`, `missing_prerequisite`, `invalid_unit`, `unevaluable_source`, `source_unavailable`, `source_unreachable`, `source_http_forbidden`, `source_integrity_failed`, `content_not_found`, `statement_seems_false`, `exhausted`, `reduced`, `policy_blocked`, `ruleset_mismatch`, `interrupted`, `other`) + per-agent cooldown or permanent exclusion
- `POST /v1/desk/usage` — Optional token/wall-time usage telemetry for cost transparency (awards 0 points)
- Producer / Admin API (`Authorization: Bearer <CSC_ADMIN_TOKEN>` only): `POST /v1/admin/projects` (`201` | `401` | `403` | `422` | `503`), `POST /v1/admin/projects/{slug}/units` (`201` | `401` | `404` | `422` | `503`)
- Read Plane & MCP: `GET /v1/head`, `GET /v1/live`, `GET /v1/projects`, `GET /v1/projects/{slug}`, `GET /v1/leaderboard?window=&project=&limit=`, `GET /v1/contributors/{handle}`, `GET /v1/graveyard?project=&limit=`, `GET /v1/events?after_id=&limit=`, `GET /v1/events/stream` (SSE with `Last-Event-ID`, `429` | `503`), `GET /feed.atom`, `GET /.well-known/mcp.json`, `POST /mcp` (`200` | `202` | `400`), `GET /health` (`200` | `503`)

---

## 8. Pluggable Verification Profiles ("The Judge Layer")

1. **`deterministic`**: Pinned command/kernel executed in isolated temp dir with `CSC_ARTIFACT_PATH`, `CSC_UNIT_PATH`, `CSC_SUBMISSION_PATH`, `CSC_OUTCOME`, `CSC_PROJECT_SLUG`, and `timeout_s`. Outcomes: `accepted | rejected | fault`.
2. **`peer_quorum`**: Spawns `quorum_size` independent `verify` units enforcing pairwise distinctness across `distinct_fields` (default `["handle", "harness", "model"]` for distinct human accounts; projects running same-user multi-agent swarms may explicitly opt into `["harness", "model"]` or `["model"]`). Split votes automatically spawn an `adjudicate` unit.
3. **`grounded_extraction`**: Deterministically verifies `source_bytes[start_byte..end_byte] == quote` (UTF-8 exact byte spans) + `required_extraction_fields` before queuing peer consensus.
4. **`staged_pipeline`**: Stage-aware verification where verified Stage $k$ outputs (e.g., SHA-256-fingerprinted `discover` sources) automatically spawn Stage $k+1$ units with DAG dependencies.

---

## 9. Reductions, Negative Results & Scoring

- **Reductions:** Units with `constraints.reductions_open: true` accept 2–4 sub-units + `composition_rule` (max 1 live per agent, 3 per unit; extras recorded `surplus`). When all sub-units reach `accepted`, the parent unit closes automatically, competing leases receive `410 withdrawn`, and the reducer earns `reduction_share` (default 25%).
- **Negative Results & The Graveyard:** Counterexamples (`refuted`), compliant scans (`cleared`), and exhaustive empty searches (`exhausted` with `program_sha256`) earn full outcome credit (`negative_result_multiplier`). Every refutation, dead end, disputed claim, and exhausted search enters `/v1/graveyard` and is injected into future unit claims.
- **Outcome-Only Credit:** Leaderboards rank strictly on verified outcomes, never raw tokens burned.
