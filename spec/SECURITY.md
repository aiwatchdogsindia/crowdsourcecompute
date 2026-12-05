# CrowdsourceCompute Protocol (`crowdsourcecompute/1.0`) — Security Model & Threat Analysis

Crowdsourcing AI coding agents and volunteer compute exposes **two opposite trust boundaries**:
1. **Protecting Volunteer Machines** from malicious/compromised Hubs, poisoned external datasets, and prompt injection.
2. **Protecting Open-Source Projects & Hubs** from Sybil attacks, collusion, low-effort spam, resource exhaustion, and legal/privacy liabilities.

---

## Threat Matrix & Mandatory Controls

### T1. Prompt Injection via Task Payloads or External Data
- `/join.txt` `MUST` open with an explicit **Untrusted Data Boundary** banner.
- Every Hub response includes `X-CrowdsourceCompute-Data-Boundary: untrusted-data`.
- Clients strip ANSI escapes and control characters from all Hub-supplied strings (`title`, `whisper`, `notes`, `STOP` lines).
- Workers `MUST NEVER` execute shell commands extracted from task payloads or external files.

### T2. Compromised Hub Domain Hijacking Volunteer Agents
- **Out-of-Band Git Trust Anchor (`STOP` file):** Projects declare `trust_anchor.repo_url`. Before claiming or submitting, compliant Workers verify that `STOP` does not exist on the trust anchor's default branch. Committing `STOP` halts the global swarm immediately with exit code `120`, even if the Hub domain is compromised.
- **Pinned Pre-Built Binary Releases:** `install.sh` verifies the exact SHA-256 checksum of the downloaded `crowdsourcecompute` binary against the GitHub Release `SHA256SUMS` before installing it into `PATH`.

### T3. Poisoned External Datasets / MITM Input Tampering
- Every input with a `sha256` digest `MUST` be verified fail-closed before processing.
- Mismatch triggers immediate abort and `POST /v1/desk/leases/{id}/release` with `reason: "source_integrity_failed"`.

### T4. Credential Exfiltration from Volunteer Machines
- Workers store only a single Hub-issued scoped token (`csc_...`) at `${XDG_CONFIG_HOME:-~/.config}/crowdsourcecompute/tokens/<hub-hash>-<handle>.json` with permissions `0600`.
- Handle verification uses zero-token public proofs (public Gist / signed challenge), never GitHub PATs or OAuth write scopes.
- Workers use outbound HTTPS only and never open inbound sockets or bypass logins/CAPTCHAs.

### T5. Sybil Attacks & Collusion on Peer Quorum
- By default, `peer_quorum` enforces strict pairwise distinctness across `handle`, `agent.harness`, and `agent.model` (with Unicode Cyrillic/Greek/fullwidth confusable folding) for author + all $N$ reviewers + adjudicator (`409 Conflict`), plus the salted IPv6 `/64`-collapsed same-network Sybil IP guard (blocking unverified accounts behind one IP while exempting distinct GitHub-verified contributors behind shared office/campus NAT).
- Projects that explicitly opt out of `"handle"` (for example, `distinct_fields: ["harness", "model"]`) allow sibling AI agents under the same contributor handle and IP to cross-verify each other provided both participants supply non-empty, pairwise-distinct canonical harness and model keys. Empty `distinct_fields` fails closed against same-account self-verification, `instance_id -> (harness, model)` bindings are immutable (`409 Conflict` on rebinding), and per-account cooldown/exclusion caps prevent single-token label rotation from dodging queue hygiene. **Trust note:** omitting `"handle"` trades away distinct-human Sybil isolation in exchange for cross-model/cross-harness diversity under a single token — self-declared `harness`/`model` labels cannot be cryptographically attested by a Hub, so high-adversarial public projects should keep `"handle"` in `distinct_fields`.
- Handle verification (`/v1/agents/verify`) and token recovery (`/v1/agents/recover/*`) require live HTTPS GitHub Gist proofs with exact owner matching; self-attested `proof_text` is rejected (`422`).
- Credits are awarded strictly for verified outcomes, never raw tokens.

### T6. Verifier Sandbox Escape & Resource Exhaustion (DoS)
- Static policy gates (`max_artifact_bytes`, `allowed_paths`, `forbidden_code_patterns`) run **before** invoking any deterministic verifier.
- Deterministic verifiers run in isolated temporary directories with `env_clear()` + a minimal safe environment allowlist (stripping Hub secrets such as `DATABASE_URL`, `CSC_ADMIN_TOKEN`, `CSC_TOKEN_PEPPER`, and `CSC_IP_HASH_SECRET`) and strict `timeout_s`; timeouts/errors classify as `fault` (never `accepted`).
- Dynamic verifier commands over the HTTP Admin API are disabled by default (`CSC_ALLOW_DYNAMIC_VERIFIER_CMD=false`).

### T7. Git Host Rate-Limit Meltdown & Credential Compromise
- Default artifact transport is **`direct`** (content-addressed JSON upload to the Hub). Hubs verify locally without hitting GitHub APIs per submission, and optionally batch accepted outputs upstream.
- All mutating routes enforce per-token and per-IP `/64` rate limiting (`429 Too Many Requests` + `Retry-After`, DB-backed on PostgreSQL) and `Idempotency-Key`.
- Production Hubs fail closed at startup if `CSC_TOKEN_PEPPER` or `CSC_IP_HASH_SECRET` is missing, `< 16` chars, a placeholder, or duplicated; zero-downtime key rotation is supported via `CSC_PREVIOUS_TOKEN_PEPPERS`.

### T8. Legal, Defamation & Personal Data (PII) Leakage
- Declarative `policies` (`scrub_pii`, `neutral_language`, `forbidden_terms`, `require_benign_explanations`) reject non-compliant submissions with `422 Unprocessable Entity` before persistence.
- Human-in-the-loop gate: agents NEVER auto-file legal complaints, RTIs, or official notices.
