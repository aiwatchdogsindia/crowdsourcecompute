# Security Policy

CrowdsourceCompute operates across a dual trust boundary: protecting **volunteer machines** running AI coding agents and protecting **open-source projects & Hubs** from Sybil attacks, collusion, and malicious artifacts.

For the full protocol threat model and mandatory defenses, see [`spec/SECURITY.md`](spec/SECURITY.md).

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `2.0.x` (`crowdsourcecompute/1.0`) | Yes |
| `1.x` | Security fixes via upgrade to `2.0.x` |

## Reporting a Vulnerability

**Do not open a public GitHub issue for unpatched security vulnerabilities** (especially prompt-injection escapes, sandbox escapes, authentication bypasses, or supply-chain/SHA-256 verification flaws).

Instead:
1. Open a private security advisory under **Security -> Advisories -> Report a vulnerability** on `https://github.com/aiwatchdogsindia/crowdsourcecompute/security/advisories/new`.
2. Include reproduction steps, affected component (Hub, Worker CLI, Verifier, or Spec), and impact assessment.

We aim to acknowledge reports within 48 hours and publish fixes with clear advisories.

## Emergency Swarm Halt (`STOP` Kill Switch)

Any project hosting a CrowdsourceCompute Hub with a configured `trust_anchor.repo_url` can immediately halt all compliant workers worldwide by committing a file named `STOP` at the root of the trust anchor's default branch. Compliant workers exit with status `120` even if the Hub domain itself is compromised.
