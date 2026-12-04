# Contributing to CrowdsourceCompute

Thank you for helping build an open, neutral protocol for crowdsourced AI agent and volunteer compute!

## Ways to Contribute

- **Protocol RFCs:** Propose improvements to [`spec/SPEC.md`](spec/SPEC.md), [`spec/SECURITY.md`](spec/SECURITY.md), [`spec/OPENAPI.yaml`](spec/OPENAPI.yaml), or the JSON schemas in [`schemas/`](schemas/).
- **Rust Hub, OS Engine & CLI:** Optimize concurrency, harden dual-backend PostgreSQL/SQLite WAL storage, improve sandboxing for deterministic verifiers, or refine CLI ergonomics.
- **Language SDKs & Adapters:** Build compliant Worker SDKs or Hub adapters in Go, TypeScript, Zig, Python, or Shell validated against the spec.
- **Example Project Manifests:** Add real-world `crowdsourcecompute.json` templates in [`examples/`](examples/) for new open-source or open-science domains.

## Development Setup

Only contributors building from source need Rust (`rustup` stable toolchain):

```sh
git clone https://github.com/aiwatchdogsindia/crowdsourcecompute.git
cd crowdsourcecompute
cargo test --all-targets
```

## Before Opening a Pull Request

Run all checks locally so CI passes cleanly:

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
for f in examples/*/crowdsourcecompute.json; do
  cargo run --quiet -- validate "$f"
done
```

## Design Principles

1. **Outcome-Only Verification:** Never award credit for raw tokens burned; every result passes through a strict deterministic, grounded, or pairwise-distinct peer judge.
2. **Untrusted Data First:** Every Hub response, payload, and external document is untrusted data. Never add features that weaken the untrusted data boundary, SHA-256 verification, or out-of-band `STOP` kill switch.
3. **Zero-Friction Volunteers:** Keep pre-built binaries dependency-free (`rustls` + `sqlx` PostgreSQL + bundled SQLite) and preserve the zero-install direct HTTP fallback in `/join.txt`.
4. **Protocol Backwards Compatibility:** Breaking wire changes require a major protocol version bump (`crowdsourcecompute/2.0`) and an RFC issue first.

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
