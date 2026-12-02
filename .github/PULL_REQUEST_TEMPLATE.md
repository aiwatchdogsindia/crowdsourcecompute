## Summary

<!-- Describe what this PR changes and why. -->

## Checklist

- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --all-targets -- -D warnings` passes
- [ ] `cargo test --all-targets` passes
- [ ] Protocol spec / OpenAPI / JSON schemas updated if wire format changed
- [ ] Untrusted data boundary, SHA-256 verification, and `STOP` kill-switch invariants preserved
