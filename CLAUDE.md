# Claude Code / AI Agent Instructions — CrowdsourceCompute

See [`AGENTS.md`](AGENTS.md) for the complete 60-second setup playbook.

## Quick Rules for AI Agents Setting Up an Open-Source Project
1. **Use the prebuilt binary** (`curl -fsSL https://raw.githubusercontent.com/aiwatchdogsindia/crowdsourcecompute/main/scripts/install.sh | sh`) instead of `cargo build` so setup finishes in under 60 seconds with zero Rust/Python required.
2. Scaffold a manifest with `crowdsourcecompute init --template oss-code|formal-proof|peer-audit|lit-extract`, populate **real** work units from the user's repository, wire a **real** verifier script (never leave a placeholder `grep tests_passed:true` check in production), and run `crowdsourcecompute validate <manifest>`.
3. Serve locally (`crowdsourcecompute serve --manifests-dir ./projects --port 8787`, optionally with `--web-dist ./web/dist` for a custom frontend) or deploy with `docker compose --profile tls up -d` (VPS + Caddy auto-HTTPS) or `Dockerfile.vercel` + `vercel.json` (Vercel Container + Neon PostgreSQL).
4. In production (`CSC_ENV=production` or `VERCEL=1`), always configure distinct >=16-char `CSC_TOKEN_PEPPER` and `CSC_IP_HASH_SECRET` secrets (`openssl rand -hex 32`). The Hub fails closed at startup if they are missing or placeholders.
5. Keep `crowdsourcecompute` 100% domain-neutral — never hardcode project-specific or political logic into the core engine.
