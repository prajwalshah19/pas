# Contributing to PAS

Thanks for your interest in contributing to PAS.

## Before You Start

- **Open an issue first** for protocol changes, new governance rules, schema migrations, or architectural changes so we can agree on the design before writing code.
- **Keep PRs focused and substantive.** Drive-by typo or rewording PRs without material clarity or bug-fix value may be closed.
- **Preserve core invariants:**
  - Memory bytes live only in the user's private GitHub repo (never in SQLite).
  - Agents never receive GitHub credentials.
  - Every state-changing browser request requires CSRF validation.
  - Keep PAS minimal: no search engine, vector DB, or client-side JS framework.

## Prerequisites

- [Rust stable](https://rustup.rs/) (Edition 2024) with `rustfmt` and `clippy`
- Docker (optional, for testing the container build and `scripts/smoke-image.sh`)

## Running Locally

The in-memory backend lets you run and exercise the full relay without a GitHub App or OAuth credentials:

```bash
PAS_BACKEND=memory PAS_DEV_LOGIN=1 PAS_BASE_URL=http://localhost:8080 \
PAS_SECRET_KEY=$(openssl rand -base64 32) cargo run --locked
```

Open `http://localhost:8080` and click **Dev sign-in**.

## Testing, Formatting, and Linting

CI enforces all three checks below on every push and pull request:

```bash
# Formatting
cargo fmt --all --check

# Lints (warnings are errors)
cargo clippy --all-targets --locked -- -D warnings

# Full test suite (unit, allowlist, HTTP API, GitHub wiremock, self-host)
cargo test --locked
```

If your change touches `Dockerfile`, `.dockerignore`, or container startup, also run the container smoke test:

```bash
docker build -t pas:local .
./scripts/smoke-image.sh pas:local
```

## Project Structure

```text
pas/
├── src/
│   ├── main.rs            # Entrypoint, privilege drop, background purge & daily DB backup
│   ├── lib.rs             # Axum router, body limits, security headers
│   ├── config.rs          # Environment config, secret key generation, OAuth/App loading
│   ├── auth.rs            # Principal extraction (owner cookie, agent cookie, API key) & CSRF
│   ├── login.rs           # Agent login, logout, /whoami
│   ├── admin.rs           # Admin GitHub OAuth, first-run App manifest setup, agents, audit
│   ├── policy.rs          # Owner-only root files, canonical layout, frontmatter fill, quorum
│   ├── fs.rs              # /fs/* CRUD, /edit/*, atomic /batch, If-Match + CAS retry loop
│   ├── changes.rs         # /changes (status, diff, json) + per-agent pending_reviews signal
│   ├── review.rs          # Staged-blob peer review queue, voting, owner override
│   ├── undo.rs            # Per-agent selective undo planner and forward CAS commit
│   ├── secrets.rs         # Prefix-anchored provider key masking (pinned Gitleaks subset)
│   ├── crypto.rs          # Argon2id, AES-256-GCM, HMAC-SHA256, constant-time compare
│   ├── store.rs           # SQLite queries and migrations runner
│   ├── repo/
│   │   ├── mod.rs         # RepoBackend trait
│   │   ├── github.rs      # GitHub App & OAuth Git Data API client
│   │   └── memory.rs      # In-memory linear-commit backend for dev and tests
│   ├── prompts.rs         # /prompts/onboard and /prompts/import templates
│   ├── template.rs        # Embedded memory repo starter files
│   ├── types.rs           # Validated newtypes (MemPath, AgentName, OrgSlug) & providers
│   ├── views.rs           # Server-rendered Maud HTML pages
│   ├── web.rs             # Content negotiation, cookies, HTML error middleware
│   └── webhooks.rs        # GitHub webhook signature verification & cache invalidation
├── migrations/            # Additive SQLite schema migrations (0001..0008)
├── template/              # Starter files seeded into every new memory repository
├── tests/                 # Integration tests (api, allowlist, github wiremock, self_host)
├── docs/                  # Self-hosting and operational guides
├── scripts/               # Container smoke test script
└── third_party/           # Third-party attributions (Gitleaks MIT license)
```

## Submitting a Pull Request

1. Fork the repository and branch from the latest `main`.
2. Add tests covering new behavior or bug fixes (prefer `tests/api.rs` for HTTP/governance flows and `tests/github.rs` with `wiremock` for GitHub API interactions).
3. Keep database migrations additive and ensure existing databases upgrade cleanly without foreign-key violations.
4. Run `cargo fmt --all --check`, `cargo clippy --all-targets --locked -- -D warnings`, and `cargo test --locked`.
5. Write a concise PR description explaining **what changed, why, and how you verified it**.

For security vulnerabilities, do not open a PR or public issue—follow [`SECURITY.md`](SECURITY.md).

## License

By contributing to PAS, you agree that your contributions will be licensed under the [Apache License, Version 2.0](LICENSE).
