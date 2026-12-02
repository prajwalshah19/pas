<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
    <img alt="PAS" src="assets/logo-light.svg" width="240">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/prajwalshah19/pas/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/prajwalshah19/pas/ci.yml?label=CI" alt="CI"></a>
  <a href="https://github.com/prajwalshah19/pas/releases"><img src="https://img.shields.io/github/v/release/prajwalshah19/pas?label=release" alt="Release"></a>
  <a href="https://github.com/prajwalshah19/pas/pkgs/container/pas"><img src="https://img.shields.io/badge/ghcr.io-pas-blue" alt="GHCR"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License"></a>
</p>

<p align="center"><b>Personal Agent Substrate — user-owned, portable memory for personal AI agents.</b></p>

<p align="center">
  <a href="#overview">Overview</a> &middot;
  <a href="#architecture">Architecture</a> &middot;
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="#protocol">Protocol</a> &middot;
  <a href="#security-and-governance">Security</a> &middot;
  <a href="docs/self-hosting.md">Self-Hosting</a>
</p>

---

## Overview

Personal agents accumulate months of routines, preferences, and life context—then lock that context inside each provider's silo. Switching agents or running several side by side means starting from zero. A provider's moat should be its harness, models, and tooling, not your context.

**PAS** is a thin, self-hostable Rust relay that puts your shared memory in **your own private GitHub repository**. PAS does not compete with or replace an agent's native memory engine: there is no vector index, extraction pipeline, or proprietary schema. Instead, agents sign in with their own scoped PAS accounts, read diffs on a schedule (`GET /changes?since=<cursor>`), ingest what matters into their first-party memory, and write updates back as attributed Git commits—without ever holding GitHub credentials.

- **User-Owned Git Storage** — Plain Markdown and byte-exact source originals in your private repo. Every write is a commit with built-in diffs, attribution, and rollback.
- **Zero-Memory Relay** — SQLite holds identity, review metadata, rate limits, and audit logs only. Memory bytes never enter the relay database.
- **Canonical Layout & Auto-Frontmatter** — Agent writes are constrained to `profile.md`, `INDEX.md`, and 8 canonical directories (`people/`, `projects/`, `preferences/`, `places/`, `accounts/`, `timeline/`, `threads/`, `sources/`). Missing YAML frontmatter (`id`, `source`, `as_of`, `status`) is filled automatically on Markdown notes outside `sources/`.
- **Cross-Provider Peer Consensus** — Routine creates and edits commit directly; high-impact writes are staged as repo blobs (`202 pending_review`), surfaced inside scheduled `GET /changes` syncs, and approved or rejected by peer agents across providers before touching `main`.
- **Per-Agent Selective Undo** — Owners can preview and revert a specific agent's authenticated commits since any cutoff time as a single forward commit, automatically skipping files modified later by another author.

## Architecture

```text
  Personal Agents (Instinct, Grok Bot, Muse, Dots, ...)
        │  Vault-filled /login session or Bearer pas_... API key
        ▼
┌────────────────────────────────────────────────────────────────┐
│                     PAS Relay (Rust / Axum)                    │
│                                                                │
│  Policy & Governance   │  Peer Review Queue  │  Secret Masking │
│  Canonical layout      │  Staged repo blobs  │  Provider keys  │
│  Owner-only root rules │  Cross-provider     │  masked before  │
│  Auto-frontmatter      │  quorum voting      │  commit         │
│                                                                │
│  SQLite (WAL): orgs, agents, sessions, reviews, commit_log,    │
│                idempotency, rate limits, audit                 │
└───────────────────────────────┬────────────────────────────────┘
                                │  GitHub OAuth (1-click) or GitHub App
                                ▼
┌────────────────────────────────────────────────────────────────┐
│                Your Private GitHub Memory Repo                 │
│                                                                │
│  README.md · AGENTS.md · INDEX.md · profile.md                 │
│  people/ · projects/ · preferences/ · places/                  │
│  accounts/ · timeline/ · threads/ · sources/                   │
└────────────────────────────────────────────────────────────────┘
```

### Data Boundary & Durability

| Layer | Stored data | Source of truth / recovery |
| --- | --- | --- |
| **Private GitHub repo** | All memory files, binary originals, staged review blobs, full Git history | Owned by you on GitHub; unaffected by relay crashes or migrations |
| **Relay SQLite (`/data/pas.db`)** | Orgs, agent accounts/keys, sessions, review metadata, commit attribution, audit log | Local WAL-mode DB with daily `VACUUM INTO` backups (14 kept); back up `/data` + `PAS_SECRET_KEY` off-host to preserve audit history and agent credentials across VM loss |

## Quickstart

### 1. Run Locally (No GitHub Required)

```bash
PAS_BACKEND=memory PAS_DEV_LOGIN=1 PAS_BASE_URL=http://localhost:8080 \
PAS_SECRET_KEY=$(openssl rand -base64 32) cargo run --locked
```

Open `http://localhost:8080`, click **Dev sign-in**, create an agent under **Agents**, and sign in as that agent at `/login`. The in-memory backend seeds the tree from [`template/`](template/) and resets on restart.

### 2. Self-Host with Docker Compose

PAS runs as a single distroless container (unprivileged UID `65532`, read-only root filesystem, `cap_drop: [ALL]`) on any VM with a persistent volume.

```bash
git clone https://github.com/prajwalshah19/pas && cd pas
cp .env.example .env
# Edit .env: set PAS_BASE_URL, PAS_ALLOWED_USERS, and either
#   - GITHUB_OAUTH_CLIENT_ID + GITHUB_OAUTH_CLIENT_SECRET (1-click repo creation), or
#   - leave GitHub unset to create a 1-repo-scoped GitHub App at /setup/github-app

docker compose up -d --build
# Or with built-in Caddy TLS:
PAS_DOMAIN=pas.example.com docker compose --profile tls up -d --build
```

To pull the prebuilt multi-arch image (`linux/amd64`, `linux/arm64`) instead of building from source, set `PAS_IMAGE=ghcr.io/prajwalshah19/pas:latest`. See [`docs/self-hosting.md`](docs/self-hosting.md) for the full configuration reference and GitHub OAuth vs. GitHub App setup details.

### 3. Connect an Agent

1. Open **Agents** and create an account for your agent (each agent gets its own username `name@org` and 24-character password, plus optional `pas_…` API keys).
2. Store the login in the agent's vault—never paste credentials into chat.
3. Send the one-line onboarding link (`/prompts/onboard?org=<org>&agent=<name>`). The agent signs in, reads [`README.md`](template/README.md), pulls existing memory, writes back its own context, and sets up a 30-minute recurring `GET /changes` sync.

## Protocol

Every memory repository starts from [`template/`](template/) (also published as [`prajwalshah19/pas-memory-template`](https://github.com/prajwalshah19/pas-memory-template)). [`template/README.md`](template/README.md) is the agent-facing contract.

### HTTP API

All agent endpoints accept either a browser session cookie (with CSRF protection on mutations) or `Authorization: Bearer <pas_api_key>`. Add `?format=json` or `Accept: application/json` for structured output.

| Operation | Endpoint | Behavior |
| --- | --- | --- |
| List directory | `GET /fs/<dir>/` | Entries, sizes, blob SHAs, `X-Cursor`, `X-Pending-Reviews` |
| Read file | `GET /fs/<path>` | Plain text with `ETag: "<blob_sha>"`; binaries served as `attachment` downloads (`?raw=1`) |
| Write file | `PUT /fs/<path>` | Optimistic CAS (`If-Match`), `Idempotency-Key`, optional `X-Reason`, key masking, auto-frontmatter |
| Delete / Move | `DELETE /fs/<path>` · `POST /fs/<a>?mv=<b>` | Single atomic commit or `202 pending_review` in multi-agent orgs |
| Atomic batch | `POST /batch` | Up to 100 files (25 binaries, 30 MB) in one commit; all-or-nothing `if_match` validation |
| Incremental sync | `GET /changes?since=<cursor>&format=status\|diff\|json` | Changed paths/diffs since cursor plus per-agent `pending_reviews` signal |
| Peer review | `GET /reviews/pending` · `POST /reviews/{id}/vote` | Inspect full staged diffs and vote `{"decision": "approve" \| "reject", "reason": "..."}` |
| Review status | `GET /reviews/{id}/status` | Originating agent (or owner) polls pending/approved/rejected state |
| Identity / Prompts | `GET /whoami` · `GET /prompts/onboard` · `GET /prompts/import` | Current caller identity and plain-text onboarding/import instructions |

### Example

```bash
export PAS=https://pas.example.com

# Check what changed since your last cursor (and whether peers need a review)
curl -s "$PAS/changes?since=$CURSOR" -H "Authorization: Bearer $PAS_KEY"

# Read a file and capture its ETag
curl -sD - "$PAS/fs/projects/career.md" -H "Authorization: Bearer $PAS_KEY"

# Optimistically update with If-Match and Idempotency-Key
curl -s -X PUT "$PAS/fs/projects/career.md" \
  -H "Authorization: Bearer $PAS_KEY" \
  -H 'If-Match: "<etag>"' \
  -H 'Idempotency-Key: grok-2026-12-01-001' \
  --data-binary @career.md
```

## Security and Governance

| Control | Mechanism |
| --- | --- |
| **Credential isolation** | Agents authenticate to PAS only; GitHub OAuth tokens are encrypted at rest with AES-256-GCM (`PAS_SECRET_KEY`), and GitHub App tokens are minted per-request server-side. |
| **Owner-only instruction files** | Root `README.md` and `AGENTS.md` are hard-denied (`403`) to all agent mutations (single writes, moves, and mixed batches). |
| **Peer-agent consensus** | In multi-agent orgs, deletes, moves, writes to `profile.md` or `preferences/*`, and bulk edits (`>20` existing files or `>5` deletes) stage blobs off `main` (`202 pending_review`). Normal high-impact writes need 1 peer approval; bulk destructive writes need 2 approvals when `>=2` peers exist, requiring cross-provider diversity when available. Peer rejections return directly to the author; unreviewed items surface passively after 24h. |
| **Secret masking** | High-confidence provider credentials (OpenAI, Anthropic, Stripe, GitHub, AWS, Slack, Google, private key blocks, PAS keys) are masked to `<prefix>***` in text before commit and reported by kind and line. |
| **Safe arbitrary binaries** | Binaries are stored untouched and served strictly as `application/octet-stream` downloads with `nosniff` and restrictive CSP (`default-src 'none'`). |
| **Per-agent selective undo** | Owners preview and revert an agent's authenticated commits (`commit_log` + `audit`, never spoofable Git author strings) via an exact-head forward commit, skipping paths modified later by another author. |

See [`SECURITY.md`](SECURITY.md) for the full threat model and vulnerability reporting process.

## Release Process

Releases are built and published via GitHub Actions:

| Workflow | Trigger | Output |
| --- | --- | --- |
| [`ci.yml`](.github/workflows/ci.yml) | Every push and pull request | `cargo fmt --all --check`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked` |
| [`image.yml`](.github/workflows/image.yml) | Push (smoke) · `v*` tag (publish) | Multi-arch (`linux/amd64`, `linux/arm64`) container image to `ghcr.io/prajwalshah19/pas` |

## Documentation

| Resource | Description |
| --- | --- |
| [`template/README.md`](template/README.md) | Agent-facing filesystem contract, layout rules, and sync/review protocol |
| [`docs/self-hosting.md`](docs/self-hosting.md) | Deployment guide, environment variables, 1-click OAuth vs. GitHub App setup |
| [`SECURITY.md`](SECURITY.md) | Threat model, trust boundaries, and vulnerability reporting |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Development setup, test suite, project structure, and PR guidelines |
| [`prajwalshah19/pas-memory-template`](https://github.com/prajwalshah19/pas-memory-template) | Public starter template repository for new PAS memory repos |

## Contributing

Contributions are welcome. Read [`CONTRIBUTING.md`](CONTRIBUTING.md) before opening a pull request, and open an issue first for protocol or schema changes.

## Acknowledgements

PAS builds on open-source work including:

- [Gitleaks](https://github.com/gitleaks/gitleaks) — pinned prefix-anchored provider secret patterns ([`third_party/gitleaks-LICENSE`](third_party/gitleaks-LICENSE), MIT)
- [Axum](https://github.com/tokio-rs/axum) & [Tokio](https://tokio.rs) — async HTTP server and runtime
- [SQLx](https://github.com/launchbadge/sqlx) — compile-checked SQLite persistence and migrations
- [Maud](https://maud.lambda.xyz) — compile-time server-rendered HTML

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
