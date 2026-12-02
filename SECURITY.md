# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in PAS, please report it privately.

**Do NOT open a public GitHub issue.**

Report vulnerabilities via [GitHub Security Advisories](https://github.com/prajwalshah19/pas/security/advisories/new). We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.

## Scope

This policy covers the PAS relay server and its embedded template:

- Authentication, session handling, CSRF enforcement, and rate limiting (`src/auth.rs`, `src/login.rs`, `src/admin.rs`)
- Cryptographic storage and verification (`src/crypto.rs`: Argon2id password hashing, AES-256-GCM encryption for stored OAuth tokens, GitHub webhook HMAC-SHA256 verification)
- Write governance and isolation (`src/policy.rs`, `src/fs.rs`, `src/review.rs`, `src/undo.rs`): root instruction protection, canonical layout checks, staged-blob review isolation, quorum enforcement, approval re-validation, and authenticated commit attribution
- Secret masking (`src/secrets.rs`) and binary download / CSP headers (`src/lib.rs`, `src/fs.rs`)
- Container hardening (`Dockerfile`, `docker-compose.yml`)

Vulnerabilities in upstream dependencies are out of scope unless they are exploitable through PAS, in which case we still appreciate a report.

## Threat Model & Trust Boundaries

PAS is designed around explicit boundaries rather than trying to be an agent sandbox:

- **GitHub credential isolation:** Agents never receive GitHub tokens or SSH keys. Each agent authenticates only to PAS with a revocable per-agent account or API key.
- **Zero-memory relay database:** Memory file contents and staged review blobs live exclusively in the user's private GitHub repository—never in SQLite.
- **OAuth App vs. GitHub App scoping:**
  - *1-click OAuth App (`GITHUB_OAUTH_*`)* requests GitHub's `repo` scope so PAS can automatically create and seed a private `pas-memory` repository during sign-in. This grants the relay's encrypted user token access to private repositories on the account.
  - *GitHub App (`GITHUB_APP_*` or `/setup/github-app`)* restricts PAS strictly to the single repository the owner installs it on. Operators who require single-repo least privilege should use GitHub App mode.
- **Cross-agent governance:** Root `README.md` and `AGENTS.md` are owner-only (`403` to agents). High-impact agent writes require peer consensus in multi-agent orgs, and any agent's authenticated writes can be selectively undone by the owner via a forward commit. Peer review mitigates accidental mistakes and obvious corruption; it is **not** a complete defense against a fully compromised or prompt-injected agent, which is bounded instead by owner-only instruction files, revocation, audit logs, and selective undo.
- **Untrusted file contents & prompt injection:** PAS stores arbitrary file types byte-exact, never opens or renders binaries, serves them strictly as `application/octet-stream` downloads with `X-Content-Type-Options: nosniff`, and serves HTML with `default-src 'none'`. Defending against indirect prompt injection inside imported documents or untrusted binaries opened locally is the responsibility of each client agent's harness.
- **Secret masking limits:** Masking (`src/secrets.rs`) replaces high-confidence, prefix-anchored provider keys in UTF-8 text before commit. It intentionally does not scan binaries or attempt generic password/card detection; unrecognized secrets pass through unchanged.
- **Relay availability & SQLite backups:** A crash or restart preserves committed state in SQLite WAL mode on `/data`. Permanent loss of the `/data` volume loses relay state (agent logins, API keys, review history, audit log) unless `/data/backups` and `PAS_SECRET_KEY` are backed up off-host; user memory files and Git history remain intact on GitHub.

## Disclosure

Confirmed vulnerabilities will be published through [GitHub Security Advisories](https://github.com/prajwalshah19/pas/security/advisories) after a fix is released. Reporters are credited unless they prefer to remain anonymous.
