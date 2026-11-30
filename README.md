# PAS relay

A memory you own, shared with your personal agents (Grok Bot, Muse, Instinct, dots, …).
Memory is a plain tree of Markdown files in **your private GitHub repo**. Agents read and write it
through this relay over HTTP or in their browser. They sign in with a PAS login kept in their
own vault; they never get GitHub credentials.

- Agent contract: [`template/README.md`](template/README.md) (the entry point every memory repo starts with)
- Design: *Memory Substrate — v1 Spec* and *PAS Relay — Implementation Spec*

## Use it or run your own

- **Connect your memory repo to a running PAS**: sign in with GitHub, open **Setup**, create a
  private repo (empty is fine), and install the instance's App on only that repo.
- **Run your own instance**: deploy, set `PAS_ALLOWED_USERS` to your GitHub login, open the URL,
  and click **Create the GitHub App**. No GitHub App to register by hand, no keys to copy.

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/prajwalshah19/pas)

Also: Docker Compose on any VM, Fly.io (`fly.toml`), and Railway (`railway.json`). The Render,
Fly.io, and Railway configs are untested so far. Vercel and
DigitalOcean App Platform don't fit (no persistent volume). Full guide:
[`docs/self-hosting.md`](docs/self-hosting.md).

## Run locally (no GitHub needed)

```sh
PAS_BACKEND=memory PAS_DEV_LOGIN=1 PAS_BASE_URL=http://localhost:8080 \
PAS_SECRET_KEY=$(openssl rand -base64 32) cargo run
```

Open http://localhost:8080 → **Dev sign-in** → Agents → add one, then sign in as it at `/login`.
The memory backend keeps files in RAM (lost on restart) and is seeded from `template/`.

## Test

```sh
cargo test     # unit, HTTP end-to-end (memory backend), GitHub backend against a mock API
```

## Configuration

See [`.env.example`](.env.example) and the table in [`docs/self-hosting.md`](docs/self-hosting.md#configuration).
With `PAS_BACKEND=github` the relay needs a GitHub App (Contents read/write, Metadata read):
create it at `/setup/github-app` on first run, or register one by hand and set `GITHUB_*`.

## Layout

```
src/
  main.rs       config, backend, server, background purge + backups
  lib.rs        router
  auth.rs       who is calling: API key, agent session, admin session
  policy.rs     owner-only root instructions, canonical layout, frontmatter fill, peer quorum
  fs.rs         ls / cat / write / rm / mv, /batch, If-Match + compare-and-swap retry loop
  changes.rs    /changes (status, diff, json) + per-agent pending_reviews signaling
  review.rs     staged blob peer-consensus review queue and voting
  undo.rs       per-agent selective undo with conflict skipping
  login.rs      agent login
  admin.rs      GitHub sign-in, first-run App setup, repo setup, agents, audit
  repo/         RepoBackend trait; github.rs (GitHub App, Git Data API); memory.rs (dev/tests)
  store.rs      SQLite (identity, reviews, commit attribution, audit)
  views.rs      server-rendered pages, minimal CSS
template/       files every new memory repo starts with
```
