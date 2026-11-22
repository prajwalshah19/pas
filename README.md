# PAS relay

A memory you own, shared with your personal agents (Grok Bot, Muse, Instinct, dots, …).
Memory is a plain tree of Markdown files in **your private GitHub repo**. Agents read and write it
through this relay over HTTP or in their browser. They sign in with a PAS login kept in their
own vault; they never get GitHub credentials.

- Agent contract: [`template/README.md`](template/README.md) (the entry point every memory repo starts with)
- Design: *Memory Substrate — v1 Spec* and *PAS Relay — Implementation Spec*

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

See [`.env.example`](.env.example). With `PAS_BACKEND=github` the relay needs a GitHub App
(Contents read/write, Metadata read) — see prajnode `services/pas/README.md` for registration.

## Layout

```
src/
  main.rs       config, backend, server, background purge + backups
  lib.rs        router
  auth.rs       who is calling: API key, device token, agent session, admin session
  fs.rs         ls / cat / write / rm / mv, If-Match + compare-and-swap retry loop
  changes.rs    /changes (status, diff, json)
  login.rs      agent login, device codes
  admin.rs      GitHub sign-in, setup, agents, L0 bundle/paste, audit
  repo/         RepoBackend trait; github.rs (GitHub App, Git Data API); memory.rs (dev/tests)
  store.rs      SQLite (identity only)
  views.rs      server-rendered pages, no JavaScript
template/       files every new memory repo starts with
```
