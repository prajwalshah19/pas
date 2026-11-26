# Self-hosting PAS

PAS is one Rust binary with a SQLite file. Memory lives in your GitHub repo; the SQLite file
holds only identity (agents, sessions, audit). You need:

- a host that runs a **long-lived container** with a **persistent volume** at `/data`
- a public **https** URL (GitHub calls back to it)
- a GitHub account (or organization) to own the instance's GitHub OAuth App or GitHub App

Run exactly one instance per volume: SQLite isn't shared between replicas.

## Two ways to use PAS

| You want | Do this |
| --- | --- |
| Your memory on someone's running PAS | Open that instance and **Sign in with GitHub**. With 1-click OAuth enabled, PAS automatically creates and seeds a private `pas-memory` repo on your account and lands you straight on Home. (On a GitHub App-only instance, open **Setup**, create a private repo, and install the App on only that repo.) The operator must allow your login (`PAS_ALLOWED_USERS`). |
| Your own instance | Deploy below, set `PAS_ALLOWED_USERS` to your login, and configure either a classic **GitHub OAuth App** (`GITHUB_OAUTH_CLIENT_ID` / `GITHUB_OAUTH_CLIENT_SECRET`, 1-click setup) or click **Create the GitHub App** on first run (1-repo scoped). |

## Where to run it

Docker Compose has been run locally. Hosted platforms (Fly.io, Render, Railway) aren't supported
for now.

| Target | Fits? | Notes |
| --- | --- | --- |
| Docker Compose on any VM (DigitalOcean Droplet, Hetzner, OCI, a home server) | Yes | Cheapest and simplest. `--profile tls` adds Caddy with Let's Encrypt. |
| Vercel | No | Vercel runs containers as request-driven Functions that scale to zero, with a read-only filesystem and no volumes. PAS needs a durable SQLite file and an always-on process (hourly purge, daily backup). Running it there would mean moving identity to an external database. |
| DigitalOcean App Platform | No | No volumes: the SQLite file is lost on every deploy. Use a Droplet with Compose instead. |

## Configuration

Everything comes from environment variables, or from files they point to. PAS never accepts
a secret through a web form, and its logs never print one.

| Variable | Default | |
| --- | --- | --- |
| `PAS_BASE_URL` | required | Public https URL, no trailing slash. |
| `PAS_ALLOWED_USERS` | unset (anyone) | GitHub logins allowed to sign in as admins, comma-separated. `*` = anyone, explicitly. **Required for first-run App setup**, and the App's owner (you, or your organization) must be in it. Set it on a personal instance. |
| `PAS_SECRET_KEY` / `PAS_SECRET_KEY_FILE` | `PAS_DATA_DIR/secret.key`, generated | 32 bytes, base64. Encrypts stored GitHub OAuth tokens (AES-256-GCM). Keep it with the database. |
| `PAS_DATA_DIR` | `/data` in the image | Database, generated key, first-run App credentials. |
| `PAS_DB_PATH`, `PAS_BACKUP_DIR` | `/data/pas.db`, `/data/backups` | Daily backups, 14 kept. |
| `PAS_BIND` | `0.0.0.0:$PORT`, else `0.0.0.0:8080` | |
| `PAS_BACKEND` | `github` | `memory` for local development only. |
| `PAS_WRITES_PER_HOUR` | `60` | Per agent. |
| `PAS_TEMPLATE_REPO` | unset | `owner/name` of a template repo for Setup's "create repo" link (GitHub App mode). Unset: an empty private repo, which PAS fills on connect. |
| `GITHUB_OAUTH_CLIENT_ID`, `GITHUB_OAUTH_CLIENT_SECRET` | unset | Classic GitHub OAuth App for **1-click setup** (`scope=repo`). Can be used alone (no GitHub App or PEM key needed) or alongside `GITHUB_APP_*` to keep existing App installations working. |
| `GITHUB_APP_ID`, `GITHUB_APP_SLUG`, `GITHUB_APP_PRIVATE_KEY_FILE` (or `GITHUB_APP_PRIVATE_KEY`), `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_WEBHOOK_SECRET` | unset | Only for a GitHub App you registered by hand. Unset (when `GITHUB_OAUTH_*` is also unset): create it at `/setup/github-app`. |
| `GITHUB_API_URL`, `GITHUB_WEB_URL` | github.com | For GitHub Enterprise Server. |

### 1-click GitHub OAuth App (simplest onboarding)

Register a classic OAuth App at **GitHub Settings → Developer settings → OAuth Apps → New OAuth App**:

- **Homepage URL:** `<PAS_BASE_URL>`
- **Authorization callback URL:** `<PAS_BASE_URL>/auth/github/callback`
- **Expire user access tokens:** **unchecked** (so agents can keep syncing in the background without 8-hour token expiry)

Generate a client secret and set `GITHUB_OAUTH_CLIENT_ID` and `GITHUB_OAUTH_CLIENT_SECRET`.
When a user signs in and clicks **Authorize**, PAS encrypts their token with `PAS_SECRET_KEY`,
finds or creates a private `<login>/pas-memory` repository via `POST /user/repos`, seeds the
starter files onto `main`, and lands them directly on Home.

Trade-off: classic OAuth `repo` scope grants access to all repositories on the user's GitHub
account (GitHub does not offer a 1-repo OAuth scope that can create new personal repositories).
If you prefer strict 1-repo isolation, use the GitHub App flow below instead.

### The GitHub App (1-repo scoped alternative)

PAS acts on your repo as a GitHub App that you own: Contents read/write and Metadata read,
on only the repos you install it on, plus push webhooks. Agents never see a GitHub credential.

**First-run setup (recommended).** With no `GITHUB_APP_*` variables set, the home page links
to `/setup/github-app`, which sends GitHub a manifest for this instance (its URLs, the
permissions above). You confirm on GitHub (personal account or an organization), GitHub sends
you back, and PAS:

1. checks the setup state cookie, then trades GitHub's one-time code for the App's credentials;
2. refuses the App unless its owner is in `PAS_ALLOWED_USERS`, so whoever reaches a new
   instance first can't bind it to an App they control;
3. saves the credentials to `PAS_DATA_DIR/github-app.json` (mode 0600) and starts using them
   without a restart.

Back up the data dir: losing `github-app.json` means creating a new App.

**By hand.** Register an App with the settings in `admin::app_manifest`
(`src/admin.rs`): callback `<base>/auth/github/callback`, setup URL `<base>/setup/installed`
(redirect on update), webhook `<base>/webhooks/github` with a secret, Contents read/write,
Metadata read, Push events, user-token expiry on, OAuth during install off. Put its values
in the `GITHUB_*` variables. The private key works best as a mounted file.

**Shared instances.** For other people to connect their repos to your instance, make the App
installable by any account (App settings → Advanced → Make public) and set
`PAS_ALLOWED_USERS` to their logins, or `*`.

## Docker Compose

```sh
git clone https://github.com/prajwalshah19/pas && cd pas
cp .env.example .env        # set PAS_BASE_URL and PAS_ALLOWED_USERS
docker compose up -d --build                                   # :8080, behind your own TLS proxy
PAS_DOMAIN=pas.example.com docker compose --profile tls up -d --build   # or Caddy on :80/:443
```

Point DNS at the machine first when using `--profile tls`. To run the published image
instead of building, set `PAS_IMAGE=ghcr.io/prajwalshah19/pas:latest`.
The container runs read-only, without capabilities, as uid 65532.

## After deploy

**With `GITHUB_OAUTH_*` (1-click):**
1. Open the URL → **Sign in with GitHub** → **Authorize**. PAS creates and seeds `<login>/pas-memory` automatically.
2. **Agents** → add one, and save its login in the agent's vault.

**With first-run GitHub App setup:**
1. Open the URL → **Create the GitHub App** → confirm on GitHub.
2. **Sign in with GitHub** → **Setup** → create a private repo → install the App on only that repo.
3. **Agents** → add one, and save its login in the agent's vault.

`/healthz` shows `"setup_pending": true` until either `GITHUB_OAUTH_*` or a GitHub App is configured.

## Security notes

- Secrets: env or files only. Generated files (`secret.key`, `github-app.json`) are 0600; stored OAuth tokens are encrypted at rest with `PAS_SECRET_KEY`.
- Agents get PAS logins, never GitHub tokens. GitHub App installation tokens are minted per repo.
- PAS masks recognized provider keys in text before storing it (`src/secrets.rs`), on any host.
- The image never serves as root: started as root, it chowns the data dir and drops to 65532,
  or exits if it can't.
