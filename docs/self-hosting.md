# Self-hosting PAS

PAS is one Rust binary with a SQLite file. Memory lives in your GitHub repo; the SQLite file
holds only identity (agents, sessions, audit). You need:

- a host that runs a **long-lived container** with a **persistent volume** at `/data`
- a public **https** URL (GitHub calls back to it)
- a GitHub account (or organization) to own the instance's GitHub App

Run exactly one instance per volume: SQLite isn't shared between replicas.

## Two ways to use PAS

| You want | Do this |
| --- | --- |
| Your memory on someone's running PAS | Open that instance, **Sign in with GitHub**, then **Setup**: create a private repo (empty is fine) and install the instance's App on only that repo. PAS adds its starter files in one commit. The instance's operator must allow your login (`PAS_ALLOWED_USERS`). |
| Your own instance | Deploy below, set `PAS_ALLOWED_USERS` to your login, open the URL, and click **Create the GitHub App**. Then sign in and connect your repo as above. |

## Where to run it

Docker Compose has been run locally. The Fly.io, Render, and Railway configs are written to each
platform's docs but **untested**: expect to adjust them on a first deploy.

| Target | Fits? | Notes |
| --- | --- | --- |
| Docker Compose on any VM (DigitalOcean Droplet, Hetzner, OCI, a home server) | Yes | Cheapest and simplest. `--profile tls` adds Caddy with Let's Encrypt. |
| Fly.io | Yes (untested) | `fly.toml` included. Volume + always-on machine. |
| Render | Yes (untested) | `render.yaml` Blueprint and Deploy button. Needs a paid instance for the disk. |
| Railway | Yes (untested) | `railway.json` included. Add a volume and `RAILWAY_RUN_UID=0` (below). |
| Vercel | No | Vercel runs containers as request-driven Functions that scale to zero, with a read-only filesystem and no volumes. PAS needs a durable SQLite file and an always-on process (hourly purge, daily backup). Running it there would mean moving identity to an external database. |
| DigitalOcean App Platform | No | No volumes: the SQLite file is lost on every deploy. Use a Droplet with Compose instead. |

## Configuration

Everything comes from environment variables, or from files they point to. PAS never accepts
a secret through a web form, and its logs never print one.

| Variable | Default | |
| --- | --- | --- |
| `PAS_BASE_URL` | Railway, Render, and Fly's URL | Public https URL, no trailing slash. |
| `PAS_ALLOWED_USERS` | unset (anyone) | GitHub logins allowed to sign in as admins, comma-separated. `*` = anyone, explicitly. **Required for first-run App setup**, and the App's owner (you, or your organization) must be in it. Set it on a personal instance. |
| `PAS_SECRET_KEY` / `PAS_SECRET_KEY_FILE` | `PAS_DATA_DIR/secret.key`, generated | 32 bytes, base64. Encrypts stored TOTP secrets. Keep it with the database. |
| `PAS_DATA_DIR` | `/data` in the image | Database, generated key, first-run App credentials. |
| `PAS_DB_PATH`, `PAS_BACKUP_DIR` | `/data/pas.db`, `/data/backups` | Daily backups, 14 kept. |
| `PAS_BIND` | `0.0.0.0:$PORT`, else `0.0.0.0:8080` | |
| `PAS_BACKEND` | `github` | `memory` for local development only. |
| `PAS_WRITES_PER_HOUR` | `60` | Per agent. |
| `PAS_TEMPLATE_REPO` | unset | `owner/name` of a template repo for Setup's "create repo" link. Unset: an empty private repo, which PAS fills on connect. |
| `GITHUB_APP_ID`, `GITHUB_APP_SLUG`, `GITHUB_APP_PRIVATE_KEY_FILE` (or `GITHUB_APP_PRIVATE_KEY`), `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_WEBHOOK_SECRET` | unset | Only for an App you registered by hand. Unset: create it at `/setup/github-app`. |
| `GITHUB_API_URL`, `GITHUB_WEB_URL` | github.com | For GitHub Enterprise Server. |

### The GitHub App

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

## Fly.io

Untested so far: this config hasn't been deployed end to end yet.

```sh
fly launch --copy-config --no-deploy --name <app>   # from a clone of this repo
fly volumes create pas_data --size 1
fly secrets set PAS_ALLOWED_USERS=<your-login>
fly deploy
```

Open `https://<app>.fly.dev`. Fly chowns the volume to the image's user, so PAS runs as
uid 65532 from the start.

## Render

Untested so far: this config hasn't been deployed end to end yet.

Click **Deploy to Render** in the README (or New → Blueprint on a fork). Enter
`PAS_ALLOWED_USERS` when asked. The Blueprint uses the `starter` plan, because Render disks
need a paid instance. Render mounts the disk as root, so the Blueprint sets `PAS_USER=root`:
the container starts as root, hands `/data` to uid 65532, and drops to it before serving.

## Railway

Untested so far: this config hasn't been deployed end to end yet.

From a fork or the template: New Project → Deploy from GitHub repo. Then on the service:

1. **Volume**: add one mounted at `/data`.
2. **Variables**: `PAS_ALLOWED_USERS=<your-login>` and `RAILWAY_RUN_UID=0`. Railway mounts
   volumes as root, so it must start PAS as root; PAS drops to uid 65532 itself.
3. **Networking**: generate a domain. PAS reads `RAILWAY_PUBLIC_DOMAIN` and `PORT`.

`railway.json` sets the Dockerfile build, `/healthz`, and one replica.

## After deploy

1. Open the URL → **Create the GitHub App** → confirm on GitHub.
2. **Sign in with GitHub** → **Setup** → create a private repo → install the App on only that repo.
3. **Agents** → add one, and save its login in the agent's vault.

`/healthz` shows `"setup_pending": true` until the App exists.

## Security notes

- Secrets: env or files only. Generated files (`secret.key`, `github-app.json`) are 0600.
- Agents get PAS logins, never GitHub tokens. Installation tokens are minted per repo.
- PAS masks recognized provider keys in text before storing it (`src/secrets.rs`), on any host.
- The image never serves as root: started as root, it chowns the data dir and drops to 65532,
  or exits if it can't.
