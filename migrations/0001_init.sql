-- PAS relay schema. Identity only: memory content lives in each org's GitHub repo.

create table orgs (
  id              text primary key,             -- 'org_' + random
  slug            text unique not null,         -- login namespace, e.g. 'prajwal'
  admin_gh_id     integer unique not null,
  admin_gh_login  text not null,
  admin_name      text not null,
  installation_id integer,
  repo_id         integer,
  repo_full_name  text,                         -- 'prajwalshah19/memory'
  created_at      integer not null
);

create table agents (
  id                 text primary key,          -- 'agt_' + random
  org_id             text not null references orgs(id),
  name               text not null,             -- lowercase [a-z0-9-]
  password_hash      text,                      -- argon2id; null for device-only agents
  totp_secret        blob,                      -- AES-256-GCM(PAS_SECRET_KEY); null = off
  last_bundle_cursor text,
  created_at         integer not null,
  revoked_at         integer,
  unique (org_id, name)
);

create table api_keys (
  id          text primary key,                 -- public part of 'pas_<id>_<secret>'
  agent_id    text not null references agents(id),
  secret_hash blob not null,                    -- sha256(secret)
  expires_at  integer not null,
  created_at  integer not null,
  revoked_at  integer
);

create table sessions (
  id_hash     blob primary key,                 -- sha256(cookie value or device token)
  kind        text not null,                    -- 'agent' | 'admin'
  subject_id  text not null,                    -- agent id or org id
  scope       text not null default 'full',     -- 'full' | 'device' (read + create only)
  sliding     integer not null default 0,       -- 1 = expiry extends on use
  csrf        text not null,
  expires_at  integer not null,
  created_at  integer not null,
  last_seen   integer not null
);
create index sessions_subject on sessions(subject_id);

create table device_codes (
  device_code_hash blob primary key,
  user_code   text unique not null,
  org_id      text not null references orgs(id),
  agent_name  text not null,
  status      text not null,                    -- 'pending' | 'approved' | 'denied' | 'used'
  agent_id    text,
  expires_at  integer not null,
  last_poll   integer
);

create table idempotency (
  agent_id   text not null,
  key        text not null,
  request    text not null,                     -- 'PUT people/mom.md'
  status     integer not null,
  response   text not null,
  created_at integer not null,
  primary key (agent_id, key)
);

create table rate (
  agent_id text not null,
  window   integer not null,                    -- unix hour
  writes   integer not null default 0,
  primary key (agent_id, window)
);

create table login_failures (
  key          text primary key,
  count        integer not null,
  window_start integer not null
);

create table audit (
  id      integer primary key,
  org_id  text not null,
  actor   text not null,                        -- 'agent:grok' | 'owner'
  action  text not null,                        -- 'read' | 'list' | 'changes' | 'put' | 'delete' | 'mv' | admin actions
  path    text,
  status  integer,
  cursor  text,
  at      integer not null
);
create index audit_org_at on audit(org_id, at);
