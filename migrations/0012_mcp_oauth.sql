-- OAuth 2.1 Authorization Server tables for remote MCP clients (ChatGPT, Claude, Grok).
-- All secrets (auth codes, access tokens, refresh tokens) are stored as sha256 hashes only.

create table oauth_clients (
  client_id     text primary key,
  client_name   text not null,
  redirect_uris text not null,
  created_at    integer not null
);

create table oauth_codes (
  code_hash      blob primary key,
  client_id      text not null references oauth_clients(client_id) on delete cascade,
  redirect_uri   text not null,
  code_challenge text not null,
  resource       text,
  org_id         text not null references orgs(id) on delete cascade,
  agent_id       text not null references agents(id) on delete cascade,
  scope          text not null,
  deny_prefixes  text not null default '[]',
  expires_at     integer not null,
  used_at        integer
);
create index oauth_codes_agent on oauth_codes(agent_id);

create table oauth_tokens (
  token_hash     blob primary key,
  family_id      text not null,
  client_id      text not null references oauth_clients(client_id) on delete cascade,
  org_id         text not null references orgs(id) on delete cascade,
  agent_id       text not null references agents(id) on delete cascade,
  scope          text not null,
  deny_prefixes  text not null default '[]',
  resource       text,
  expires_at     integer not null,
  created_at     integer not null,
  revoked_at     integer
);
create index oauth_tokens_agent on oauth_tokens(agent_id);
create index oauth_tokens_family on oauth_tokens(family_id);

create table oauth_refresh_tokens (
  token_hash     blob primary key,
  family_id      text not null,
  client_id      text not null references oauth_clients(client_id) on delete cascade,
  org_id         text not null references orgs(id) on delete cascade,
  agent_id       text not null references agents(id) on delete cascade,
  scope          text not null,
  deny_prefixes  text not null default '[]',
  resource       text,
  expires_at     integer not null,
  created_at     integer not null,
  rotated_at     integer,
  revoked_at     integer
);
create index oauth_refresh_agent on oauth_refresh_tokens(agent_id);
create index oauth_refresh_family on oauth_refresh_tokens(family_id);
