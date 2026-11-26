-- Agent types are validated in the app (types::PROVIDERS), so adding one never needs a migration.
-- SQLite can't drop a CHECK constraint in place, so rebuild the table the way SQLite documents
-- (https://sqlite.org/lang_altertable.html#otheralter). Store::connect runs migrations with
-- foreign keys off and checks them afterwards, since api_keys references agents.

CREATE TABLE agents_new (
  id                 text primary key,
  org_id             text not null references orgs(id),
  name               text not null,
  password_hash      text,
  totp_secret        blob,
  last_bundle_cursor text,
  created_at         integer not null,
  revoked_at         integer,
  provider           text not null default 'other',
  contact            text,
  unique (org_id, name)
);

INSERT INTO agents_new (id, org_id, name, password_hash, totp_secret, last_bundle_cursor, created_at, revoked_at, provider, contact)
SELECT id, org_id, name, password_hash, totp_secret, last_bundle_cursor, created_at, revoked_at, provider, contact FROM agents;

DROP TABLE agents;
ALTER TABLE agents_new RENAME TO agents;
