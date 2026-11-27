-- Pending high-impact agent writes awaiting owner approval, and authenticated commit attribution.
-- File bytes live in each org's private repo as git blobs; SQLite holds metadata only.

create table reviews (
  id              text primary key,                -- 'rev_' + random
  org_id          text not null references orgs(id),
  repo_id         integer not null,
  agent_id        text not null references agents(id),
  agent_name      text not null,
  action          text not null,                   -- 'put' | 'delete' | 'mv' | 'batch'
  summary         text not null,
  reasons         text not null,                   -- JSON array of reason strings
  commit_message  text not null,
  base_head       text not null,
  status          text not null default 'pending', -- 'pending' | 'committing' | 'approved' | 'rejected'
  created_at      integer not null,
  decided_at      integer,
  commit_sha      text,
  decision_note   text
);
create index reviews_org_status on reviews(org_id, status, created_at desc);

create table review_items (
  id              integer primary key,
  review_id       text not null references reviews(id) on delete cascade,
  path            text not null,
  from_path       text,
  op              text not null,                   -- 'create' | 'modify' | 'delete' | 'move_to' | 'move_from'
  base_sha        text,                            -- blob SHA on main when queued (null if absent)
  staged_sha      text,                            -- git blob SHA of staged content (null for delete)
  size            integer not null default 0,
  binary          integer not null default 0,
  masked_json     text not null default '[]'
);
create index review_items_review on review_items(review_id);

create table commit_log (
  org_id          text not null references orgs(id),
  repo_id         integer not null,
  sha             text not null,
  agent_id        text references agents(id),      -- null for owner commits
  actor           text not null,                   -- 'owner' | 'agent:<name>'
  source          text not null,                   -- 'direct' | 'review' | 'paste' | 'owner' | 'undo'
  review_id       text references reviews(id),
  at              integer not null,
  primary key (org_id, repo_id, sha)
);
create index commit_log_org_agent_at on commit_log(org_id, repo_id, agent_id, at);
