-- Peer-agent consensus for high-impact writes.
-- Adds quorum metadata on reviews and immutable per-agent votes.

alter table reviews add column author_provider text not null default 'other';
alter table reviews add column required_approvals integer not null default 1;
alter table reviews add column require_cross_provider integer not null default 0;
alter table reviews add column bulk_destructive integer not null default 0;
alter table reviews add column proposer_reason text;
alter table reviews add column decided_by text;

create table review_votes (
  id              integer primary key,
  review_id       text not null references reviews(id) on delete cascade,
  agent_id        text not null references agents(id),
  agent_name      text not null,
  agent_provider  text not null,
  decision        text not null, -- 'approve' | 'reject'
  reason          text,
  created_at      integer not null,
  unique (review_id, agent_id)
);
create index review_votes_review on review_votes(review_id);
