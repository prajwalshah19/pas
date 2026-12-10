-- Lease timestamp for reviews in 'committing' state so a crash mid-commit recovers automatically.
alter table reviews add column committing_at integer;
