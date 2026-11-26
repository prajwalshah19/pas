-- Agents page: each agent's first and last successful sync (GET /changes).
create index audit_org_action_actor on audit(org_id, action, actor, at);
