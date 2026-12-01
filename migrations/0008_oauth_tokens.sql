-- Encrypted GitHub OAuth user access token (AES-256-GCM with PAS_SECRET_KEY)
-- for 1-click private memory repo creation and access.
alter table orgs add column oauth_token blob;
