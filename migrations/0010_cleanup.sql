-- Drop legacy unused tables and columns.
drop table if exists device_codes;
alter table agents drop column totp_secret;
alter table agents drop column last_bundle_cursor;
alter table sessions drop column scope;
alter table orgs drop column oauth_token;
