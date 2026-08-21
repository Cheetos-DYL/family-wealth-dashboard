-- 005_family_wealth_state.sql
-- Family Wealth Dashboard: single-row JSON state store.
-- Shared secret via request header (x-app-key) — value lives in the user's
-- devices' localStorage, NOT in the page source. Ceiling: header key in
-- localStorage = device-bound shared password (one shared password, no
-- per-user audit). Upgrade path: Supabase Auth email login.
-- request.header() helper: PostgREST exposes request headers via the
-- request.headers GUC; NULL (deny) everywhere else.

create schema if not exists request;
create or replace function request.header(name text) returns text
language sql stable
as $$ select current_setting('request.headers', true)::json->>name $$;

create table if not exists app_state (
  id integer primary key,
  data jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

alter table app_state enable row level security;

drop policy if exists app_state_select on app_state;
drop policy if exists app_state_insert on app_state;
drop policy if exists app_state_update on app_state;

-- NOTE: replace both '<x-app-key-value>' occurrences with the real key
-- (must match what devices send in the x-app-key header) before applying.
create policy app_state_select on app_state for select
  using (request.header('x-app-key') = '<x-app-key-value>');
create policy app_state_insert on app_state for insert
  with check (request.header('x-app-key') = '<x-app-key-value>');
create policy app_state_update on app_state for update
  using (request.header('x-app-key') = '<x-app-key-value>')
  with check (request.header('x-app-key') = '<x-app-key-value>');