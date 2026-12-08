-- Rollback לשלב A (רק אם שלב D עוד לא הוחל). קודם להחזיר את agent-login הקודמת —
-- הקוד שלה בקומיט b3e0973 (supabase/functions/agent-login/index.ts) — ורק אז להריץ.
drop trigger if exists app_users_hash_pin on public.app_users;
drop function if exists public.app_users_hash_pin();
drop function if exists public.verify_agent_pin(integer, text);
drop table if exists public.agent_login_events;
alter table public.app_users drop column if exists pin_hash;
