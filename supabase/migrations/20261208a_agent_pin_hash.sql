-- Security round 3 / שלב A (8.12.2026): PIN של נציגים ב-bcrypt + יומן ניסיונות כניסה.
-- להחיל לפני פריסת agent-login החדשה. לא משנה התנהגות: ה-PIN הגלוי נשאר עדיין (agent-login
-- הישנה ממשיכה לעבוד), ושלב D מוחק אותו אחרי שבדקנו כניסה עם הפונקציה החדשה.

-- 1) hash
alter table public.app_users add column if not exists pin_hash text;
revoke select (pin_hash) on public.app_users from anon, authenticated;

update public.app_users
   set pin_hash = extensions.crypt(pin, extensions.gen_salt('bf', 10))
 where pin is not null and pin <> '' and pin_hash is null;

-- כל PIN שמנהל מגדיר מהדף (insert / update של pin) מקבל hash אוטומטית
create or replace function public.app_users_hash_pin()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if new.pin is not null and new.pin <> ''
     and (tg_op = 'INSERT' or new.pin is distinct from old.pin or new.pin_hash is null) then
    new.pin_hash := extensions.crypt(new.pin, extensions.gen_salt('bf', 10));
  end if;
  return new;
end $$;
revoke all on function public.app_users_hash_pin() from public, anon, authenticated;

drop trigger if exists app_users_hash_pin on public.app_users;
create trigger app_users_hash_pin
  before insert or update of pin on public.app_users
  for each row execute function public.app_users_hash_pin();

-- בדיקת PIN — רק לשרת (agent-login, service role)
create or replace function public.verify_agent_pin(p_agent_id integer, p_pin text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce(
    (select u.pin_hash is not null and u.pin_hash = extensions.crypt(p_pin, u.pin_hash)
       from public.app_users u where u.id = p_agent_id),
    false)
$$;
revoke all on function public.verify_agent_pin(integer, text) from public, anon, authenticated;
grant execute on function public.verify_agent_pin(integer, text) to service_role;

-- 2) יומן ניסיונות כניסה (הגבלה לפי IP במקום נעילת הנציג לכולם) — שירות בלבד
create table if not exists public.agent_login_events (
  id bigint generated always as identity primary key,
  agent_id integer,
  ip text not null,
  ok boolean not null,
  created_at timestamptz not null default now()
);
create index if not exists agent_login_events_agent_ip on public.agent_login_events (agent_id, ip, ok, created_at desc);
create index if not exists agent_login_events_ip on public.agent_login_events (ip, ok, created_at desc);
alter table public.agent_login_events enable row level security;
revoke all on table public.agent_login_events from anon, authenticated;
