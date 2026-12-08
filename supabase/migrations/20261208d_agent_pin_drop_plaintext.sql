-- Security round 3 / שלב D (8.12.2026): מחיקת ה-PIN הגלוי. להחיל רק אחרי ש-agent-login
-- החדשה פרוסה ונבדקה כניסה של נציג אמיתי. מכאן כל PIN שמנהל מגדיר נשמר רק כ-hash.
do $$
begin
  if exists (select 1 from public.app_users where pin is not null and pin <> '' and pin_hash is null) then
    raise exception 'some app_users rows have a pin but no pin_hash — run 20261208a first';
  end if;
end $$;

create or replace function public.app_users_hash_pin()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if new.pin is not null and new.pin <> '' then
    new.pin_hash := extensions.crypt(new.pin, extensions.gen_salt('bf', 10));
  end if;
  new.pin := null;
  return new;
end $$;
revoke all on function public.app_users_hash_pin() from public, anon, authenticated;

alter table public.app_users alter column pin drop not null;
update public.app_users set pin = null where pin is not null;
