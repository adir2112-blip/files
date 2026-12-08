-- Security round 3 (8.12.2026): נציג יכול לעדכן את השורה של עצמו ב-app_users (מדיניות
-- managers_or_self_update + הרשאת UPDATE על כל הטבלה). עד עכשיו זה כלל גם totp_exempt,
-- allowed_orgs, authenticator_secret, pin / pin_hash, active, name — כלומר נציג יכל לפטור את
-- עצמו מ-2FA או להרחיב לעצמו גישה לארגונים אחרים.
-- הדף מעדכן מתוך session של נציג רק את last_login (אחרי כניסה). כל השאר נעשה ע"י מנהל
-- (aal2) או ע"י פונקציות השרת (service role) — לא מושפעים.
-- טריגר ולא הרשאות עמודה: גם מנהלים וגם נציגים הם authenticated, אז הרשאת עמודה לא מבדילה.

create or replace function public.app_users_agent_guard()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if coalesce(auth.jwt() ->> 'email', '') ~ '^agent-[0-9]+@moked\.internal$'
     and (to_jsonb(new) - 'last_login') is distinct from (to_jsonb(old) - 'last_login') then
    raise exception 'agents may only update last_login' using errcode = '42501';
  end if;
  return new;
end $$;
revoke all on function public.app_users_agent_guard() from public, anon, authenticated;

drop trigger if exists app_users_agent_guard on public.app_users;
create trigger app_users_agent_guard
  before update on public.app_users
  for each row execute function public.app_users_agent_guard();
