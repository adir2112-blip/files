-- 8.12.2026: חיפוש ונתונים לנציגים נתקעו (statement timeout 8s). אותו כלל הרשאה, מחושב פעם אחת לשאילתה.
-- records.agent_org_scope: same rule, evaluated once per query instead of once per row
-- (per-row subquery on app_users made agent searches hit the 8s statement timeout).
create or replace function public._agent_scope_all()
returns boolean language sql stable security definer set search_path = public
as $$
  select coalesce(auth.jwt() ->> 'email', '') not like 'agent-%@moked.internal'
      or exists (select 1 from public.app_users au
                  where au.auth_user_id = auth.uid()
                    and jsonb_array_length(coalesce(au.allowed_orgs, '[]'::jsonb)) = 0)
$$;
create or replace function public._agent_scope_file_ids()
returns uuid[] language sql stable security definer set search_path = public
as $$
  select coalesce(array_agg(f.id), '{}'::uuid[])
    from public.app_users au
    join public.files f on f.org_id::text in (select jsonb_array_elements_text(au.allowed_orgs))
   where au.auth_user_id = auth.uid()
$$;
revoke all on function public._agent_scope_all() from public, anon;
revoke all on function public._agent_scope_file_ids() from public, anon;
grant execute on function public._agent_scope_all() to authenticated;
grant execute on function public._agent_scope_file_ids() to authenticated;
alter policy agent_org_scope on public.records
  using ((select public._agent_scope_all()) or file_id in (select unnest(public._agent_scope_file_ids())))
  with check ((select public._agent_scope_all()) or file_id in (select unnest(public._agent_scope_file_ids())));
