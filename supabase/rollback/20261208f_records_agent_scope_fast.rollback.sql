alter policy agent_org_scope on public.records
  using ((COALESCE((auth.jwt() ->> 'email'::text), ''::text) !~~ 'agent-%@moked.internal'::text) OR (EXISTS ( SELECT 1 FROM app_users au WHERE ((au.auth_user_id = auth.uid()) AND ((jsonb_array_length(COALESCE(au.allowed_orgs, '[]'::jsonb)) = 0) OR (EXISTS ( SELECT 1 FROM files f WHERE ((f.id = records.file_id) AND ((f.org_id)::text IN ( SELECT jsonb_array_elements_text(au.allowed_orgs)))))))))))
  with check ((COALESCE((auth.jwt() ->> 'email'::text), ''::text) !~~ 'agent-%@moked.internal'::text) OR (EXISTS ( SELECT 1 FROM app_users au WHERE ((au.auth_user_id = auth.uid()) AND ((jsonb_array_length(COALESCE(au.allowed_orgs, '[]'::jsonb)) = 0) OR (EXISTS ( SELECT 1 FROM files f WHERE ((f.id = records.file_id) AND ((f.org_id)::text IN ( SELECT jsonb_array_elements_text(au.allowed_orgs)))))))))));
drop function if exists public._agent_scope_file_ids();
drop function if exists public._agent_scope_all();
