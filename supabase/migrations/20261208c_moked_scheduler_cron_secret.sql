-- Security round 3 (8.12.2026): pg_cron שולח ל-moked-scheduler את הכותרת x-cron-secret מתוך
-- ה-Vault. תנאי מוקדם: vault secret בשם moked_cron_secret (אותו ערך כמו ה-Supabase secret
-- MOKED_CRON_SECRET של הפונקציה). הפונקציה נפרסת עם --no-verify-jwt, ולכן אין צורך
-- בכותרת Authorization (הקודמת שלחה את ה-anon key, שאינו סוד).
do $$
begin
  if not exists (select 1 from vault.secrets where name = 'moked_cron_secret') then
    raise exception 'create the vault secret moked_cron_secret first';
  end if;
end $$;

select cron.schedule(
  'moked-scheduler',
  '*/30 5-15 * * 0-4',
  $cmd$
  select net.http_post(
    url := 'https://vlhqkwwgmkriwojffced.supabase.co/functions/v1/moked-scheduler',
    headers := jsonb_build_object(
      'Content-Type', 'application/json',
      'x-cron-secret', (select decrypted_secret from vault.decrypted_secrets where name = 'moked_cron_secret' limit 1)
    ),
    body := '{}'::jsonb
  );
  $cmd$
);
