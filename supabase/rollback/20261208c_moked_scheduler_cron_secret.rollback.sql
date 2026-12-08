-- לא חובה: הכותרת x-cron-secret לא מפריעה לגרסה הישנה של moked-scheduler.
-- אם בכל זאת רוצים את הפקודה הקודמת (בלי הסוד; הפונקציה ב---no-verify-jwt):
select cron.schedule(
  'moked-scheduler',
  '*/30 5-15 * * 0-4',
  $cmd$
  select net.http_post(
    url := 'https://vlhqkwwgmkriwojffced.supabase.co/functions/v1/moked-scheduler',
    headers := '{"Content-Type":"application/json"}'::jsonb,
    body := '{}'::jsonb
  );
  $cmd$
);
-- ואם רוצים גם למחוק את הסוד: select vault.... (ידני, דרך Dashboard → Vault)
