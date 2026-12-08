-- Rollback לשלב D. אי אפשר לשחזר PIN גלוי מ-hash. אחרי הרצה זו, agent-login הישנה תעבוד רק
-- לנציגים שמנהל יגדיר להם PIN מחדש (PIN = 4 ספרות אחרונות של ת"ז) דרך עריכת נציג בדף.
-- עדיף: להשאיר את שלב D ולהחזיר רק את agent-login (החדשה עובדת עם ה-hash).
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
-- pin נשאר nullable (אין ערך להחזיר ל-NOT NULL).
