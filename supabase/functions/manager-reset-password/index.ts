// Supabase Edge Function — manager-reset-password
// מאפסת סיסמה למנהל קיים: מייצרת סיסמה אקראית חד-פעמית ומעדכנת אותה ישירות ב-Supabase
// Auth (Admin API), בלי להיכנס ל-Dashboard. הסיסמה מוחזרת פעם אחת למנהל-העל להעברה
// למנהל. הקורא חייב להיות מנהל-על מחובר אמיתי — מאומת כאן בצד השרת, ע"י בדיקת ה-JWT מול
// app_managers (is_super_admin=true, בדיוק כמו manager-create ו-agent-totp-set-exempt).
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.120.0';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS'
};

function jsonRes(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { ...corsHeaders, 'Content-Type': 'application/json' } });
}

function genPassword() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789';
  const bytes = new Uint8Array(14);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, b => chars[b % chars.length]).join('');
}

async function findAuthUserByEmail(sbAdmin, email) {
  let page = 1;
  const perPage = 200;
  for (let i = 0; i < 25; i++) { // cap: up to 5000 auth users, far more than this app will ever have
    const { data, error } = await sbAdmin.auth.admin.listUsers({ page, perPage });
    if (error) throw error;
    const found = (data?.users || []).find(u => (u.email || '').toLowerCase() === email);
    if (found) return found;
    if (!data?.users?.length || data.users.length < perPage) return null;
    page++;
  }
  return null;
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders });
  try {
    const SUPABASE_URL = Deno.env.get('SUPABASE_URL');
    const SERVICE_KEY = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY');
    const sbAdmin = createClient(SUPABASE_URL, SERVICE_KEY);

    const authHeader = req.headers.get('Authorization') || '';
    const token = authHeader.replace(/^Bearer\s+/i, '');
    const { data: callerData, error: callerErr } = await sbAdmin.auth.getUser(token);
    const callerEmail = callerData?.user?.email;
    if (callerErr || !callerEmail) return jsonRes({ ok: false, error: 'נדרשת התחברות' }, 401);
    const { data: caller } = await sbAdmin.from('app_managers').select('email').eq('email', callerEmail).eq('active', true).eq('is_super_admin', true).maybeSingle();
    if (!caller) return jsonRes({ ok: false, error: 'פעולה זו זמינה למנהלי-על בלבד' }, 403);

    const body = await req.json();
    const email = (body.email || '').trim().toLowerCase();
    if (!email) return jsonRes({ ok: false, error: 'חסר מייל' }, 400);

    const { data: target } = await sbAdmin.from('app_managers').select('email').eq('email', email).maybeSingle();
    if (!target) return jsonRes({ ok: false, error: 'מנהל לא נמצא' }, 404);

    let authUser;
    try {
      authUser = await findAuthUserByEmail(sbAdmin, email);
    } catch (err) {
      console.error('listUsers', err);
      return jsonRes({ ok: false, error: 'שגיאה באיתור חשבון' }, 500);
    }
    if (!authUser) return jsonRes({ ok: false, error: 'לא נמצא חשבון כניסה עבור מייל זה ב-Supabase' }, 404);

    const generated = genPassword();
    const { error: updateErr } = await sbAdmin.auth.admin.updateUserById(authUser.id, { password: generated });
    if (updateErr) { console.error('updateUserById', updateErr.message); return jsonRes({ ok: false, error: 'שגיאה באיפוס הסיסמה' }, 500); }

    return jsonRes({ ok: true, password: generated });
  } catch (err) {
    console.error('manager-reset-password', err);
    return jsonRes({ ok: false, error: 'שגיאת שרת' }, 500);
  }
});
