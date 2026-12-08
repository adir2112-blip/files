// Supabase Edge Function — manager-create
// מוסיפה מנהל חדש: יוצרת את חשבון ההתחברות ב-Supabase Auth (Admin API, סיסמה אקראית
// חד-פעמית, email_confirm=true) ומכניסה את שורת ה-app_managers — בפעולה אחת, במקום
// שהמנהל-העל יצטרך להיכנס ל-Supabase Dashboard ולהוסיף את המשתמש ידנית לפני כן.
// אם המייל כבר קיים ב-Auth (לדוגמה מנהל שהוסר רק מ-app_managers בעבר) — לא נוגעים
// בסיסמה הקיימת, רק מוסיפים/מעדכנים את שורת app_managers, ומחזירים alreadyExisted:true.
// הקורא חייב להיות מנהל-על מחובר אמיתי — מאומת כאן בצד השרת, ע"י בדיקת ה-JWT מול
// app_managers (is_super_admin=true, בדיוק כמו ה-UI gating של טאב "מנהלים" ושל
// agent-totp-set-exempt).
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
    const name = (body.name || '').trim();
    if (!email || !name) return jsonRes({ ok: false, error: 'חסרים מייל ושם' }, 400);

    const { data: existing } = await sbAdmin.from('app_managers').select('email').eq('email', email).maybeSingle();
    if (existing) return jsonRes({ ok: false, error: 'מייל זה כבר קיים כמנהל' }, 409);

    let password = null;
    let alreadyExisted = false;
    const generated = genPassword();
    const { error: createErr } = await sbAdmin.auth.admin.createUser({ email, password: generated, email_confirm: true });
    if (createErr) {
      const msg = String(createErr.message || createErr);
      if (/already.*registered|already.*exists/i.test(msg)) {
        alreadyExisted = true;
      } else {
        console.error('createUser', msg); return jsonRes({ ok: false, error: 'שגיאה ביצירת חשבון' }, 500);
      }
    } else {
      password = generated;
    }

    const { error: insertErr } = await sbAdmin.from('app_managers').insert({
      email, name,
      phone: body.phone || null,
      active: true,
      is_super_admin: !!body.is_super_admin,
      is_project_manager: !!body.is_project_manager,
      is_ahmash_senior: !!body.is_ahmash_senior,
      allowed_files: body.allowed_files || [],
      tab_permissions: body.tab_permissions || {}
    });
    if (insertErr) { console.error('insert app_managers', insertErr.message); return jsonRes({ ok: false, error: 'שגיאה בשמירת המנהל' }, 500); }

    return jsonRes({ ok: true, password, alreadyExisted });
  } catch (err) {
    console.error('manager-create', err);
    return jsonRes({ ok: false, error: 'שגיאת שרת' }, 500);
  }
});
