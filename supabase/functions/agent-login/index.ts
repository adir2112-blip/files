// Supabase Edge Function — agent-login
// בודק PIN בצד שרת (מפתח שירות בלבד — ה-PIN לא נחשף יותר ללקוח דרך ה-REST הציבורי).
// אם הנציג רשום ל-Authenticator (TOTP) — לא מנפיק session עדיין, אלא מחזיר stage='totp'
// עם כרטיס (ticket) חתום, שעל הלקוח להעביר ל-agent-totp-verify עם קוד בן 6 ספרות.
// אם הנציג לא רשום עדיין — מחזיר stage='enroll' עם otpauth URI לסריקה (QR נבנה בלקוח).
// Session אמיתי מונפק רק ב-agent-totp-verify, אחרי אימות הקוד.
//
// חריג: נציג עם totp_exempt=true (מוגדר ע"י מנהל דרך agent-totp-set-exempt) מדלג על כל
// שלבי ה-2FA לחלוטין — מנפיקים לו session אמיתי ישירות כאן, כמו לפני הוספת האימות הדו-שלבי.
// אין משמעות ל-authenticator_secret הקיים שלו (אם יש) בזמן שהפטור פעיל — רק נבדק הדגל.
//
// הגנת brute-force על ה-PIN (8.12.2026 — לא חוסמת נציגים אמיתיים):
//   - לכל צמד נציג+IP: 4 כשלונות ב-5 דק' → ה-IP הזה חסום לנציג הזה עד שיעברו 5 דק'.
//     מי שמנחש מכתובת אחרת לא נועל את הנציג במשרד.
//   - לכל IP על כל הנציגים: 30 כשלונות ב-15 דק' → ה-IP חסום (ריסוס על כל הרשימה).
//   - לכל נציג מכל הכתובות: 20 כשלונות ב-15 דק' → נעילה ל-15 דק' (app_users.pin_locked_until),
//     אבל רק לכתובות שהנציג לא נכנס מהן בהצלחה ב-30 הימים האחרונים. הנציג ממשיך להיכנס
//     מהמשרד / מהבית, ומי שמנחש מכתובות חדשות נעצר.
//   יומן הניסיונות: public.agent_login_events (שירות בלבד).
// ה-PIN נשמר כ-bcrypt (app_users.pin_hash) ונבדק ב-DB דרך public.verify_agent_pin.
// הגנת brute-force נפרדת על קוד ה-TOTP (5 ניסיונות / 15 דק') ב-agent-totp-verify.
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.120.0';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS'
};
const IP_AGENT_MAX = 4;        // כשלונות לצמד נציג+IP
const IP_AGENT_WINDOW_MIN = 5;
const IP_MAX = 30;             // כשלונות ל-IP על כל הנציגים
const IP_WINDOW_MIN = 15;
const AGENT_MAX = 20;          // כשלונות לנציג מכל הכתובות
const AGENT_WINDOW_MIN = 15;
const AGENT_LOCK_MIN = 15;
const KNOWN_IP_DAYS = 30;
const GENERIC_ERROR = 'שגיאת שרת — נסה שוב';

function clientIp(req) {
  const h = req.headers;
  const v = h.get('cf-connecting-ip') || h.get('x-real-ip') || (h.get('x-forwarded-for') || '').split(',')[0];
  return (v || 'unknown').trim().slice(0, 64);
}
const sinceIso = (minutes) => new Date(Date.now() - minutes * 60000).toISOString();
const ISSUER = 'File-Manager-Movment';
const TOTP_PERIOD = 30;
const PENDING_TTL_MINUTES = 10;

// ── base32 ──
const B32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Encode(bytes) {
  let bits = 0, value = 0, output = '';
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      output += B32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += B32_ALPHABET[(value << (5 - bits)) & 31];
  return output;
}

// ── AES-GCM encrypt (for secret-at-rest) ──
async function getEncKey() {
  const raw = Uint8Array.from(atob(Deno.env.get('TOTP_ENC_KEY')), (c) => c.charCodeAt(0));
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt']);
}
async function encryptSecret(plaintext) {
  const key = await getEncKey();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(plaintext)));
  const combined = new Uint8Array(iv.length + ct.length);
  combined.set(iv, 0);
  combined.set(ct, iv.length);
  return btoa(String.fromCharCode(...combined));
}
async function getDecKey() {
  const raw = Uint8Array.from(atob(Deno.env.get('TOTP_ENC_KEY')), (c) => c.charCodeAt(0));
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['decrypt']);
}
async function decryptSecret(b64) {
  const key = await getDecKey();
  const combined = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  const iv = combined.slice(0, 12), ct = combined.slice(12);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  return new TextDecoder().decode(pt);
}

// ── ticket חתום קצר-מועד (5 דק') לקישור בין שלב ה-PIN לשלב ה-TOTP ──
async function getTicketKey() {
  const raw = Uint8Array.from(atob(Deno.env.get('TOTP_TICKET_SECRET')), (c) => c.charCodeAt(0));
  return crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
}
function b64url(bytes) {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
async function makeTicket(agentId) {
  const exp = Date.now() + 5 * 60 * 1000;
  const payload = `${agentId}.${exp}`;
  const key = await getTicketKey();
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload)));
  return `${payload}.${b64url(sig)}`;
}

function jsonRes(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { ...corsHeaders, 'Content-Type': 'application/json' } });
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders });
  try {
    const SUPABASE_URL = Deno.env.get('SUPABASE_URL');
    const SERVICE_KEY = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY');
    const { agentId, pin } = await req.json();
    if (!agentId || !pin) return jsonRes({ ok: false, error: 'חסרים פרטים' }, 400);
    const agentIdNum = parseInt(String(agentId), 10);
    if (!Number.isFinite(agentIdNum)) return jsonRes({ ok: false, error: 'קוד שגוי' }, 401);

    const sbAdmin = createClient(SUPABASE_URL, SERVICE_KEY);
    const ip = clientIp(req);
    const tooMany = (minutesLeft) =>
      jsonRes({ ok: false, error: `יותר מדי ניסיונות כושלים — נסה שוב בעוד ${Math.max(1, minutesLeft)} דק'` }, 429);
    const countEvents = async (filter, minutes) => {
      let q = sbAdmin.from('agent_login_events').select('id', { count: 'exact', head: true }).eq('ok', false).gte('created_at', sinceIso(minutes));
      for (const [k, v] of Object.entries(filter)) q = q.eq(k, v);
      const { count } = await q;
      return count || 0;
    };
    const logEvent = (agent_id, ok) => sbAdmin.from('agent_login_events').insert({ agent_id, ip, ok });

    // 0. ריסוס מ-IP אחד על כל הנציגים
    if (await countEvents({ ip }, IP_WINDOW_MIN) >= IP_MAX) return tooMany(IP_WINDOW_MIN);

    // 1. טעינת הנציג (בלי ה-PIN — הוא נבדק ב-DB)
    const { data: agent, error: agentErr } = await sbAdmin
      .from('app_users')
      .select('id,name,active,allowed_orgs,auth_user_id,failed_pin_attempts,pin_locked_until,authenticator_secret,totp_locked_until,totp_exempt,authenticator_pending_secret,authenticator_pending_created_at')
      .eq('id', agentIdNum)
      .eq('active', true)
      .maybeSingle();
    if (agentErr || !agent) {
      await logEvent(null, false);
      return jsonRes({ ok: false, error: 'קוד שגוי' }, 401);
    }

    // 1a. הצמד נציג+IP הזה חסום? (4 כשלונות ב-5 דק')
    const { data: recentFails } = await sbAdmin
      .from('agent_login_events').select('created_at')
      .eq('agent_id', agent.id).eq('ip', ip).eq('ok', false)
      .gte('created_at', sinceIso(IP_AGENT_WINDOW_MIN))
      .order('created_at', { ascending: false }).limit(IP_AGENT_MAX);
    if ((recentFails || []).length >= IP_AGENT_MAX) {
      const oldest = new Date(recentFails[IP_AGENT_MAX - 1].created_at).getTime();
      return tooMany(Math.ceil((oldest + IP_AGENT_WINDOW_MIN * 60000 - Date.now()) / 60000));
    }

    // 1b. נעילה כללית של הנציג (20 כשלונות מכל הכתובות) — חלה רק על כתובות לא מוכרות
    if (agent.pin_locked_until && new Date(agent.pin_locked_until).getTime() > Date.now()) {
      const { count: knownCount } = await sbAdmin
        .from('agent_login_events').select('id', { count: 'exact', head: true })
        .eq('agent_id', agent.id).eq('ip', ip).eq('ok', true)
        .gte('created_at', sinceIso(KNOWN_IP_DAYS * 24 * 60));
      if (!knownCount) {
        return tooMany(Math.ceil((new Date(agent.pin_locked_until).getTime() - Date.now()) / 60000));
      }
    }

    // 1c. בדיקת ה-PIN מול ה-hash (bcrypt) ב-DB
    const { data: pinOk, error: pinErr } = await sbAdmin.rpc('verify_agent_pin', { p_agent_id: agent.id, p_pin: String(pin) });
    if (pinErr) {
      console.error('verify_agent_pin', pinErr.message);
      return jsonRes({ ok: false, error: GENERIC_ERROR }, 500);
    }
    if (pinOk !== true) {
      await logEvent(agent.id, false);
      const agentFails = await countEvents({ agent_id: agent.id }, AGENT_WINDOW_MIN);
      const update: Record<string, unknown> = { failed_pin_attempts: agentFails };
      if (agentFails >= AGENT_MAX) update.pin_locked_until = new Date(Date.now() + AGENT_LOCK_MIN * 60000).toISOString();
      await sbAdmin.from('app_users').update(update).eq('id', agent.id);
      return jsonRes({ ok: false, error: 'קוד שגוי' }, 401);
    }

    // 1d. PIN נכון — הכתובת נרשמת כמוכרת, איפוס מונה הכשלונות, ניקוי יומן ישן
    await logEvent(agent.id, true);
    if (agent.failed_pin_attempts || agent.pin_locked_until) {
      await sbAdmin.from('app_users').update({ failed_pin_attempts: 0, pin_locked_until: null }).eq('id', agent.id);
    }
    await sbAdmin.from('agent_login_events').delete().eq('ok', false).lt('created_at', sinceIso(24 * 60));
    await sbAdmin.from('agent_login_events').delete().eq('ok', true).lt('created_at', sinceIso(KNOWN_IP_DAYS * 24 * 60));

    // 2. פטור מ-2FA? → מנפיקים session אמיתי ישירות, בלי לעבור דרך שלבי ה-TOTP בכלל
    if (agent.totp_exempt) {
      const syntheticEmail = `agent-${agent.id}@moked.internal`;
      let authUserId = agent.auth_user_id;
      if (!authUserId) {
        const { data: created, error: createErr } = await sbAdmin.auth.admin.createUser({
          email: syntheticEmail,
          email_confirm: true,
          user_metadata: { agent_id: agent.id, agent_name: agent.name, kind: 'agent' }
        });
        if (createErr || !created?.user) { console.error('createUser', createErr?.message); return jsonRes({ ok: false, error: 'שגיאה ביצירת זהות' }, 500); }
        authUserId = created.user.id;
        await sbAdmin.from('app_users').update({ auth_user_id: authUserId }).eq('id', agent.id);
      }
      const ANON_KEY = Deno.env.get('SUPABASE_ANON_KEY');
      const { data: linkData, error: linkErr } = await sbAdmin.auth.admin.generateLink({ type: 'magiclink', email: syntheticEmail });
      if (linkErr || !linkData?.properties?.hashed_token) {
        console.error('generateLink', linkErr?.message);
        return jsonRes({ ok: false, error: 'שגיאה בהנפקת session' }, 500);
      }
      const sbAnon = createClient(SUPABASE_URL, ANON_KEY);
      const { data: verifyData, error: verifyErr } = await sbAnon.auth.verifyOtp({ token_hash: linkData.properties.hashed_token, type: 'magiclink' });
      if (verifyErr || !verifyData?.session) {
        console.error('verifyOtp', verifyErr?.message);
        return jsonRes({ ok: false, error: 'שגיאה באימות session' }, 500);
      }
      await sbAdmin.from('authenticator_audit_log').insert({ user_id: agent.id, action: 'login_exempt', performed_by: agent.name });
      return jsonRes({
        ok: true,
        access_token: verifyData.session.access_token,
        refresh_token: verifyData.session.refresh_token,
        agent: { id: agent.id, name: agent.name, allowed_orgs: agent.allowed_orgs || [] }
      });
    }

    // 3. נעילת TOTP פעילה? (אחרי קוד אימות שגוי חמש פעמים)
    if (agent.totp_locked_until && new Date(agent.totp_locked_until).getTime() > Date.now()) {
      const minutesLeft = Math.ceil((new Date(agent.totp_locked_until).getTime() - Date.now()) / 60000);
      return jsonRes({ ok: false, error: `יותר מדי ניסיונות קוד אימות כושלים — נסה שוב בעוד ${minutesLeft} דק'` }, 429);
    }

    // 4. רשום ל-Authenticator? → שלב קוד TOTP. לא רשום? → שלב הרשמה (QR).
    if (agent.authenticator_secret) {
      const ticket = await makeTicket(agent.id);
      return jsonRes({ ok: true, stage: 'totp', agentId: agent.id, ticket });
    }

    // אם כבר יש secret "ממתין" תקף (בתוך TTL של 10 דק', כמו ב-agent-totp-enroll-confirm) —
    // משתמשים בו שוב במקום לייצר חדש. בלי זה, כל חזרה למסך הכניסה (למשל רענון דף אחרי
    // שכבר נסרק QR) הייתה מייצרת QR חדש ומבטלת בשקט את הסריקה הקודמת — הנציג ממשיך לקבל
    // "קוד שגוי" כי האפליקציה שלו עדיין מחזיקה את הסוד הישן.
    const pendingAgeMinutes = agent.authenticator_pending_created_at
      ? (Date.now() - new Date(agent.authenticator_pending_created_at).getTime()) / 60000
      : Infinity;
    let secretBase32;
    if (agent.authenticator_pending_secret && pendingAgeMinutes <= PENDING_TTL_MINUTES) {
      secretBase32 = await decryptSecret(agent.authenticator_pending_secret);
    } else {
      const rawSecret = crypto.getRandomValues(new Uint8Array(20));
      secretBase32 = base32Encode(rawSecret);
      const encryptedPending = await encryptSecret(secretBase32);
      await sbAdmin
        .from('app_users')
        .update({ authenticator_pending_secret: encryptedPending, authenticator_pending_created_at: new Date().toISOString() })
        .eq('id', agent.id);
    }

    const label = encodeURIComponent(`${ISSUER}:${agent.name}`);
    const otpauthUri = `otpauth://totp/${label}?secret=${secretBase32}&issuer=${encodeURIComponent(ISSUER)}&digits=6&period=${TOTP_PERIOD}`;

    return jsonRes({ ok: true, stage: 'enroll', agentId: agent.id, otpauthUri, secretBase32 });
  } catch (err) {
    console.error('agent-login', err);
    return jsonRes({ ok: false, error: GENERIC_ERROR }, 500);
  }
});
