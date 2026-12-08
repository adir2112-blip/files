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
// הגנת brute-force על ה-PIN (פעילה תמיד): אחרי 4 ניסיונות כושלים ברצף, נעילה ל-5 דקות
// (app_users.failed_pin_attempts / pin_locked_until). הגנת brute-force נפרדת על קוד
// ה-TOTP (5 ניסיונות / 15 דק') ב-agent-totp-verify.
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS'
};
const MAX_ATTEMPTS = 4;
const LOCK_MINUTES = 5;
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

    const sbAdmin = createClient(SUPABASE_URL, SERVICE_KEY);

    // 1. בדיקת PIN בצד שרת בלבד
    const { data: agent, error: agentErr } = await sbAdmin
      .from('app_users')
      .select('id,name,pin,active,allowed_orgs,auth_user_id,failed_pin_attempts,pin_locked_until,authenticator_secret,totp_locked_until,totp_exempt,authenticator_pending_secret,authenticator_pending_created_at')
      .eq('id', agentId)
      .eq('active', true)
      .maybeSingle();
    if (agentErr || !agent) return jsonRes({ ok: false, error: 'קוד שגוי' }, 401);

    // 1a. נעילת PIN פעילה?
    if (agent.pin_locked_until && new Date(agent.pin_locked_until).getTime() > Date.now()) {
      const minutesLeft = Math.ceil((new Date(agent.pin_locked_until).getTime() - Date.now()) / 60000);
      return jsonRes({ ok: false, error: `יותר מדי ניסיונות כושלים — נסה שוב בעוד ${minutesLeft} דק'` }, 429);
    }

    // 1b. PIN שגוי — סופרים ניסיון כושל, נועלים אם הגיע לסף
    if (String(agent.pin) !== String(pin)) {
      const attempts = (agent.failed_pin_attempts || 0) + 1;
      const update = { failed_pin_attempts: attempts };
      if (attempts >= MAX_ATTEMPTS) {
        update.failed_pin_attempts = 0;
        update.pin_locked_until = new Date(Date.now() + LOCK_MINUTES * 60000).toISOString();
      }
      await sbAdmin.from('app_users').update(update).eq('id', agent.id);
      return jsonRes({ ok: false, error: 'קוד שגוי' }, 401);
    }

    // 1c. PIN נכון — איפוס מונה הכשלונות
    if (agent.failed_pin_attempts || agent.pin_locked_until) {
      await sbAdmin.from('app_users').update({ failed_pin_attempts: 0, pin_locked_until: null }).eq('id', agent.id);
    }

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
        if (createErr || !created?.user) return jsonRes({ ok: false, error: 'שגיאה ביצירת זהות: ' + (createErr?.message || '') }, 500);
        authUserId = created.user.id;
        await sbAdmin.from('app_users').update({ auth_user_id: authUserId }).eq('id', agent.id);
      }
      const ANON_KEY = Deno.env.get('SUPABASE_ANON_KEY');
      const { data: linkData, error: linkErr } = await sbAdmin.auth.admin.generateLink({ type: 'magiclink', email: syntheticEmail });
      if (linkErr || !linkData?.properties?.hashed_token) {
        return jsonRes({ ok: false, error: 'שגיאה בהנפקת session: ' + (linkErr?.message || '') }, 500);
      }
      const sbAnon = createClient(SUPABASE_URL, ANON_KEY);
      const { data: verifyData, error: verifyErr } = await sbAnon.auth.verifyOtp({ token_hash: linkData.properties.hashed_token, type: 'magiclink' });
      if (verifyErr || !verifyData?.session) {
        return jsonRes({ ok: false, error: 'שגיאה באימות session: ' + (verifyErr?.message || '') }, 500);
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
    return jsonRes({ ok: false, error: String(err) }, 500);
  }
});
