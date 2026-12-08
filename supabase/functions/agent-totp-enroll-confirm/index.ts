// Supabase Edge Function — agent-totp-enroll-confirm
// שלב סיום ההרשמה ל-Authenticator: מקבל agentId + קוד 6 ספרות מהאפליקציה, מאמת מול ה-secret
// ה"ממתין" שנוצר ב-agent-login, ואם תקין — מעביר אותו ל-authenticator_secret הפעיל.
// לא מנפיק session — הנציג חוזר להתחבר מההתחלה (PIN + קוד), כהוכחה אמיתית שהכל עובד.
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.120.0';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS'
};
const TOTP_PERIOD = 30;
const TOTP_WINDOW = 1;
const PENDING_TTL_MINUTES = 10;
const MAX_CONFIRM_ATTEMPTS = 5;

const B32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Decode(str) {
  str = str.replace(/=+$/, '').toUpperCase();
  let bits = 0, value = 0;
  const output = [];
  for (const char of str) {
    const idx = B32_ALPHABET.indexOf(char);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return new Uint8Array(output);
}

async function getEncKey() {
  const raw = Uint8Array.from(atob(Deno.env.get('TOTP_ENC_KEY')), (c) => c.charCodeAt(0));
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['decrypt']);
}
async function decryptSecret(b64) {
  const key = await getEncKey();
  const combined = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  const iv = combined.slice(0, 12), ct = combined.slice(12);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  return new TextDecoder().decode(pt);
}

async function hotp(secretBytes, counter) {
  const key = await crypto.subtle.importKey('raw', secretBytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const buf = new ArrayBuffer(8);
  new DataView(buf).setUint32(4, counter);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, buf));
  const offset = sig[sig.length - 1] & 0xf;
  const code = ((sig[offset] & 0x7f) << 24 | (sig[offset + 1] & 0xff) << 16 | (sig[offset + 2] & 0xff) << 8 | (sig[offset + 3] & 0xff)) % 1000000;
  return String(code).padStart(6, '0');
}
async function verifyTotp(secretBase32, code) {
  const secretBytes = base32Decode(secretBase32);
  const counter = Math.floor(Date.now() / 1000 / TOTP_PERIOD);
  for (let i = -TOTP_WINDOW; i <= TOTP_WINDOW; i++) {
    if ((await hotp(secretBytes, counter + i)) === String(code)) return true;
  }
  return false;
}

function jsonRes(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { ...corsHeaders, 'Content-Type': 'application/json' } });
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders });
  try {
    const SUPABASE_URL = Deno.env.get('SUPABASE_URL');
    const SERVICE_KEY = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY');
    const { agentId, code } = await req.json();
    if (!agentId || !code) return jsonRes({ ok: false, error: 'חסרים פרטים' }, 400);

    const sbAdmin = createClient(SUPABASE_URL, SERVICE_KEY);
    const { data: agent, error: agentErr } = await sbAdmin
      .from('app_users')
      .select('id,name,authenticator_pending_secret,authenticator_pending_created_at,totp_failed_attempts')
      .eq('id', agentId)
      .eq('active', true)
      .maybeSingle();
    if (agentErr || !agent) return jsonRes({ ok: false, error: 'נציג לא נמצא' }, 404);

    if (!agent.authenticator_pending_secret || !agent.authenticator_pending_created_at) {
      return jsonRes({ ok: false, error: 'ההרשמה פגה או לא נמצאה — נסה להתחבר שוב מההתחלה' }, 400);
    }
    const ageMinutes = (Date.now() - new Date(agent.authenticator_pending_created_at).getTime()) / 60000;
    if (ageMinutes > PENDING_TTL_MINUTES) {
      await sbAdmin.from('app_users').update({ authenticator_pending_secret: null, authenticator_pending_created_at: null }).eq('id', agent.id);
      return jsonRes({ ok: false, error: 'ההרשמה פגה — נסה להתחבר שוב מההתחלה' }, 400);
    }

    const secretBase32 = await decryptSecret(agent.authenticator_pending_secret);
    const valid = await verifyTotp(secretBase32, code);

    if (!valid) {
      const attempts = (agent.totp_failed_attempts || 0) + 1;
      await sbAdmin.from('app_users').update({ totp_failed_attempts: attempts }).eq('id', agent.id);
      if (attempts >= MAX_CONFIRM_ATTEMPTS) {
        await sbAdmin.from('app_users').update({ authenticator_pending_secret: null, authenticator_pending_created_at: null, totp_failed_attempts: 0 }).eq('id', agent.id);
        return jsonRes({ ok: false, error: 'יותר מדי ניסיונות — נסה להתחבר שוב מההתחלה ולסרוק QR חדש' }, 429);
      }
      return jsonRes({ ok: false, error: 'קוד שגוי — נסה שוב' }, 401);
    }

    await sbAdmin
      .from('app_users')
      .update({
        authenticator_secret: agent.authenticator_pending_secret,
        authenticator_pending_secret: null,
        authenticator_pending_created_at: null,
        authenticator_enrolled_at: new Date().toISOString(),
        totp_failed_attempts: 0,
        totp_locked_until: null
      })
      .eq('id', agent.id);

    await sbAdmin.from('authenticator_audit_log').insert({ user_id: agent.id, action: 'enroll', performed_by: agent.name });

    return jsonRes({ ok: true });
  } catch (err) {
    console.error('agent-totp-enroll-confirm', err);
    return jsonRes({ ok: false, error: 'שגיאת שרת' }, 500);
  }
});
