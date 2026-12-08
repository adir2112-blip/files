// Supabase Edge Function — agent-totp-verify
// שלב שני של כניסת נציג רשום ל-Authenticator: מקבל agentId + ticket (שהונפק ב-agent-login
// לאחר אימות PIN תקין) + קוד 6 ספרות. אם הקוד תקין — מנפיק session אמיתי של Supabase Auth
// (אותו מנגנון magic-link פנימי שהיה קודם ב-agent-login). 5 ניסיונות שגויים → נעילה ל-15 דק'.
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.120.0';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS'
};
const TOTP_PERIOD = 30;
const TOTP_WINDOW = 1;
const MAX_ATTEMPTS = 5;
const LOCK_MINUTES = 15;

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

async function getTicketKey() {
  const raw = Uint8Array.from(atob(Deno.env.get('TOTP_TICKET_SECRET')), (c) => c.charCodeAt(0));
  return crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
}
function b64url(bytes) {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
async function verifyTicket(ticket, agentId) {
  if (!ticket || typeof ticket !== 'string') return false;
  const parts = ticket.split('.');
  if (parts.length !== 3) return false;
  const [tAgentId, exp, sigB64] = parts;
  if (String(tAgentId) !== String(agentId)) return false;
  if (Date.now() > Number(exp)) return false;
  const payload = `${tAgentId}.${exp}`;
  const key = await getTicketKey();
  const expectedSig = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload)));
  return b64url(expectedSig) === sigB64;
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
    const ANON_KEY = Deno.env.get('SUPABASE_ANON_KEY');
    const { agentId, ticket, code } = await req.json();
    if (!agentId || !ticket || !code) return jsonRes({ ok: false, error: 'חסרים פרטים' }, 400);

    const ticketOk = await verifyTicket(ticket, agentId);
    if (!ticketOk) return jsonRes({ ok: false, error: 'הפעולה פגה — נסה להתחבר שוב מההתחלה' }, 401);

    const sbAdmin = createClient(SUPABASE_URL, SERVICE_KEY);
    const { data: agent, error: agentErr } = await sbAdmin
      .from('app_users')
      .select('id,name,allowed_orgs,auth_user_id,authenticator_secret,totp_failed_attempts,totp_locked_until')
      .eq('id', agentId)
      .eq('active', true)
      .maybeSingle();
    if (agentErr || !agent || !agent.authenticator_secret) return jsonRes({ ok: false, error: 'נציג לא נמצא' }, 404);

    if (agent.totp_locked_until && new Date(agent.totp_locked_until).getTime() > Date.now()) {
      const minutesLeft = Math.ceil((new Date(agent.totp_locked_until).getTime() - Date.now()) / 60000);
      return jsonRes({ ok: false, error: `יותר מדי ניסיונות כושמים — נסה שוב בעוד ${minutesLeft} דק'` }, 429);
    }

    const secretBase32 = await decryptSecret(agent.authenticator_secret);
    const valid = await verifyTotp(secretBase32, code);

    if (!valid) {
      const attempts = (agent.totp_failed_attempts || 0) + 1;
      const update = { totp_failed_attempts: attempts };
      if (attempts >= MAX_ATTEMPTS) {
        update.totp_failed_attempts = 0;
        update.totp_locked_until = new Date(Date.now() + LOCK_MINUTES * 60000).toISOString();
      }
      await sbAdmin.from('app_users').update(update).eq('id', agent.id);
      await sbAdmin.from('authenticator_audit_log').insert({
        user_id: agent.id,
        action: attempts >= MAX_ATTEMPTS ? 'login_lock' : 'login_fail',
        performed_by: agent.name
      });
      return jsonRes({ ok: false, error: 'קוד שגוי' }, 401);
    }

    if (agent.totp_failed_attempts || agent.totp_locked_until) {
      await sbAdmin.from('app_users').update({ totp_failed_attempts: 0, totp_locked_until: null }).eq('id', agent.id);
    }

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

    const { data: linkData, error: linkErr } = await sbAdmin.auth.admin.generateLink({ type: 'magiclink', email: syntheticEmail });
    if (linkErr || !linkData?.properties?.hashed_token) {
      console.error('generateLink', linkErr?.message); return jsonRes({ ok: false, error: 'שגיאה בהנפקת session' }, 500);
    }
    const sbAnon = createClient(SUPABASE_URL, ANON_KEY);
    const { data: verifyData, error: verifyErr } = await sbAnon.auth.verifyOtp({ token_hash: linkData.properties.hashed_token, type: 'magiclink' });
    if (verifyErr || !verifyData?.session) {
      console.error('verifyOtp', verifyErr?.message); return jsonRes({ ok: false, error: 'שגיאה באימות session' }, 500);
    }

    await sbAdmin.from('authenticator_audit_log').insert({ user_id: agent.id, action: 'login_success', performed_by: agent.name });

    return jsonRes({
      ok: true,
      access_token: verifyData.session.access_token,
      refresh_token: verifyData.session.refresh_token,
      agent: { id: agent.id, name: agent.name, allowed_orgs: agent.allowed_orgs || [] }
    });
  } catch (err) {
    console.error('agent-totp-verify', err);
    return jsonRes({ ok: false, error: 'שגיאת שרת' }, 500);
  }
});
