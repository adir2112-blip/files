// Supabase Edge Function — send-whatsapp (20.11.2026)
// The page used to call the WhatsApp bot's open /api/send straight from the
// browser. The bot is closing that route, so the page now sends here and this
// function forwards with the bot's secret (Supabase secret WA_BOT_SECRET).
// Without the secret it still forwards (the bot then delivers only to
// recipients it already knows), so nothing breaks before the secret is set.
//
// Who may send (8.12.2026):
//   - service role, or a super-admin manager (is_super_admin, after the
//     Authenticator code = aal2): any recipient, as before.
//   - a regular manager (aal2): only recipients the system already knows —
//     a manager's phone (app_managers.phone), a file's WhatsApp contact
//     (files.wa_contacts), the SLA digest / daily report recipients
//     (app_settings), or the managers group. These are exactly the targets the
//     page sends to (daily report, digest "send test now" buttons).
//   - agents: never (the page never sends WhatsApp from an agent session).
// 60 messages a minute per instance.

import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.120.0'

const BOT_SEND = 'https://whatsapp-bot-production-120a.up.railway.app/api/send'
const WA_GROUPS = new Set(['120363429161263528@g.us'])

function jwtAal(token: string): string {
  try { return JSON.parse(atob(token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'))).aal || 'aal1' } catch { return 'aal1' }
}

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
}
const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { ...corsHeaders, 'Content-Type': 'application/json' } })

// same normalisation as formatWAPhone in the page / formatPhone in moked-scheduler
function formatPhone(phone: unknown): string {
  const digits = String(phone || '').replace(/[^0-9]/g, '')
  if (!digits) return ''
  if (digits.startsWith('972')) return digits
  if (digits.startsWith('0')) return '972' + digits.slice(1)
  return '972' + digits
}

function parseSetting(v: unknown): any {
  if (typeof v === 'string') { try { return JSON.parse(v) } catch { return null } }
  return v && typeof v === 'object' ? v : null
}

type Caller = 'service' | 'super' | 'manager' | 'agent' | null

async function whoIsCaller(sb: any, token: string, serviceKey: string): Promise<Caller> {
  if (!token) return null
  if (token === serviceKey) return 'service'
  const { data: u } = await sb.auth.getUser(token)
  const em = (u?.user?.email || '').toLowerCase()
  if (!em) return null
  if (/^agent-\d+@moked\.internal$/.test(em)) return 'agent'
  if (jwtAal(token) !== 'aal2') return null
  const { data: mgrs } = await sb.from('app_managers').select('email,active,is_super_admin')
  const mgr = (mgrs || []).find((m: any) => String(m.email || '').trim().toLowerCase() === em)
  if (!mgr || mgr.active === false) return null
  return mgr.is_super_admin ? 'super' : 'manager'
}

async function allowedPhones(sb: any): Promise<Set<string>> {
  const set = new Set<string>()
  const add = (p: unknown) => { const f = formatPhone(p); if (f.length >= 11) set.add(f) }
  const { data: mgrs } = await sb.from('app_managers').select('phone')
  for (const m of mgrs || []) add(m.phone)
  const { data: files } = await sb.from('files').select('wa_contacts')
  for (const f of files || []) for (const c of (f.wa_contacts || [])) add(c?.phone)
  const { data: settings } = await sb.from('app_settings').select('key,value').in('key', ['sla_digest', 'daily_report'])
  for (const s of settings || []) {
    const v = parseSetting(s.value)
    if (!v) continue
    if (s.key === 'daily_report') add(v.phone)
    if (s.key === 'sla_digest') for (const r of (v.recipients || [])) add(r?.phone)
  }
  return set
}

let recent: number[] = []

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders })
  if (req.method !== 'POST') return json({ ok: false, error: 'method' }, 405)

  try {
    const SERVICE_KEY = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!
    const sb = createClient(Deno.env.get('SUPABASE_URL')!, SERVICE_KEY)
    const token = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '')
    const caller = await whoIsCaller(sb, token, SERVICE_KEY)
    if (!caller) return json({ ok: false, error: 'נדרשת התחברות' }, 401)
    if (caller === 'agent') return json({ ok: false, error: 'not allowed' }, 403)

    let body: { phone?: string; message?: string }
    try { body = await req.json() } catch { return json({ ok: false, error: 'bad json' }, 400) }
    const phone = String(body.phone || '').replace(/[^0-9@a-z.]/gi, '').slice(0, 40)
    const message = String(body.message || '').slice(0, 4000)
    if (!phone || !message) return json({ ok: false, error: 'missing phone/message' }, 400)

    if (caller === 'manager') {
      const ok = phone.includes('@')
        ? WA_GROUPS.has(phone)
        : (await allowedPhones(sb)).has(formatPhone(phone))
      if (!ok) return json({ ok: false, error: 'recipient not allowed' }, 403)
    }

    const now = Date.now()
    recent = recent.filter((t) => now - t < 60_000)
    if (recent.length >= 60) return json({ ok: false, error: 'rate limit' }, 429)
    recent.push(now)

    const secret = Deno.env.get('WA_BOT_SECRET') || ''
    const r = await fetch(BOT_SEND, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...(secret ? { Authorization: `Bearer ${secret}` } : {}) },
      body: JSON.stringify({ phone, message, source: 'מערכת קבצים' }),
    })
    const text = await r.text()
    if (!r.ok) console.error('bot', r.status, text.slice(0, 200))
    return json({ ok: r.ok, status: r.status }, r.ok ? 200 : 502)
  } catch (err) {
    console.error('send-whatsapp', err)
    return json({ ok: false, error: 'server error' }, 500)
  }
})
