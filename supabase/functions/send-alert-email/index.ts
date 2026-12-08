// Supabase Edge Function — send-alert-email
// Using Brevo (Sendinblue) API
// Env vars needed: BREVO_API_KEY
//
// מי שולח ומה (8.12.2026):
//   - service role / מנהל-על (is_super_admin, אחרי קוד Authenticator) — חופשי כמו קודם
//     (הדוח השבועי בונה HTML משלו ונשלח רק ממסך של מנהל-על).
//   - נציג מחובר או מנהל רגיל (aal2) — רק תבנית ההתראה הקבועה, רק לכתובות שמוגדרות
//     במערכת (app_managers.email או files.alert_emails). subject / htmlOverride חופשיים
//     לא מתקבלים; נושא "חוסר פעילות" מתקבל רק בדיוק בתבנית שהדף שולח.
//   כל הערכים שנכנסים לתבנית עוברים escape.

import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.120.0'

// אימות דו-שלבי בצד השרת (15.11.2026): סיסמה לבד (aal1) לא מספיקה לפעולת מנהל —
// ה-JWT חייב להיות aal2, כלומר אחרי הזנת קוד ה-Authenticator. ה-JWT כבר אומת ע"י getUser.
function jwtAal(token: string): string {
  try { return JSON.parse(atob(token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'))).aal || 'aal1'; } catch { return 'aal1'; }
}

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
}
const json = (b: unknown, status = 200) =>
  new Response(JSON.stringify(b), { status, headers: { ...corsHeaders, 'Content-Type': 'application/json' } })

const esc = (v: unknown, max = 300) => String(v ?? '').slice(0, max)
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;')
const num = (v: unknown) => { const n = Number(v); return Number.isFinite(n) ? n : 0 }
const MAX_RECIPIENTS = 10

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

async function allowedEmails(sb: any): Promise<Set<string>> {
  const set = new Set<string>()
  const { data: mgrs } = await sb.from('app_managers').select('email')
  for (const m of mgrs || []) if (m.email) set.add(String(m.email).trim().toLowerCase())
  const { data: files } = await sb.from('files').select('alert_emails')
  for (const f of files || []) for (const e of (f.alert_emails || [])) if (e) set.add(String(e).trim().toLowerCase())
  return set
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders })
  }

  try {
    const BREVO_API_KEY = Deno.env.get('BREVO_API_KEY')!
    const SERVICE_KEY = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!
    const sb = createClient(Deno.env.get('SUPABASE_URL')!, SERVICE_KEY)

    const token = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '')
    const caller = await whoIsCaller(sb, token, SERVICE_KEY)
    if (!caller) return json({ ok: false, error: 'נדרשת התחברות' }, 401)
    const free = caller === 'service' || caller === 'super'

    const { to, fileName, orgName, breached, fieldLabel, days, subject: customSubject, htmlOverride } = await req.json()

    if (!to?.length || !fileName) {
      return json({ ok: false, error: 'missing params' }, 400)
    }

    const toArr = (Array.isArray(to) ? to : [to]).map((e: unknown) => String(e || '').trim()).filter(Boolean)
    if (!toArr.length) return json({ ok: false, error: 'missing params' }, 400)

    if (!free) {
      if (toArr.length > MAX_RECIPIENTS) return json({ ok: false, error: 'too many recipients' }, 400)
      const allowed = await allowedEmails(sb)
      if (toArr.some((e: string) => !allowed.has(e.toLowerCase()))) {
        return json({ ok: false, error: 'recipient not allowed' }, 403)
      }
    }

    const breachedN = num(breached)
    const daysN = num(days)
    const now = new Date().toLocaleString('he-IL')
    const defaultSubject = `עדכון מובמנט — ${String(fileName).slice(0, 200)}: ${breachedN} ממתינות`
    const inactivitySubject = `⚠️ חוסר פעילות — ${fileName}`
    const subject = free
      ? (customSubject || defaultSubject)
      : (customSubject === inactivitySubject ? inactivitySubject.slice(0, 250) : defaultSubject)

    const templateHtml = `
      <div dir="rtl" style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;padding:24px">
        <div style="background:linear-gradient(135deg,#0f172a,#1e293b);padding:20px 24px;border-radius:12px;margin-bottom:20px">
          <h2 style="color:#fff;margin:0;font-size:18px">עדכון מובמנט</h2>
          <p style="color:rgba(255,255,255,.6);margin:4px 0 0;font-size:13px">${esc(now)}</p>
        </div>
        <div style="background:#fef2f2;border:1px solid #fca5a5;border-radius:10px;padding:16px;margin-bottom:16px">
          <div style="font-size:13px;color:#991b1b;font-weight:700;margin-bottom:8px">⚠️ חריגות SLA</div>
          <div style="font-size:24px;font-weight:900;color:#7f1d1d">${breachedN} רשומות ממתינות</div>
        </div>
        <table style="width:100%;border-collapse:collapse;margin-bottom:20px">
          <tr style="background:#f1f5f9">
            <td style="padding:10px 14px;font-size:13px;color:#64748b;font-weight:600">קובץ</td>
            <td style="padding:10px 14px;font-size:14px;font-weight:700;color:#0f172a">${esc(fileName)}</td>
          </tr>
          <tr>
            <td style="padding:10px 14px;font-size:13px;color:#64748b;font-weight:600">ארגון</td>
            <td style="padding:10px 14px;font-size:14px;color:#0f172a">${esc(orgName) || '—'}</td>
          </tr>
          <tr style="background:#f1f5f9">
            <td style="padding:10px 14px;font-size:13px;color:#64748b;font-weight:600">תנאי</td>
            <td style="padding:10px 14px;font-size:14px;color:#0f172a">${esc(fieldLabel) || '—'}${daysN ? ` · מעל ${daysN} ימים` : ''}</td>
          </tr>
        </table>
        <a href="https://movement-moked.github.io"
          style="display:inline-block;background:#1e3a8a;color:#fff;padding:12px 24px;border-radius:8px;text-decoration:none;font-weight:700;font-size:14px">
          כניסה למערכת
        </a>
        <p style="font-size:11px;color:#94a3b8;margin-top:20px;text-align:center">
          נשלח אוטומטית ממערכת מוקד מובמנט
        </p>
      </div>`
    const html = (free && htmlOverride) ? htmlOverride : templateHtml

    // Brevo API
    const toList = toArr.map((email: string) => ({ email }))

    const res = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: {
        'api-key': BREVO_API_KEY,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        sender: { name: 'מובמנט מוקד', email: 'adirlevi1991@gmail.com' },
        to: toList,
        subject,
        htmlContent: html
      })
    })

    const data = await res.json().catch(() => null)
    if (!res.ok) console.error('brevo', res.status, JSON.stringify(data).slice(0, 300))
    return json({ ok: res.ok, data: res.ok ? data : { status: res.status } })

  } catch (err) {
    console.error('send-alert-email', err)
    return json({ ok: false, error: 'שגיאת שרת' }, 500)
  }
})
