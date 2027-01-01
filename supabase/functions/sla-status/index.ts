// Supabase Edge Function — sla-status
// Public read-only endpoint: SLA breach count + oldest breach date for a file.
// GET /functions/v1/sla-status?file_id=<uuid>  (defaults to "טופס שיחות מנהל")
// Optional &days=N overrides the file's alert_rule.days (business days) for this read only (TV screen).
// No auth required — exposes only an aggregate count + a date, not record content.

import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.120.0'

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'GET, OPTIONS',
}

const DEFAULT_FILE_ID = '9693c7e4-65db-430f-a827-ac20806ffce8' // טופס שיחות מנהל

function businessDaysBetween(from: Date, to: Date): number {
  // יום היצירה עצמו לא נספר — ה-SLA מתחיל להיספר מהיום שאחריו
  let count = 0
  const cur = new Date(from); cur.setHours(0, 0, 0, 0); cur.setDate(cur.getDate() + 1)
  const end = new Date(to); end.setHours(0, 0, 0, 0)
  while (cur < end) {
    const day = cur.getDay()
    if (day !== 5 && day !== 6) count++
    cur.setDate(cur.getDate() + 1)
  }
  return count
}

function recordMatchesAlert(record: any, file: any, daysOverride: number | null = null): boolean {
  const rule = { ...(file.alert_rule || {}) }
  if (daysOverride !== null) rule.days = daysOverride
  if (!rule.enabled || !rule.fieldId) return false
  if (rule.days) {
    const age = businessDaysBetween(new Date(record.created_at), new Date())
    if (age < parseFloat(rule.days)) return false
  }
  const adminFields = file.admin_fields || []
  const isAdmin = adminFields.find((f: any) => f.id === rule.fieldId)
  // the query below fetches only the rule's field as `val` (egress, 1.1.2027); full objects still work
  const val = record.val !== undefined ? (record.val ?? '').toString() : isAdmin
    ? ((record.admin_data || {})[rule.fieldId] || '').toString()
    : ((record.extra || {})[rule.fieldId] || '').toString()
  if (rule.condition === 'empty') return !val || val.trim() === ''
  if (rule.condition === 'not_value') return val !== (rule.value || '')
  if (rule.condition === 'value') return val === (rule.value || '')
  return false
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders })

  try {
    const url = new URL(req.url)
    const fileId = url.searchParams.get('file_id') || DEFAULT_FILE_ID
    const dRaw = url.searchParams.get('days')
    const dNum = dRaw === null || dRaw.trim() === '' ? NaN : Number(dRaw)
    const daysOverride = Number.isFinite(dNum) && dNum >= 0 && dNum <= 60 ? dNum : null

    const SUPABASE_URL = Deno.env.get('SUPABASE_URL')!
    const SUPABASE_KEY = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!
    const sb = createClient(SUPABASE_URL, SUPABASE_KEY)

    // Server-side cache (owner 1.1.2027, egress on the free plan): screens that were never refreshed
    // still poll every minute, so the answer is recomputed at most once an hour, and only
    // Sun-Thu 08:00-18:00 Israel time; otherwise the last answer is returned as is.
    const cacheKey = `sla_status_cache_${fileId}_${daysOverride ?? 'rule'}`
    const ilParts = Object.fromEntries(new Intl.DateTimeFormat('en-GB', { timeZone: 'Asia/Jerusalem', hour: '2-digit', weekday: 'short', hour12: false })
      .formatToParts(new Date()).map(x => [x.type, x.value]))
    const ilHour = +ilParts.hour % 24
    const workTime = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu'].includes(ilParts.weekday) && ilHour >= 8 && ilHour < 18
    const { data: cacheRow } = await sb.from('app_settings').select('value').eq('key', cacheKey).maybeSingle()
    let cached: any = null
    try { cached = cacheRow ? JSON.parse(cacheRow.value) : null } catch { cached = null }
    if (cached?.body && (!workTime || Date.now() - (cached.at || 0) < 3600000)) {
      return new Response(JSON.stringify(cached.body), { headers: { ...corsHeaders, 'Content-Type': 'application/json' } })
    }

    const { data: file } = await sb.from('files').select('id,name,alert_rule,admin_fields').eq('id', fileId).single()
    if (!file) {
      return new Response(JSON.stringify({ ok: false, error: 'file not found' }), {
        status: 404, headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      })
    }

    // only the one field the SLA rule looks at, not the whole record (this endpoint is polled by the TV screen)
    const fieldId = String(file.alert_rule?.fieldId || '')
    const isAdminField = (file.admin_fields || []).some((f: any) => f.id === fieldId)
    const cols = /^[A-Za-z0-9_-]+$/.test(fieldId)
      ? `id,created_at,val:${isAdminField ? 'admin_data' : 'extra'}->>${fieldId}`
      : 'id,created_at,extra,admin_data'
    const { data: recs, error: recErr } = await sb.from('records')
      .select(cols)
      .eq('file_id', fileId).eq('archived', false)

    const breached = (recs || []).filter((r: any) => recordMatchesAlert(r, file, daysOverride))
    let oldestBreachDate: string | null = null
    for (const r of breached) {
      if (!oldestBreachDate || r.created_at < oldestBreachDate) oldestBreachDate = r.created_at
    }

    const body = {
      ok: true,
      file_id: fileId,
      file_name: file.name,
      open_breached_count: breached.length,
      checked: (recs || []).length,
      oldest_breach_date: oldestBreachDate,
      as_of: new Date().toISOString(),
    }
    if (!recErr) await sb.from('app_settings').upsert({ key: cacheKey, value: JSON.stringify({ at: Date.now(), body }) })
    return new Response(JSON.stringify(body), { headers: { ...corsHeaders, 'Content-Type': 'application/json' } })

  } catch (err) {
    console.error('sla-status', err)
    return new Response(JSON.stringify({ ok: false, error: 'server error' }), {
      status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' }
    })
  }
})
