// Supabase Edge Function — usage-snapshot
// Records one row/day into usage_snapshots with current DB + Storage size,
// so the "ניצול נתונים" (data usage) screen can show a monthly trend over time.
// Runs daily via pg_cron. Upserts on snapshot_date so re-running the same day
// (e.g. a manual trigger) just updates today's row instead of duplicating it.

import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.120.0'

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders })

  try {
    const SUPABASE_URL = Deno.env.get('SUPABASE_URL')!
    const SUPABASE_KEY = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!
    const sb = createClient(SUPABASE_URL, SUPABASE_KEY)

    const { data, error } = await sb.rpc('get_usage_sizes').single()
    if (error) throw error

    const today = new Date().toISOString().slice(0, 10)
    const { error: upsertErr } = await sb.from('usage_snapshots').upsert({
      snapshot_date: today,
      db_size_bytes: (data as any).db_size_bytes,
      storage_size_bytes: (data as any).storage_size_bytes,
    }, { onConflict: 'snapshot_date' })
    if (upsertErr) throw upsertErr

    return new Response(JSON.stringify({ ok: true, date: today, ...data }), {
      headers: { ...corsHeaders, 'Content-Type': 'application/json' }
    })
  } catch (err) {
    console.error('usage-snapshot', err)
    return new Response(JSON.stringify({ ok: false, error: 'server error' }), {
      status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' }
    })
  }
})
