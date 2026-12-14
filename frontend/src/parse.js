// Client-side alert parsing: JSON array, {alerts|events|hits.hits}, JSONL, CSV, key=value, plain text.
export const MAX_ALERTS = 25
export const MAX_BYTES = 1_000_000

function csvRows(t) {
  const rows = []; let row = [], cell = '', q = false
  for (let i = 0; i < t.length; i++) {
    const c = t[i]
    if (q) { if (c === '"') { if (t[i + 1] === '"') { cell += '"'; i++ } else q = false } else cell += c }
    else if (c === '"') q = true
    else if (c === ',') { row.push(cell); cell = '' }
    else if (c === '\n') { row.push(cell.replace(/\r$/, '')); rows.push(row); row = []; cell = '' }
    else cell += c
  }
  if (cell || row.length) { row.push(cell.replace(/\r$/, '')); rows.push(row) }
  return rows.filter(r => r.some(x => x.trim()))
}

function finish(format, arr) {
  const list = arr.filter(x => x && (typeof x === 'object' || typeof x === 'string'))
    .map(x => (typeof x === 'string' ? { message: x } : x))
  const skipped = Math.max(0, list.length - MAX_ALERTS)
  return { format, total: list.length, skipped, alerts: list.slice(0, MAX_ALERTS).map((alert, i) => ({ id: 'A' + String(i + 1).padStart(2, '0'), alert })) }
}

export function parseAlerts(raw, filename = '') {
  const t = String(raw || '').replace(/^﻿/, '').trim()
  if (!t) return { format: 'empty', total: 0, skipped: 0, alerts: [] }
  if (t[0] === '[' || t[0] === '{') {
    try {
      const j = JSON.parse(t)
      const arr = Array.isArray(j) ? j
        : Array.isArray(j.alerts) ? j.alerts
        : Array.isArray(j.events) ? j.events
        : Array.isArray(j.hits?.hits) ? j.hits.hits.map(h => h._source || h)
        : [j]
      return finish('JSON', arr)
    } catch { /* maybe JSONL */ }
  }
  const lines = t.split(/\r?\n/).map(l => l.trim()).filter(Boolean)
  if (lines.every(l => l.startsWith('{'))) {
    try { return finish('JSONL', lines.map(l => JSON.parse(l))) } catch { /* fall through */ }
  }
  if (/\.csv$/i.test(filename) || (lines.length > 1 && lines[0].includes(',') && !/\w=/.test(lines[0]))) {
    const rows = csvRows(t)
    if (rows.length > 1) {
      const head = rows[0].map(h => h.trim())
      return finish('CSV', rows.slice(1).map(r => Object.fromEntries(head.map((h, i) => [h, r[i] ?? '']))))
    }
  }
  if (lines.every(l => /\b\w+=/.test(l))) {
    return finish('key=value', lines.map(l => {
      const o = {}; for (const m of l.matchAll(/(\w+)=("([^"]*)"|\S+)/g)) o[m[1]] = m[3] ?? m[2]; return o
    }))
  }
  return finish('Plain text', lines)
}

export function alertTitle(a) {
  if (!a) return 'Alert'
  if (typeof a.rule === 'string') return a.rule
  return a.rule?.description || a.alert || a.name || a.title || (a.message ? String(a.message).slice(0, 70) : 'Alert')
}
