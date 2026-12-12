// Optional redaction before an alert leaves the browser. IPs, e-mails and user names become stable tokens.
const IP = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g
const MAIL = /[\w.+-]+@[\w-]+(?:\.[\w-]+)+/g
const USER_KEYS = /^(user|username|account|src_user|dst_user|actor|login)$/i

function users(o, set) {
  if (Array.isArray(o)) o.forEach(x => users(x, set))
  else if (o && typeof o === 'object') for (const [k, v] of Object.entries(o)) {
    if (typeof v === 'string' && USER_KEYS.test(k) && v.length > 1) set.add(v); else users(v, set)
  }
}

export function redactAlert(alert) {
  const map = {}, counters = { IP: 0, EMAIL: 0, USER: 0 }
  const tok = (kind, val) => { const key = kind + ':' + val; if (!map[key]) map[key] = `[${kind}-${++counters[kind]}]`; return map[key] }
  const names = new Set(); users(alert, names)
  const nameRe = names.size ? new RegExp('\\b(' + [...names].map(n => n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|') + ')\\b', 'g') : null
  const scrub = s => {
    let out = s.replace(MAIL, m => tok('EMAIL', m)).replace(IP, m => tok('IP', m))
    if (nameRe) out = out.replace(nameRe, m => tok('USER', m))
    return out
  }
  const walk = o => Array.isArray(o) ? o.map(walk) : o && typeof o === 'object'
    ? Object.fromEntries(Object.entries(o).map(([k, v]) => [k, walk(v)])) : typeof o === 'string' ? scrub(o) : o
  return walk(alert)
}
