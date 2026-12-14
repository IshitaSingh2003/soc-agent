import { alertTitle } from './parse.js'
const VERDICT = { malicious: 'Malicious', benign: 'Benign', escalate: 'Escalate to human', error: 'Error' }

export function toMarkdown(items, meta = {}) {
  const L = []
  L.push('# LENz SOC triage report', '', `Generated: ${new Date().toISOString()}`, `Mode: ${meta.mode || '-'} · Alerts: ${items.length}`, '')
  L.push('> Research prototype. Guidance is drawn only from the cited sources. Verify before acting on production systems.', '')
  items.filter(i => i.status === 'done').forEach((it, n) => {
    L.push(`## ${n + 1}. ${alertTitle(it.alert)}`, '', `- Verdict: **${VERDICT[it.verdict] || it.verdict}**`)
    if (it.injection?.detected) L.push('- Injected steering text was detected and not followed')
    L.push(`- Rationale: ${it.rationale || '-'}`, '')
    const s = it.sop
    if (s) {
      L.push(`### Response guide (severity: ${s.severity})`, '', s.summary, '')
      if (s.techniques?.length) L.push('ATT&CK: ' + s.techniques.map(t => `${t.id} ${t.name}`).join('; '), '')
      let k = 0
      s.phases.forEach(p => { L.push(`**${p.phase}**`, ''); p.steps.forEach(st => L.push(`${++k}. ${st.text} ${st.cite?.length ? st.cite.map(c => `[${c}]`).join('') : '(no source, verify)'}`)); L.push('') })
      if (s.questions?.length) { L.push('Questions for the analyst:', ''); s.questions.forEach(q => L.push(`- ${q}`)); L.push('') }
      if (s.iocs?.length) L.push('Indicators: ' + s.iocs.map(i => `${i.type} ${i.value}`).join(', '), '')
      L.push('Sources:', ''); s.sources.forEach(x => L.push(`[${x.id}] ${x.title}, ${x.publisher}. ${x.url}`)); L.push('')
    }
  })
  return L.join('\n')
}

export function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }))
  const a = Object.assign(document.createElement('a'), { href: url, download: name })
  document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000)
}
