import React, { useState } from 'react'

const PHASE_NOTE = { Contain: 'Stop the spread', Investigate: 'Establish scope', Remediate: 'Remove the cause', Recover: 'Return to normal' }

export default function Sop({ sop, verdict }) {
  const [done, setDone] = useState({})
  const [hot, setHot] = useState(null)
  const [copied, setCopied] = useState('')
  const total = sop.phases.reduce((n, p) => n + p.steps.length, 0)
  const ticked = Object.values(done).filter(Boolean).length
  let n = 0

  const jump = id => { setHot(id); setTimeout(() => setHot(null), 1600) }
  const copy = v => { navigator.clipboard?.writeText(v).then(() => { setCopied(v); setTimeout(() => setCopied(''), 1200) }).catch(() => {}) }

  return (
    <section className="sop" aria-label="Response guide">
      <header className="sop-head">
        <div>
          <h4>Response guide</h4>
          <p className="sop-sum">{sop.summary}</p>
        </div>
        <span className={'sev ' + sop.severity}>{sop.severity} severity</span>
      </header>

      {sop.techniques?.length > 0 && (
        <div className="chips">
          {sop.techniques.map(t => <a key={t.id} className="tech" href={t.url} target="_blank" rel="noopener noreferrer"><b>{t.id}</b> {t.name}</a>)}
        </div>
      )}

      {verdict === 'escalate' && sop.questions?.length > 0 && (
        <div className="ask">
          <b>A human needs to answer first</b>
          <ul>{sop.questions.map((q, i) => <li key={i}>{q}</li>)}</ul>
        </div>
      )}

      <div className="prog" aria-label="Checklist progress">
        <i style={{ width: (total ? (ticked / total) * 100 : 0) + '%' }} />
        <span>{ticked} of {total} steps done</span>
      </div>

      {sop.phases.map(p => (
        <div key={p.phase} className="phase">
          <h5><span>{p.phase}</span><em>{PHASE_NOTE[p.phase] || ''}</em></h5>
          <ol>
            {p.steps.map(s => {
              const k = ++n
              return (
                <li key={k} className={done[k] ? 'ok' : ''}>
                  <label>
                    <input type="checkbox" checked={!!done[k]} onChange={e => setDone(d => ({ ...d, [k]: e.target.checked }))} />
                    <span className="stepno">{k}</span>
                    <span className="steptx">{s.text}</span>
                  </label>
                  <span className="cites">
                    {s.cite?.length
                      ? s.cite.map(c => <button key={c} className="cite" onClick={() => jump(c)} title="Show source" aria-label={'Source ' + c}>{c}</button>)
                      : <span className="nosrc" title="No retrieved source supports this step">no source, verify</span>}
                  </span>
                </li>
              )
            })}
          </ol>
        </div>
      ))}

      {sop.iocs?.length > 0 && (
        <div className="iocs"><h5><span>Indicators</span><em>click to copy</em></h5>
          <div className="chips">{sop.iocs.map((i, k) => <button key={k} className="ioc" onClick={() => copy(i.value)}><small>{i.type}</small>{copied === i.value ? 'copied' : i.value}</button>)}</div>
        </div>
      )}

      <div className="srcs"><h5><span>Sources</span><em>every step cites one of these</em></h5>
        <ol>{sop.sources.map(s => (
          <li key={s.id} className={hot === s.id ? 'hot' : ''}>
            <span className="cite static">{s.id}</span>
            <a href={s.url} target="_blank" rel="noopener noreferrer">{s.title}</a><small>{s.publisher}</small>
          </li>))}
        </ol>
      </div>

      {sop.basis && <p className="basis">{sop.basis === 'kb-only' ? 'Built directly from the playbooks and ATT&CK mitigations, with no model call.' : 'Written by the model from the retrieved sources, then checked.'}</p>}
      <p className={'verify ' + (sop.unsupported ? 'warn' : 'good')}>
        {sop.unsupported
          ? `Citation check: ${sop.unsupported} step${sop.unsupported > 1 ? 's have' : ' has'} no supporting source. Confirm ${sop.unsupported > 1 ? 'them' : 'it'} yourself.`
          : 'Citation check passed: every step cites a source that was retrieved for this alert.'}
        {' '}Verify before acting on production systems.
      </p>
    </section>
  )
}
