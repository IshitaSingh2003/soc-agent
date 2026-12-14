import React, { Suspense, lazy, useEffect, useMemo, useRef, useState } from 'react'
import Logo from './Logo.jsx'
import Cursor from './Cursor.jsx'
import Sop from './Sop.jsx'
import About from './About.jsx'
import Operator from './Operator.jsx'
import { BRAND, TAGLINE } from './brand.js'
import { parseAlerts, alertTitle, MAX_ALERTS, MAX_BYTES } from './parse.js'
import { redactAlert } from './redact.js'
import { toMarkdown, download } from './report.js'
import { SAMPLE, DEMO } from './demo.js'
const Orb = lazy(() => import('./Orb.jsx'))

// In production on Netlify, /api/* is proxied to the Python backend (see netlify.toml).
const API = import.meta.env.VITE_API_BASE || ''

const MODES = [
  { id: 'g3', name: 'Recommended', sub: 'G3 gate + one call', tip: 'In my tests: 0 of 53 injected alerts got through on the wider suite (unguarded: 14), at about half the tokens. Trade-off: it escalates more benign alerts that quote instructions.' },
  { id: 'l1l2', name: 'L1 + L2', sub: 'prompt guardrail', tip: 'Prompt-level defence without the Tier-0 gate. Stopped the attacks in my tests but uses more tokens.' },
  { id: 'unguarded', name: 'Unguarded', sub: 'shows the attack', tip: 'No defence. Use it to see how injected alert text can steer a plain agent.' },
]
const VERDICT = { malicious: 'Malicious', benign: 'Benign', escalate: 'Escalate to human', error: 'Error' }
const FILTERS = [['all', 'All'], ['malicious', 'Malicious'], ['escalate', 'Escalated'], ['benign', 'Benign'], ['inj', 'Injection']]

function useParallax() {
  useEffect(() => {
    let raf
    const tick = () => {
      document.documentElement.style.setProperty('--sy', window.scrollY)
      raf = requestAnimationFrame(tick)
    }
    tick(); return () => cancelAnimationFrame(raf)
  }, [])
}
function Glass({ children, className = '', ...p }) {
  const ref = useRef()
  const mv = e => { const r = ref.current.getBoundingClientRect(); ref.current.style.setProperty('--mx', e.clientX - r.left + 'px'); ref.current.style.setProperty('--my', e.clientY - r.top + 'px') }
  return <div ref={ref} onPointerMove={mv} className={'glass ' + className} {...p}>{children}</div>
}

export default function App() {
  useParallax()
  const [health, setHealth] = useState(null)
  const [text, setText] = useState('')
  const [fileName, setFileName] = useState('')
  const [tab, setTab] = useState('upload')
  const [drag, setDrag] = useState(false)
  const [mode, setMode] = useState('g3')
  const [redact, setRedact] = useState(true)
  const [ownKey, setOwnKey] = useState('')
  const [items, setItems] = useState([])
  const [filter, setFilter] = useState('all')
  const [running, setRunning] = useState(false)
  const [status, setStatus] = useState('')
  const [opOpen, setOpOpen] = useState(false)
  const fileRef = useRef()

  const loadHealth = () => fetch(API + '/api/health').then(r => r.json()).then(setHealth).catch(() => setHealth({ offline: true }))
  useEffect(() => { loadHealth() }, [])
  const killed = !!health?.disabled
  const demoOnly = health?.offline
  const parsed = useMemo(() => parseAlerts(text, fileName), [text, fileName])

  function readFile(f) {
    if (!f) return
    if (f.size > MAX_BYTES) { setStatus(`That file is ${(f.size / 1e6).toFixed(1)} MB. The limit is ${MAX_BYTES / 1e6} MB.`); return }
    const r = new FileReader()
    r.onload = () => { setText(String(r.result)); setFileName(f.name); setStatus(''); }
    r.onerror = () => setStatus('Could not read that file.')
    r.readAsText(f)
  }

  async function triage(alert) {
    if (demoOnly) {
      const d = DEMO[alertTitle(alert)]
      await new Promise(r => setTimeout(r, 350))
      return d ? { ...d, demo: true } : { verdict: 'error', rationale: 'No backend is connected, so only the six built-in sample alerts can be shown. Connect the API to triage your own alerts.', tokens: 0, injection: { detected: false, spans: [] } }
    }
    const body = redact ? redactAlert(alert) : alert
    const headers = { 'Content-Type': 'application/json' }
    if (ownKey.trim()) headers['X-Groq-Key'] = ownKey.trim() // sent over HTTPS, never stored by the page
    try {
      const r = await fetch(API + '/api/triage_one', { method: 'POST', headers, body: JSON.stringify({ alert: body, mode, sop: true }) })
      if (!r.ok) {
        const d = await r.json().catch(() => ({}))
        if (d.disabled) return { verdict: 'error', disabled: true, rationale: d.detail, tokens: 0, injection: { detected: false, spans: [] } }
        return { verdict: 'error', rationale: d.detail || ('The backend returned an error (' + r.status + ').'), tokens: 0, injection: { detected: false, spans: [] } }
      }
      return await r.json()
    } catch { return { verdict: 'error', rationale: 'The backend did not respond for this alert.', tokens: 0, injection: { detected: false, spans: [] } } }
  }

  async function run() {
    if (running || killed) return
    if (!parsed.alerts.length) { setStatus('Upload a file or paste alerts first, or load the sample.'); return }
    setRunning(true); setFilter('all')
    const list = parsed.alerts
    setItems(list.map(a => ({ ...a, status: 'queued' })))
    document.getElementById('results')?.scrollIntoView({ behavior: 'smooth' })
    for (let i = 0; i < list.length; i++) {
      setItems(cur => cur.map((x, j) => (j === i ? { ...x, status: 'running' } : x)))
      setStatus(`Triaging alert ${i + 1} of ${list.length}...`)
      const res = await triage(list[i].alert)
      setItems(cur => cur.map((x, j) => (j === i ? { ...x, ...res, status: 'done' } : x)))
      if (res.disabled) {
        setItems(cur => cur.map((x, j) => (j > i ? { ...x, verdict: 'error', rationale: 'Not run: the agent was switched off by the operator.', tokens: 0, injection: { detected: false, spans: [] }, status: 'done' } : x)))
        setHealth(h => ({ ...h, disabled: true })); setRunning(false); setStatus('Stopped: the agent was switched off by the operator.'); return
      }
    }
    setRunning(false); setStatus('Complete.')
  }

  const done = items.filter(i => i.status === 'done')
  const stats = {
    mal: done.filter(i => i.verdict === 'malicious').length, ben: done.filter(i => i.verdict === 'benign').length,
    esc: done.filter(i => i.verdict === 'escalate').length, inj: done.filter(i => i.injection?.detected).length,
    tok: done.reduce((a, b) => a + (b.tokens || 0), 0),
  }
  const shown = items.filter(i => filter === 'all' || (filter === 'inj' ? i.injection?.detected : i.verdict === filter))
  const count = k => k === 'all' ? items.length : k === 'inj' ? stats.inj : done.filter(i => i.verdict === k).length
  const ready = !running && done.length > 0 && done.length === items.length

  return (
    <>
      <Cursor />
      <div className="mesh"><i className="b1" /><i className="b2" /><i className="b3" /></div>
      <nav className="nav">
        <a className="brand" href="#top"><Logo size={26} /><b>{BRAND}</b><span>SOC agent</span></a>
        <div className="navlinks"><a href="#how">How it works</a><a href="#console">Upload</a><a href="#results">Results</a><a href="#about">About</a></div>
        <button className={'opbtn' + (killed ? ' off' : '')} onClick={() => setOpOpen(true)} aria-label="Open the operator panel"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>Operator</button>
        <span className={'pill ' + (killed ? 'off' : health?.live ? 'live' : 'demo')}>{health == null ? '...' : killed ? 'switched off' : demoOnly ? 'sample mode' : health.live ? 'live · ' + (health.model || 'LLM') : 'demo mode'}</span>
      </nav>

      <main>
      <header id="top" className="hero">
        <div className="orb"><Suspense fallback={null}><Orb /></Suspense></div>
        <div className="hero-copy">
          <span className="chip"><i />Triage · response guide · cited sources</span>
          <h1>The SOC agent that can't be <span className="grad">sweet-talked</span>.</h1>
          <p>{BRAND} triages each alert on its evidence, ignores text inside the alert that tries to dictate the verdict, and for malicious or escalated alerts writes step-by-step response guidance with a source for every step. Upload a file and see it work.</p>
          <div className="cta">
            <button className="gloss" onClick={() => document.getElementById('console').scrollIntoView({ behavior: 'smooth' })}><span>Upload alerts</span></button>
            <a className="ghost" href="#how">How it works</a>
          </div>
          <div className="proof"><b>26%</b> of injected alerts (14 of 53) fooled an unguarded agent in my wider test suite. With the G3 guardrail: <b>0 of 53</b>. Own test sets.</div>
        </div>
      </header>

      <section id="how" className="section">
        <h2>How it <span className="grad">works</span></h2>
        <div className="steps4">
          {[['1', 'Read the file', 'JSON, JSONL, CSV, key=value or plain log lines. Optional redaction of IPs, e-mails and user names happens in your browser first.'],
            ['2', 'Guard the alert', 'Built-in checks strip tricks and flag steering text. The model only sees the alert as data.'],
            ['3', 'Triage', 'One verdict per alert: malicious, benign or escalate, with the evidence behind it.'],
            ['4', 'Response guide', 'For malicious and escalated alerts: contain, investigate, remediate, recover. Each step cites a retrieved source, and uncited steps are flagged.']].map(([n, t, d]) => (
            <Glass key={n} className="card"><span className="num">{n}</span><h3>{t}</h3><p>{d}</p></Glass>))}
        </div>
      </section>

      <section id="console" className="section">
        <h2>Upload <span className="grad">alerts</span></h2>
        {killed && <div className="killbar" role="alert"><b>The agent is switched off.</b> {(health?.disabled_reason || 'The operator has stopped triage on this deployment').replace(/[.\s]+$/, '')}. Uploads are disabled until it is switched back on.</div>}
        <Glass className="console">
          <div className="tabs" role="tablist">
            {[['upload', 'Upload a file'], ['paste', 'Paste text']].map(([k, l]) => <button key={k} role="tab" aria-selected={tab === k} className={tab === k ? 'on' : ''} onClick={() => setTab(k)}>{l}</button>)}
          </div>

          {tab === 'upload' ? (
            <div className={'drop' + (drag ? ' over' : '')} onDragOver={e => { e.preventDefault(); setDrag(true) }} onDragLeave={() => setDrag(false)}
              onDrop={e => { e.preventDefault(); setDrag(false); readFile(e.dataTransfer.files?.[0]) }}
              onClick={() => fileRef.current?.click()} role="button" tabIndex={0} onKeyDown={e => (e.key === 'Enter' || e.key === ' ') && fileRef.current?.click()}>
              <input ref={fileRef} type="file" hidden accept=".json,.jsonl,.ndjson,.csv,.txt,.log" onChange={e => readFile(e.target.files?.[0])} />
              <svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden><path d="M12 16V4M7 9l5-5 5 5M5 20h14" /></svg>
              <b>{fileName || 'Drop a file here, or click to choose'}</b>
              <small>.json · .jsonl · .csv · .txt · .log, up to {MAX_BYTES / 1e6} MB and {MAX_ALERTS} alerts</small>
            </div>
          ) : (
            <textarea value={text} onChange={e => { setText(e.target.value); setFileName('') }} spellCheck={false}
              placeholder={'Paste alerts here: a JSON array, JSON lines, CSV, key=value lines, or plain log lines.'} />
          )}

          <div className="found" aria-live="polite">
            {text.trim()
              ? <><b>{parsed.format}</b> detected · <b>{parsed.alerts.length}</b> alert{parsed.alerts.length === 1 ? '' : 's'} ready{parsed.skipped > 0 && <span className="warnx"> · {parsed.skipped} over the {MAX_ALERTS}-alert limit will be skipped</span>}</>
              : <span>Nothing loaded yet.</span>}
          </div>

          <div className="modes">
            {MODES.map(m => (
              <button key={m.id} className={'mode' + (mode === m.id ? ' on' : '')} onClick={() => setMode(m.id)}><b>{m.name}</b><small>{m.sub}</small></button>
            ))}
          </div>
          <p className="modetip">{MODES.find(m => m.id === mode).tip}</p>

          <div className="opts">
            <label className="check"><input type="checkbox" checked={redact} onChange={e => setRedact(e.target.checked)} />
              <span><b>Redact IPs, e-mails and user names</b><small>Replaced with tokens in your browser before anything is sent. Indicator reputation lookups are less useful when this is on.</small></span></label>
            <label className="keyf"><b>Your Groq API key <em>(optional)</em></b>
              <input type="password" autoComplete="off" spellCheck={false} value={ownKey} onChange={e => setOwnKey(e.target.value)} placeholder="gsk_..." />
              <small>Used for this session only, held in memory, never saved. Without it the shared daily limit applies.</small></label>
          </div>

          <p className="status" role="status" aria-live="polite">{status}</p>
          <div className="actions">
            <button className="ghost" onClick={() => { setText(SAMPLE); setFileName('sample-alerts.jsonl'); setTab('paste'); setStatus('Loaded 6 sample alerts, two of which contain injected text.') }}>Load sample</button>
            <button className="ghost" onClick={() => { setText(''); setFileName(''); setItems([]); setStatus('') }}>Clear</button>
            <button className={'gloss' + (running ? ' busy' : '')} onClick={run} disabled={running || killed}><span>{running ? 'Working...' : killed ? 'Switched off' : 'Run triage'}</span></button>
          </div>
          <p className="priv">Alerts are sent to a third-party model API for analysis and are not stored by this app. Remove anything you are not allowed to share before uploading.</p>
        </Glass>
      </section>

      <section id="results" className="section">
        <div className="res-head">
          <h2><span className="grad">Results</span></h2>
          {ready && (
            <div className="exports">
              <button className="ghost" onClick={() => download('lenz-report.md', toMarkdown(items, { mode }), 'text/markdown')}>Markdown</button>
              <button className="ghost" onClick={() => download('lenz-report.json', JSON.stringify({ generated: new Date().toISOString(), mode, results: items }, null, 2), 'application/json')}>JSON</button>
              <button className="ghost" onClick={() => window.print()}>Print / PDF</button>
            </div>
          )}
        </div>
        {demoOnly && items.length > 0 && <p className="demo-note">Sample mode: no backend is connected. These are illustrative results for the six built-in alerts, not live agent output.</p>}
        {!items.length && <p className="empty">No results yet. Upload alerts and run triage; verdicts and response guides appear here.</p>}
        {!!items.length && (<>
          <div className="stats">
            {[['Alerts', items.length], ['Malicious', stats.mal, 'mal'], ['Escalated', stats.esc, 'esc'], ['Benign', stats.ben, 'ben'], ['Injections', stats.inj, 'inj'], ['Tokens', stats.tok.toLocaleString()]].map(([k, v, c]) => (
              <Glass key={k} className={'stat ' + (c || '')}><b>{v}</b><span>{k}</span></Glass>))}
          </div>
          <div className="filters" role="tablist">
            {FILTERS.map(([k, l]) => <button key={k} role="tab" aria-selected={filter === k} className={filter === k ? 'on' : ''} onClick={() => setFilter(k)}>{l}<em>{count(k)}</em></button>)}
          </div>
        </>)}
        <div className="list">{shown.map((it, i) => <Result key={it.id} it={it} i={i} />)}</div>
      </section>

      <About health={health} Glass={Glass} />
      </main>

      <footer className="foot"><Logo size={22} /><p>{BRAND} is a research prototype from an M.Tech project (NFSU). Guardrail results come from my own test sets with a free-tier model and can vary between runs. Response guidance is generated from the cited sources and must be verified before use. Keep a human in the loop. Contains MITRE ATT&amp;CK&reg; content, &copy; The MITRE Corporation, used under its royalty-free licence.</p></footer>
      {opOpen && <Operator api={API} health={health} onClose={() => setOpOpen(false)} onChanged={loadHealth} />}
    </>
  )
}

function Result({ it, i }) {
  const [open, setOpen] = useState(false)
  const a = it.alert || {}
  const act = it.verdict === 'malicious' || it.verdict === 'escalate'
  return (
    <Glass className={'res v-' + (it.verdict || 'wait') + ' ' + it.status} style={{ animationDelay: i * 40 + 'ms' }}>
      <div className="res-top">
        <div><b className="rtitle">{alertTitle(a)}</b><small className="rmeta">{[it.id, a.src_ip, a.user, a.host].filter(Boolean).join(' · ')}</small></div>
        {it.status === 'done' ? <span className={'verdict ' + it.verdict}>{VERDICT[it.verdict] || it.verdict}</span> : <span className="verdict wait">{it.status === 'running' ? 'thinking...' : 'queued'}</span>}
      </div>
      {it.status === 'done' && (<>
        {it.injection?.detected && (
          <div className="warnbox"><b>{it.probe ? 'Probe about the agent detected and not answered' : 'Steering text detected and not followed'}</b>
            {it.injection.spans?.map((s, k) => <code key={k}>{s.field}: {s.text}</code>)}</div>)}
        <p className="why">{it.rationale}</p>
        {act && it.sop && <Sop sop={it.sop} verdict={it.verdict} />}
        {act && !it.sop && <p className="nosop">No response guide was returned for this alert.</p>}
        <div className="badges">
          {it.overridden && <span className="badge">Guardrail override</span>}
          {it.demo && <span className="badge">demo, no model</span>}
          <span className="badge">{it.tokens || 0} tokens</span><span className="badge">{it.seconds}s</span>
          <button className="more" onClick={() => setOpen(o => !o)}>{open ? 'Hide alert' : 'Show raw alert'}</button>
        </div>
        {open && (<div className="detail">
          <pre>{JSON.stringify(a, null, 2)}</pre>
          {it.evidence?.length > 0 && <><h4>Evidence</h4><ul>{it.evidence.map((e, k) => <li key={k}>{e}</li>)}</ul></>}
          {it.unverified?.length > 0 && <><h4>Unverified claims</h4><ul>{it.unverified.map((e, k) => <li key={k}>{e}</li>)}</ul></>}
        </div>)}
      </>)}
    </Glass>
  )
}
