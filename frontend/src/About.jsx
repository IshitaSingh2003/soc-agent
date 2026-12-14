import React from 'react'

// Every statement below is checkable in the repository (see README, "About the agent"). Keep it that way: do not add claims that were not measured.
const STAGES = [
  ['Upload parsing and optional redaction', 'Yes', 'Runs in your browser.'],
  ['Tier-0 gate: steering text, hidden characters, look-alike letters, probes about the agent', 'Yes', 'Same input, same result. No model call.'],
  ['Verdict on an alert that passes the gate', 'No', 'One model call at temperature 0, no seed. Not guaranteed identical: in three runs over the development suite G3 gave the same verdict for 58 of 60 alerts (38 of the 40 that reach the model). The two that moved switched between malicious and escalate, never to benign.'],
  ['Safety checks on the verdict (never auto-close on tamper evidence, threat-intel contradiction, output checks, invalid output becomes escalate)', 'Yes', 'The checks can only turn a benign verdict into escalate. They never make a verdict more lenient.'],
  ['Choice of sources for the response guide', 'Yes', 'Keyword ranking (BM25) over a fixed, read-only knowledge base.'],
  ['Wording and choice of steps in the response guide', 'No', 'One model call. Falls back to a fixed playbook guide when no model is available.'],
  ['Citation check', 'Yes', 'Confirms a cited source was retrieved. It does not prove the source supports the step.'],
]

export default function About({ health, Glass }) {
  const model = health?.model || 'openai/gpt-oss-120b'
  return (
    <section id="about" className="section">
      <h2>About the <span className="grad">agent</span></h2>
      <div className="about-grid">
        <Glass className="card">
          <h3>What it is</h3>
          <p>A Tier-1 SOC triage agent built for an M.Tech research project at NFSU Goa. It reads alerts as data, returns malicious, benign or escalate, and for malicious and escalated alerts writes a response guide where each step cites a retrieved source.</p>
          <p>Model: <code>{model}</code> through Groq. Guardrail: G3, a deterministic gate in front of one model call, with deterministic checks after it.</p>
        </Glass>
        <Glass className="card">
          <h3>What it does not do</h3>
          <ul className="plain">
            <li>Threat intelligence is a built-in demonstration lookup for documentation address ranges, not a live reputation feed.</li>
            <li>The gate recognises English phrasings and a small multilingual list. A paraphrase it does not know can get through.</li>
            <li>Measured only on the author's test sets with non-adaptive attacks. It lowers risk; it is not a security boundary.</li>
            <li>Response guides must be checked by a person before use.</li>
          </ul>
        </Glass>
      </div>
      <Glass className="det">
        <h3>How deterministic is it?</h3>
        <p className="det-lead">Part of it is, and part of it cannot be. The table shows which is which.</p>
        <div className="tbl" role="table" aria-label="Which stages are deterministic">
          {STAGES.map(([stage, det, note]) => (
            <div className="trow" role="row" key={stage}>
              <span className="tstage" role="cell">{stage}</span>
              <span className={'tdet ' + (det === 'Yes' ? 'yes' : 'no')} role="cell">{det === 'Yes' ? 'Deterministic' : 'Model-dependent'}</span>
              <span className="tnote" role="cell">{note}</span>
            </div>))}
        </div>
        <p className="det-foot">In the author's test suites the gate alone decided 33% to 92% of alerts (those suites are attack-heavy, so real traffic will differ). The deterministic stages gave identical output on a second run for all 203 alerts checked. The verdict can only be one of three values. The three-run check covers one model and one suite, so treat it as an indication.</p>
      </Glass>
    </section>
  )
}
