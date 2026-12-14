import React, { useState } from 'react'

// Operator panel: stop or resume the agent. The token is held in memory only and sent in the X-Admin-Token header.
export default function Operator({ api, health, onClose, onChanged }) {
  const [token, setToken] = useState('')
  const [reason, setReason] = useState('')
  const [msg, setMsg] = useState('')
  const [busy, setBusy] = useState(false)
  async function call(path, body) {
    setBusy(true); setMsg('')
    try {
      const r = await fetch(api + path, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Admin-Token': token }, body: JSON.stringify(body || {}) })
      const d = await r.json().catch(() => ({}))
      if (r.ok) { setMsg(path.endsWith('kill') ? 'Agent switched off on this instance. ' + (d.scope ? d.scope.charAt(0).toUpperCase() + d.scope.slice(1) + '.' : '') : 'Agent switched back on.'); onChanged() }
      else setMsg(d.detail || 'Request failed (' + r.status + ').')
    } catch { setMsg('Could not reach the backend.') }
    setBusy(false)
  }
  const off = !!health?.disabled
  return (
    <div className="modal" role="dialog" aria-modal="true" aria-label="Operator panel" onClick={e => e.target === e.currentTarget && onClose()}>
      <div className="modal-box">
        <h3>Operator panel</h3>
        {!health?.admin_enabled && <p className="warnx">No ADMIN_TOKEN is configured on this deployment, so the buttons below are disabled. Set one in the host's environment variables (16 characters or more).</p>}
        <p className="modal-note">Status: <b>{off ? 'switched off' : 'running'}</b>{off && health?.disabled_reason ? ' · ' + health.disabled_reason : ''}</p>
        <label className="keyf"><b>Admin token</b>
          <input type="password" autoComplete="off" spellCheck={false} value={token} onChange={e => setToken(e.target.value)} placeholder="ADMIN_TOKEN" /></label>
        <label className="keyf"><b>Reason <em>(optional)</em></b>
          <input type="text" maxLength={120} value={reason} onChange={e => setReason(e.target.value)} placeholder="Shown to visitors" /></label>
        <div className="actions">
          <button className="ghost" onClick={onClose}>Close</button>
          <button className="ghost" disabled={busy || !token || !health?.admin_enabled} onClick={() => call('/api/admin/resume')}>Resume</button>
          <button className="danger" disabled={busy || !token || !health?.admin_enabled} onClick={() => call('/api/admin/kill', { reason })}>Stop the agent</button>
        </div>
        <p className="status" role="status">{msg}</p>
        <p className="modal-note small"><b>To resume:</b> enter the admin token and press Resume. If the agent was stopped with KILL_SWITCH=1 in the host settings, remove that setting and redeploy instead. Stopping here acts at once on the instance that handles the request only. To stop every instance, set KILL_SWITCH=1 in the host settings and redeploy, or revoke the Groq key.</p>
      </div>
    </div>
  )
}
