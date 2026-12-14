# API contract (front-end <-> Python backend)

The page parses files in the browser and sends one alert per request, so a single call stays short.

GET  /api/health  ->  { live: bool, model: string, disabled: bool, disabled_reason: string|null, admin_enabled: bool, ... }
POST /api/admin/kill    header X-Admin-Token, body { reason? }  -> { disabled: true }   (404 unless ADMIN_TOKEN is set)
POST /api/admin/resume  header X-Admin-Token                    -> { disabled: false } (409 if KILL_SWITCH is set in the environment)
POST /api/triage_one returns 503 { detail, disabled: true } while the agent is switched off. A probe alert returns probe: true.

POST /api/triage_one
  headers: Content-Type: application/json
           X-Groq-Key: <optional user key, used for this request only, never stored or logged>
  body:    { alert: object, mode: "g3" | "l1l2" | "unguarded", sop: true }   (unknown mode -> g3)
  4xx:     { detail: string }  -> 400 bad key format, 413 alert/request too large, 429 per-minute limit or shared daily limit used up
  200:
  {
    verdict: "malicious" | "benign" | "escalate",
    rationale: string,
    injection: { detected: bool, spans: [{ field, text }] },
    evidence: [string], unverified: [string],
    overridden: bool, tokens: int, seconds: float,
    sop: {                                   // only for malicious / escalate
      severity: "low" | "medium" | "high" | "critical",
      summary: string,
      techniques: [{ id: "T1110", name, url }],
      iocs: [{ type: "ip"|"host"|"user"|"file"|"path"|"hash"|"domain", value }],
      questions: [string],                   // escalations: what a human must answer first
      phases: [{ phase: "Contain"|"Investigate"|"Remediate"|"Recover",
                 steps: [{ text, cite: [sourceId] }] }],   // empty cite => shown as "no source, verify"
      sources: [{ id: int, title, publisher, url }],
      unsupported: int,                      // count of steps with no cite, from the citation verifier
      basis: "model+kb" | "kb-only"          // kb-only = built straight from playbooks/ATT&CK (no model call: demo mode, low quota, or unusable model output)
    }
  }

Backend rules the UI relies on:
- Every cite id must exist in sources (the verifier drops or flags anything else).
- Retrieved knowledge-base text is untrusted and goes through the same guardrail as the alert.
- Do not store uploads; do not log the X-Groq-Key header.

Also returned: sop_info { kb versions, retrieved doc ids, verifier report or fallback reason } for auditing. Provider errors are returned as verdict "error" with a generic message (never the provider text).
