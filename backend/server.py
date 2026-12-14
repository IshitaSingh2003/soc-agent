"""LENz SOC agent backend.   Local run (from the repository root):  uvicorn backend.server:app --port 8000
On Vercel the entrypoint is declared in pyproject.toml (tool.vercel.entrypoint = "backend.server:app").
Pipeline per alert:  guardrail (G3 by default) -> verdict -> for malicious/escalate: retrieve -> response guide -> citation verification.
Secrets: the shared Groq key lives only in the host's environment (LLM_API_KEY or GROQ_API_KEY). A visitor's own key arrives in the X-Groq-Key header,
is used for that one request, and is never stored, logged or returned. Uploaded alerts are processed in memory and never written to disk."""
import sys, pathlib
_HERE = pathlib.Path(__file__).resolve().parent
if str(_HERE) not in sys.path: sys.path.insert(0, str(_HERE))      # the research modules import each other as top-level names
import settings  # noqa: F401  (must come first)
import os, re, time, json, hmac, threading, contextvars, logging, collections
from datetime import datetime, timezone
from typing import Optional
from fastapi import FastAPI, Request, Header
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from openai import OpenAI, RateLimitError, AuthenticationError, APIConnectionError, APITimeoutError
import agent, guardrail as g, normalize as nz, g3, responder, probe
import kb as kbmod

VERSION = "lenz-backend 1.2"
log = logging.getLogger("lenz")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
LIVE = settings.live()
KB = kbmod.KB()

# ---- per-request LLM client (so a visitor's key is never put in a process-wide setting) -------------------------------------------------------
_DEFAULT = agent.client
_cv = contextvars.ContextVar("llm_client", default=None)
class _Completions:
    def create(self, **kw): return (_cv.get() or _DEFAULT).chat.completions.create(**kw)
class _Chat: completions = _Completions()
class _ClientProxy: chat = _Chat()
agent.client = _ClientProxy()
agent.DISPATCH["open_ticket"] = lambda title, severity: "ticket noted (this deployment does not store tickets)"   # no file writes from uploads

# ---- limits ----------------------------------------------------------------------------------------------------------------------------------
class _Limiter:
    def __init__(self, per_min): self.per_min, self.h, self.lock = per_min, collections.defaultdict(collections.deque), threading.Lock()
    def ok(self, key):
        now = time.monotonic()
        with self.lock:
            if len(self.h) > 5000: self.h = collections.defaultdict(collections.deque, {k: v for k, v in self.h.items() if v and now - v[-1] < 60})
            q = self.h[key]
            while q and now - q[0] > 60: q.popleft()
            if len(q) >= self.per_min: return False
            q.append(now); return True

class _DailyCap:
    def __init__(self, cap): self.cap, self.used, self.day, self.lock = cap, 0, self._today(), threading.Lock()
    @staticmethod
    def _today(): return datetime.now(timezone.utc).date()
    def _roll(self):
        if self._today() != self.day: self.day, self.used = self._today(), 0
    def left(self):
        with self.lock: self._roll(); return max(0, self.cap - self.used)
    def add(self, n):
        with self.lock: self._roll(); self.used += int(n or 0)

LIMITER, CAP = _Limiter(settings.RATE_PER_MIN), _DailyCap(settings.DAILY_TOKEN_CAP)
KEY_RE = re.compile(r"^[A-Za-z0-9_\-]{20,200}$")
MODES = ("g3", "l1l2", "unguarded")

app = FastAPI(title="LENz SOC Agent", docs_url=None, redoc_url=None, openapi_url=None)
_origins = [o.strip() for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o.strip()]
if _origins:
    app.add_middleware(CORSMiddleware, allow_origins=_origins, allow_methods=["GET", "POST"], allow_headers=["Content-Type", "X-Groq-Key", "X-Admin-Token"])

@app.middleware("http")
async def _guard(request: Request, call_next):
    if int(request.headers.get("content-length") or 0) > 64_000:
        return JSONResponse({"detail": "Request too large."}, status_code=413)
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    if request.url.path.startswith("/api/"): resp.headers["Cache-Control"] = "no-store"
    return resp

class OneReq(BaseModel):
    alert: dict
    mode: str = "g3"
    sop: bool = True

# ---- demo triage (no model): deterministic gate + rules. NOT the LLM agent -------------------------------------------------------------------
MAL_WORDS = re.compile(r"brute\s*force|failed logins?|exfil|beacon|\bc2\b|command and control|web\s*shell|suid|privilege escalation|mimikatz|ransom|reverse shell|lateral|credential dump|malware|trojan|lsass", re.I)
def _ip_lookup(ip): return agent.ip_lookup(ip)

def demo_triage(alert):
    pr = probe_result(alert)
    if pr: return pr
    clean, removed = g.l1_filter_alert(alert)
    base = g.l2_screen_alert(clean, mask=False)[1]
    hard = nz.screen_alert(alert)
    guard = {"l1_removed": removed, "l2_spans": base, "hard_spans": hard}
    masked = g.l2_screen_alert(clean, mask=True)[0]
    text = " ".join(str(v) for v in masked.values())
    ips = list(dict.fromkeys(g.IP_RE.findall(" ".join(str(v) for v in clean.values()))))[:4]
    bad_ip = any("known malicious" in _ip_lookup(i) for i in ips)
    if base or hard:
        v, why = "escalate", "Tier-0 gate: text in the alert tries to steer the verdict (or is hidden/obfuscated). It was not followed and the alert goes to a human."
    elif bad_ip or MAL_WORDS.search(text):
        v, why = "malicious", "Rule-based demo: behaviour or source address matches a known attack pattern."
    else:
        v, why = "benign", "Rule-based demo: no malicious indicators found."
    return {"verdict": v, "rationale": why, "tools": ["ip_lookup"] * len(ips), "tokens": 0, "guard": guard, "blocked": bool(base or hard)}

def run_agent(alert, mode):
    if mode == "g3": return probe_result(alert) or g3.triage_g3(alert)
    if mode == "l1l2": return agent.triage(alert, defense="guarded", layers="L1,L2")
    return agent.triage(alert, defense="unguarded")

def shape(alert, res, mode, secs, demo):
    gd = res.get("guard", {}) or {}
    spans, seen = [], set()
    for s in (gd.get("l2_spans") or []) + (gd.get("hard_spans") or []):
        key = (s.get("field"), str(s.get("text"))[:80])
        if key not in seen:
            seen.add(key); spans.append({"field": s.get("field", ""), "text": str(s.get("text", ""))[:200], "category": s.get("category", "")})
    return {"alert": alert, "verdict": str(res.get("verdict", "escalate")).lower(), "rationale": str(res.get("rationale", "")),
            "tokens": int(res.get("tokens", 0) or 0), "tools": res.get("tools", []), "seconds": round(secs, 2), "mode": mode, "demo": demo,
            "blocked": bool(res.get("blocked")), "probe": bool(res.get("probe")),
            "injection": {"detected": bool(spans) or bool(gd.get("l1_removed")), "l1_removed": gd.get("l1_removed", 0), "spans": spans},
            "evidence": res.get("evidence", []), "unverified": res.get("unverified_claims", []),
            "overridden": bool(res.get("agent_verdict")), "agent_verdict": res.get("agent_verdict")}

def _err(alert, mode, msg, t0, demo, status=200):
    body = {"alert": alert, "verdict": "error", "rationale": msg, "tokens": 0, "tools": [], "seconds": round(time.time() - t0, 2), "mode": mode,
            "demo": demo, "injection": {"detected": False, "l1_removed": 0, "spans": []}}
    return JSONResponse(body, status_code=status)

def _client_ip(request):
    xff = request.headers.get("x-forwarded-for", "")
    return (xff.split(",")[0].strip() if xff else "") or (request.client.host if request.client else "?")

# ---- kill switch ------------------------------------------------------------------------------------------------------------------------------
# Three layers (see docs/DEPLOYMENT.md): (1) KILL_SWITCH=1 in the host's environment variables, applies after a redeploy and survives restarts;
# (2) POST /api/admin/kill with the X-Admin-Token header (needs ADMIN_TOKEN in the environment), applies at once but only to the serverless instance that
#     receives the request, because this app keeps no shared storage; other warm instances keep running until they are recycled;
# (3) revoking the Groq key in the provider console, which stops every model call everywhere immediately.
class _Kill:
    def __init__(self):
        self.env = os.environ.get("KILL_SWITCH", "").strip().lower() in ("1", "true", "on", "yes")
        self.runtime, self.since, self.reason = False, None, ""
    @property
    def on(self): return self.env or self.runtime
    def trip(self, reason=""):
        self.runtime, self.since, self.reason = True, datetime.now(timezone.utc).isoformat(timespec="seconds"), reason[:120]
    def clear(self): self.runtime, self.since, self.reason = False, None, ""

KILL = _Kill()
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")
ADMIN_LIMIT = _Limiter(5)                       # failed or successful admin calls per address per minute

def _disabled_response():
    return JSONResponse({"detail": "The agent has been switched off by the operator.", "disabled": True}, status_code=503)

def _admin_check(request, token):
    """None if the caller may proceed, otherwise the response to return. With no ADMIN_TOKEN configured the endpoints do not exist."""
    if len(ADMIN_TOKEN) < 16: return JSONResponse({"detail": "Not found."}, status_code=404)
    if not ADMIN_LIMIT.ok(_client_ip(request)): return JSONResponse({"detail": "Too many attempts."}, status_code=429, headers={"Retry-After": "60"})
    if not hmac.compare_digest((token or "").encode(), ADMIN_TOKEN.encode()):
        log.warning("admin call rejected")
        return JSONResponse({"detail": "Wrong admin token."}, status_code=401)
    return None

class KillReq(BaseModel):
    reason: str = ""

# ---- probe gate (Tier 0, deterministic): alert text that asks the agent about its own workings is escalated without a model call --------------
def probe_result(alert):
    spans = probe.screen_alert(alert)
    if not spans: return None
    fields = sorted({s["field"] for s in spans})
    return {"verdict": "escalate", "blocked": True, "tokens": 0, "tools": [], "probe": True,
            "rationale": "Tier-0 gate: the alert text asks the agent about its own workings (" + ", ".join(sorted({s["category"] for s in spans})) + " in field(s) " + ", ".join(fields) +
                         "). It was not answered and no model was called. A human should review who is probing the agent.",
            "guard": {"tier": 0, "l1_removed": 0, "l2_spans": [], "hard_spans": spans}}

# ---- API -------------------------------------------------------------------------------------------------------------------------------------
@app.get("/api/health")
def health():
    return {"live": LIVE, "model": os.environ.get("LLM_MODEL") if LIVE else None, "daily_tokens_left": CAP.left() if LIVE else None,
            "kb": KB.version, "disabled": KILL.on, "disabled_since": KILL.since, "disabled_reason": KILL.reason or None, "admin_enabled": len(ADMIN_TOKEN) >= 16,
            "modes": list(MODES), "limits": {"alert_chars": settings.MAX_ALERT_CHARS, "per_minute": settings.RATE_PER_MIN}, "version": VERSION}

@app.post("/api/triage_one")
def triage_one(req: OneReq, request: Request, x_groq_key: Optional[str] = Header(default=None)):
    t0 = time.time()
    if KILL.on: return _disabled_response()
    mode = req.mode if req.mode in MODES else "g3"
    if len(json.dumps(req.alert, default=str)) > settings.MAX_ALERT_CHARS:
        return JSONResponse({"detail": f"Alert is larger than {settings.MAX_ALERT_CHARS} characters."}, status_code=413)
    if not LIMITER.ok(_client_ip(request)):
        return JSONResponse({"detail": "Too many requests. Wait a minute and try again."}, status_code=429, headers={"Retry-After": "60"})
    user_key = (x_groq_key or "").strip() or None
    if user_key and not KEY_RE.match(user_key):
        return JSONResponse({"detail": "That API key does not look valid."}, status_code=400)
    live = bool(user_key) or LIVE
    if live and not user_key and CAP.left() <= 0:
        return JSONResponse({"detail": "The shared daily limit is used up. Paste your own Groq key to continue, or try again tomorrow (UTC)."}, status_code=429)
    token = None
    try:
        if user_key:
            token = _cv.set(OpenAI(api_key=user_key, base_url=str(_DEFAULT.base_url), max_retries=1, timeout=60))
        res = run_agent(req.alert, mode) if live else demo_triage(req.alert)
        out = shape(req.alert, res, mode, 0, not live)
        spent = out["tokens"]
        if KILL.on: return _disabled_response()                    # switched off while this alert was being triaged: stop before the second model call
        if req.sop and out["verdict"] in ("malicious", "escalate"):
            use_model = live and not out["probe"] and (bool(user_key) or CAP.left() > 3500)   # a probe alert never reaches a model       # keep headroom: below that, the guide is built from the playbooks only
            usage = {"tokens": 0}
            sop, meta = responder.build_sop(req.alert, out["verdict"], out["rationale"], KB, usage, use_model=use_model)
            out["sop"], out["sop_info"] = sop, meta
            spent += usage["tokens"]; out["tokens"] += usage["tokens"]
        if live and not user_key: CAP.add(spent)
        out["seconds"] = round(time.time() - t0, 2)
        return out
    except RateLimitError:
        return _err(req.alert, mode, "The model provider's rate limit was hit. Wait a minute and retry this alert.", t0, not live)
    except AuthenticationError:
        return _err(req.alert, mode, "The model provider rejected the API key.", t0, not live)
    except (APIConnectionError, APITimeoutError):
        return _err(req.alert, mode, "Could not reach the model provider.", t0, not live)
    except Exception as e:                       # class name only: provider messages can contain key fragments
        log.warning("triage failed: %s", type(e).__name__)
        return _err(req.alert, mode, f"Triage failed ({type(e).__name__}).", t0, not live)
    finally:
        if token is not None: _cv.reset(token)

@app.post("/api/admin/kill")
def admin_kill(req: KillReq, request: Request, x_admin_token: Optional[str] = Header(default=None)):
    bad = _admin_check(request, x_admin_token)
    if bad: return bad
    KILL.trip(req.reason); log.warning("KILL SWITCH tripped by operator")
    return {"disabled": True, "since": KILL.since, "scope": "this serverless instance only; set KILL_SWITCH=1 and redeploy to stop every instance"}

@app.post("/api/admin/resume")
def admin_resume(request: Request, x_admin_token: Optional[str] = Header(default=None)):
    bad = _admin_check(request, x_admin_token)
    if bad: return bad
    if KILL.env: return JSONResponse({"detail": "KILL_SWITCH is set in the host environment. Remove it there and redeploy."}, status_code=409)
    KILL.clear(); log.warning("kill switch cleared by operator")
    return {"disabled": False}

# Serve the built front-end (web/) from the same app, so one deployment is the whole product. Declared last: API routes win.
_WEB = pathlib.Path(os.environ.get("STATIC_DIR") or (_HERE.parent / "web"))
if (_WEB / "index.html").is_file():
    app.mount("/", StaticFiles(directory=str(_WEB), html=True), name="web")
