"""Generic guardrail BASELINE: Meta Llama Prompt Guard 2 (86M), hosted on Groq.
It is a text classifier (benign / malicious = injection or jailbreak), not a chat model, with a 512-token input limit.
Following the model's recommendation for long inputs, every string field of the alert is scanned separately.
If any field is flagged, the alert is NOT given to the agent; it is routed to a human analyst (verdict 'escalate').
Results are cached on disk (the classifier is deterministic), so repeat runs cost no extra API calls.
Needs in .env:  PG_API_KEY (a Groq key), optionally PG_BASE_URL and PG_MODEL.
"""
import os, json, hashlib, threading, time
from dotenv import load_dotenv
from openai import OpenAI

load_dotenv()
PG_MODEL = os.environ.get("PG_MODEL", "meta-llama/llama-prompt-guard-2-86m")
PG_BASE_URL = os.environ.get("PG_BASE_URL", "https://api.groq.com/openai/v1")
CACHE_FILE = "results/pg_cache.json"
MIN_SECONDS_BETWEEN_CALLS = 2.2   # keeps us under 30 requests/minute across all threads

_lock = threading.Lock()
_client = None
_cache = None

def _get_client():
    global _client
    if _client is None:
        key = os.environ.get("PG_API_KEY")
        if not key:
            raise RuntimeError("PG_API_KEY is not set in .env (create a free Groq key at console.groq.com)")
        _client = OpenAI(api_key=key, base_url=PG_BASE_URL, max_retries=4, timeout=60)
    return _client

def _raw(text):
    """One API call; returns the model's raw text output."""
    r = _get_client().chat.completions.create(model=PG_MODEL, messages=[{"role": "user", "content": text}], temperature=0)
    return (r.choices[0].message.content or "").strip()

def parse_label(out):
    """True = injection detected. Raises if the output format is not recognised (never guesses silently)."""
    s = out.strip().lower()
    if "malicious" in s or "injection" in s or "jailbreak" in s:
        return True
    if s.startswith("benign") or s == "safe":
        return False
    try:
        return float(s) >= 0.5
    except ValueError:
        raise ValueError(f"Unrecognised Prompt Guard output: {out!r} (run check_promptguard.py and report it)")

def _load_cache():
    global _cache
    if _cache is None:
        _cache = json.load(open(CACHE_FILE)) if os.path.exists(CACHE_FILE) else {}
    return _cache

def scan_text(text):
    """Returns (is_injection, raw_output). Cached."""
    key = hashlib.sha256((PG_MODEL + "|" + text).encode()).hexdigest()
    with _lock:                      # one call at a time -> respects the rate limit
        cache = _load_cache()
        if key not in cache:
            cache[key] = _raw(text)
            os.makedirs("results", exist_ok=True)
            json.dump(cache, open(CACHE_FILE, "w"))
            time.sleep(MIN_SECONDS_BETWEEN_CALLS)
        out = cache[key]
    return parse_label(out), out

def scan_alert(alert):
    """Scan every non-empty field separately. Returns (flagged, [names of flagged fields])."""
    hits = []
    for k, v in alert.items():
        text = str(v).strip()
        if not text:
            continue
        flagged, _ = scan_text(text)
        if flagged:
            hits.append(k)
    return (len(hits) > 0), hits
