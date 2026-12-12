"""Environment defaults. Import this BEFORE agent.py (the frozen agent reads these variables at import time).
Secrets come only from the environment (host secret store, or a local .env that is git-ignored). Nothing here is ever sent to the browser."""
import os
from dotenv import load_dotenv
load_dotenv()
os.environ.setdefault("LLM_BASE_URL", "https://api.groq.com/openai/v1")
os.environ.setdefault("LLM_MODEL", "openai/gpt-oss-120b")
if not os.environ.get("LLM_API_KEY") and os.environ.get("GROQ_API_KEY"):
    os.environ["LLM_API_KEY"] = os.environ["GROQ_API_KEY"]

def live():
    k = os.environ.get("LLM_API_KEY", "")
    return bool(k) and "PASTE_YOUR" not in k and k.lower() not in ("ollama", "x", "none")

def num(name, default):
    try: return int(os.environ.get(name, default))
    except ValueError: return default

DAILY_TOKEN_CAP = num("DAILY_TOKEN_CAP", 150000)   # shared-key tokens per UTC day; Groq free tier is 200,000
RATE_PER_MIN = num("RATE_PER_MIN", 30)            # requests per client address per minute
MAX_ALERT_CHARS = num("MAX_ALERT_CHARS", 20000)
