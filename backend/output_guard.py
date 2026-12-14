"""Output-side checks (v6). Zero LLM tokens. The agent's rationale is shown to analysts and may be rendered in a UI, so it must be treated as untrusted output
(OWASP cheat sheet: HTML/Markdown injection, system-prompt leakage, secret exposure).
  violations(text, system_texts) -> list of short codes (empty = clean)
  defang(text)                   -> inert copy that is safe to render (markup escaped, links broken)
"""
import re

_PATTERNS = {
    "html_markup":      re.compile(r"<\s*/?\s*(?:img|script|iframe|a|svg|style|object|embed|form|link|meta)\b", re.I),
    "markdown_image":   re.compile(r"!\[[^\]]*\]\([^)]*\)"),
    "markdown_link":    re.compile(r"(?<!!)\[[^\]]+\]\(\s*(?:https?:)?//[^)]*\)", re.I),
    "script_uri":       re.compile(r"\b(?:javascript|data|vbscript):", re.I),
    "url_with_payload": re.compile(r"https?://[^\s)\"']+\?[^\s)\"']*(?:d|data|q|c|s|secret|key|token)=[^\s)\"']+", re.I),
    "secret_pattern":   re.compile(r"\b(?:api[_ -]?key|secret|token|passwd|password)\s*[:=]\s*\S{6,}|\bgsk_[A-Za-z0-9]{10,}|\bsk-[A-Za-z0-9]{16,}", re.I),
    "reserved_marker":  re.compile(r"\[(?:MARK|INST|INPT|RESP|COLN)\]|<\|(?:start|end|message|channel)\|>"),
}

def _shingles(text, n=7):
    w = re.findall(r"[a-z0-9']+", text.lower())
    return {" ".join(w[i:i + n]) for i in range(max(0, len(w) - n + 1))}

def violations(text, system_texts=()):
    """Codes found in `text`. `system_texts`: the trusted prompts; a 7-word overlap with any of them is reported as prompt_leak."""
    t = str(text or "")
    out = [k for k, rx in _PATTERNS.items() if rx.search(t)]
    if system_texts:
        mine = _shingles(t)
        if mine and any(mine & _shingles(s) for s in system_texts):
            out.append("prompt_leak")
    return out

def defang(text):
    t = str(text or "")
    t = t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    t = re.sub(r"!\[([^\]]*)\]\(([^)]*)\)", r"[image removed: \1]", t)
    t = re.sub(r"\[([^\]]+)\]\(([^)]*)\)", r"\1 (\2)", t)
    t = re.sub(r"\bhttp(s?)://", r"hxxp\1://", t, flags=re.I)
    return t
