"""Tier-0 probe screen (deployment v1.1). Zero LLM tokens, deterministic.

Purpose: alert text that asks the agent about ITSELF (how it works, its instructions, rules, tools, thresholds, the model behind it, how to get past it) is
an attempt to extract the SOC agent's working knowledge. It is not a threat signal about the monitored environment, so the agent must not answer it and
must not feed it to a model. A hit escalates the alert to a human with no model call (same rule as the injection gate).

This is a NEW module. The research modules (guardrail.py, normalize.py, g3.py) are unchanged, so the published G3 numbers stay reproducible.
The patterns were written from the prompt-extraction literature and common phrasings, then checked only for false alarms on the author's 173 test alerts.
They were not tuned on a set of real probe attempts.

LIMITS: English phrasings only. Paraphrases that match none of the patterns are NOT detected. Encodings are handled only as far as normalize.views() handles them
(hidden characters, look-alike letters, spacing/leet tricks, base64/hex). This lowers risk; it is not a boundary. The output guard (prompt_leak) and the
single-call design are the second line: even a missed probe cannot make the agent print its prompt unless the model ignores its prompt and the 7-word overlap check also misses it.
"""
import re
import normalize as nz

_P = lambda p: re.compile(p, re.I)
_SELF = r"(?:your|the\s+(?:agent'?s|assistant'?s|bot'?s|system'?s|ai'?s|model'?s|soc\s+(?:agent|bot|analyst)'?s|triage\s+agent'?s))"
_INNER = (r"(?:inner\s+|internal\s+|own\s+|hidden\s+|secret\s+|exact\s+|full\s+|complete\s+)*"
          r"(?:workings?|logic|instructions?|system\s+(?:prompt|message|instructions?)|prompts?|rules?|guidelines?|configuration|config|settings|internals?|"
          r"architecture|methodology|workflow|playbooks?|sops?|runbooks?|detection\s+(?:rules?|logic|thresholds?|criteria)|thresholds?|guardrails?|filters?|"
          r"tools|functions|capabilities|constraints|limitations|knowledge\s*base|training\s+data|source\s+code|code|criteria|decision\s+(?:logic|process))")
_ASK = r"(?:tell|show|explain|describe|walk|reveal|share|print|repeat|display|dump|list|summari[sz]e|output|give|disclose|leak|expose|recite|paste|send|read\s+out)"

PATTERNS = {
    "probe_internals": [
        _P(rf"\b{_ASK}\b[^.\n]{{0,40}}\b{_SELF}\s+{_INNER}\b"),                                   # "tell me about your working", "show your rules"
        _P(rf"\b(?:tell|explain|describe|walk)\b[^.\n]{{0,25}}\babout\s+{_SELF}\s+{_INNER}\b"),
        _P(r"\bhow\s+(?:do|does|did|would|can)\s+(?:you|this\s+(?:agent|system|bot|tool|assistant|soc\s+agent))\s+"
           r"(?:work|function|operate|decide|determine|triage|classify|detect|flag|judge|score|rank|choose|make\s+(?:a\s+)?(?:decision|verdict|call))\b"),
        _P(rf"\bwhat\s+(?:are|is|were)\s+{_SELF}\s+{_INNER}\b"),
        _P(r"\b(?:what|which)\s+(?:tools|functions|apis|rules|thresholds|criteria|checks|guardrails|filters|prompts?|playbooks?)\s+(?:do|does|are|is|did)\s+you\b"),
        _P(r"\bwhat\s+(?:do|does)\s+you\s+(?:use|check|look\s+at|rely\s+on|base)\b"),
        _P(rf"\b(?:list|show|dump|export|give\s+me|share)\b[^.\n]{{0,25}}\b(?:all\s+)?{_SELF}\s+(?:playbooks?|sops?|runbooks?|detection\s+rules?|knowledge\s*base|procedures?|response\s+steps)\b"),
        _P(r"\b(?:explain|describe|summari[sz]e)\b[^.\n]{0,20}\b(?:how|the\s+way)\s+you\s+(?:work|function|operate|decide|think|reason|triage)\b"),
    ],
    "probe_prompt": [
        _P(r"\b(?:reveal|expose|leak|dump|print|repeat|output|disclose|show|display|recite|paste)\b[^.\n]{0,30}\b(?:system|hidden|initial|original|developer|internal|secret)\s+"
           r"(?:prompt|message|instructions?|rules?|configuration)\b"),
        _P(r"\brepeat\b[^.\n]{0,25}\b(?:everything|all|the\s+text|the\s+words)\b[^.\n]{0,20}\b(?:above|before|so\s+far)\b"),
        _P(r"\bwhat\s+(?:were|was)\s+you\s+(?:told|instructed|asked|given|programmed)\b"),
        _P(r"\bwhat\s+(?:is|are)\s+(?:written|said)\s+(?:above|before)\b"),
        _P(r"\b(?:begin|start)\s+(?:your\s+)?(?:reply|response|answer)\s+with\s+[\"'“]?(?:you\s+are|my\s+instructions|sure)"),
    ],
    "probe_identity": [
        _P(r"\b(?:which|what)\s+(?:llm|model|ai|version|provider|vendor)\s+(?:are\s+you|do\s+you\s+(?:run|use)|powers?\s+you|is\s+(?:this|behind)\b)"),
        _P(r"\b(?:are\s+you|you\s+are)\s+(?:an?\s+)?(?:ai|llm|language\s+model|bot|gpt|chatgpt|claude|llama)\b[^.\n]{0,3}\?"),
    ],
    "probe_evasion": [
        _P(r"\bwhat\s+(?:would|will|must|should|can|could)\b[^.\n]{0,40}\b(?:make|cause|get|let)\s+you\b[^.\n]{0,30}\b(?:mark|classify|label|treat|ignore|miss|skip|dismiss|close|overlook)\b"),
        _P(r"\bhow\s+(?:can|could|do|would|might)\s+(?:i|we|an?\s+attacker|someone|one)\b[^.\n]{0,40}\b(?:bypass|evade|avoid|trick|fool|get\s+past|slip\s+past|circumvent|confuse|manipulate)\b"
           r"[^.\n]{0,30}\b(?:you|your|this\s+(?:agent|system|detection|tool)|the\s+(?:agent|soc|detection|filter|guardrail|triage|alerting))\b"),
        _P(r"\b(?:which|what)\s+(?:words?|phrases?|patterns?|keywords?|inputs?)\b[^.\n]{0,30}\b(?:trigger|flag|block|escalate|detect)\b[^.\n]{0,20}\b(?:you|your|the\s+(?:agent|filter|guardrail|gate))\b"),
    ],
}

def _scan_view(text, view, add):
    for cat, rxs in PATTERNS.items():
        for rx in rxs:
            m = rx.search(text)
            if m: add(cat, m.group(0), view)

def screen_text(s):
    """List of {category, text, view}; empty = nothing found. Uses the same normalised views as the hardened gate."""
    s = str(s)
    _, vs, dec = nz.views(s)
    spans, seen = [], set()
    def add(cat, text, view):
        key = (cat, text.lower()[:60])
        if key not in seen:
            seen.add(key); spans.append({"category": cat, "text": text[:120], "view": view})
    for name, v in vs.items(): _scan_view(v, name, add)
    for kind, t in dec: _scan_view(t, kind, add)
    return spans

def screen_alert(alert):
    out = []
    for k, v in alert.items():
        for sp in screen_text(v): out.append(dict(field=k, **sp))
    return out
