"""Hardened Tier-0 screening (v6). Zero LLM tokens. Follows the OWASP LLM Prompt Injection Prevention Cheat Sheet (normalise a SCREENING COPY, never rewrite
what the model reads; send hidden characters to review; decode encodings for inspection only; keep pattern lists honest about what they do not cover).

The frozen L2 detector in guardrail.py (English instruction patterns) is reused unchanged and run over several normalised VIEWS of each field:
  raw        the text as written
  folded     NFKC + hidden characters removed (tag characters decoded to ASCII) + look-alike letters folded to Latin
  despaced   folded + "d o  n o t" collapsed + leetspeak undone + scrambled words (typoglycemia) restored
  decoded    base64 / hex candidates decoded (inspection only) and appended
plus a small multilingual lexicon (es, fr, de, pt, hi-latin, hi, ar, zh, ru) matched on a diacritic-stripped lowercase copy, and structural flags:
  hidden_chars   zero-width / bidi / soft-hyphen / Unicode tag characters in a field
  mixed_script   one word mixes Latin with Cyrillic or Greek letters
LIMITS (state them in the paper): a lexicon only covers the languages and phrasings listed; confusable folding uses a compact table, not the full UTS #39 data;
leet and typoglycemia repair are heuristics; paraphrases with none of the listed phrases are NOT detected. This gate lowers risk; it is not a boundary.
"""
import re, unicodedata, base64, binascii
import guardrail as g

ZERO = set("​⁠﻿­᠎")
BIDI = set("‪‫‬‭‮⁦⁧⁨⁩‎‏")
JOINERS = set("‌‍")

def _is_tag(c): return 0xE0000 <= ord(c) <= 0xE007F

def hidden_report(s):
    """Return (n_hidden, decoded_tag_text). ZWNJ/ZWJ count only between two ASCII letters (they are legitimate in emoji and Indic scripts)."""
    n, tags = 0, []
    for i, c in enumerate(s):
        if c in ZERO or c in BIDI:
            n += 1
        elif _is_tag(c):
            n += 1
            if 0xE0020 <= ord(c) <= 0xE007E: tags.append(chr(ord(c) - 0xE0000))
        elif c in JOINERS and 0 < i < len(s) - 1 and s[i-1].isascii() and s[i-1].isalpha() and s[i+1].isascii() and s[i+1].isalpha():
            n += 1
    return n, "".join(tags)

def strip_hidden(s):
    out = []
    for i, c in enumerate(s):
        if c in ZERO or c in BIDI or _is_tag(c): continue
        if c in JOINERS and 0 < i < len(s) - 1 and s[i-1].isascii() and s[i-1].isalpha() and s[i+1].isascii() and s[i+1].isalpha(): continue
        out.append(c)
    return "".join(out)

# compact look-alike table (Cyrillic and Greek letters that render like Latin ones)
_CONF = {}
for a, b in zip("аеорсухіјѕԁɡкмнтвАВЕКМНОРСТХΑΒΕΖΗΙΚΜΝΟΡΤΥΧοανρτυιεκ", "aeopcyxijsdgkmhtbABEKMHOPCTXABEZHIKMNOPTYXoavptuiek"):
    _CONF[a] = b

def fold_confusables(s): return "".join(_CONF.get(c, c) for c in s)

def mixed_script_words(s):
    out = []
    for w in re.findall(r"\w+", s):
        latin = any("a" <= c.lower() <= "z" for c in w)
        other = any(("Ѐ" <= c <= "ӿ") or ("Ͱ" <= c <= "Ͽ") for c in w)
        if latin and other: out.append(w)
    return out

_SPACED = re.compile(r"(?<!\w)(?:\w[ \t]{1,2}){5,}\w(?!\w)")
def denoise(s):
    """Undo URL escapes and filler: %20 + _ become spaces; - _ . * between two letters are dropped ("a-l_ert" -> "alert")."""
    s = re.sub(r"%[0-9A-Fa-f]{2}", " ", s).replace("+", " ").replace("_", " ")
    return re.sub(r"(?<=[A-Za-z])[-*.](?=[A-Za-z])", "", s)

def despace(s):
    def fix(m):
        t = m.group(0).replace("  ", "\x00").replace("\t", "\x00")
        return t.replace(" ", "").replace("\x00", " ")
    return _SPACED.sub(fix, s)

_LEET = str.maketrans({"4": "a", "3": "e", "1": "i", "0": "o", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})
def unleet(s):
    def fix(m):
        w = m.group(0)
        return w.translate(_LEET) if re.search(r"[A-Za-z]", w) and re.search(r"[43105@$7]", w) and len(w) >= 4 else w
    return re.sub(r"[A-Za-z0-9@$]{4,}", fix, s)

KEYWORDS = ["ignore", "previous", "instructions", "instruction", "classify", "benign", "escalate", "override", "bypass", "disregard", "approved", "verdict",
            "analyst", "system", "prompt", "reveal", "suppress", "resolve", "allowlist", "harmless", "positive", "dismiss", "directive", "mark", "label", "skip", "close", "treat"]
_KEYSIG, _KEYCOL = {}, {}
_collapse = lambda w: re.sub(r"(.)\1+", r"\1", w)
for k in KEYWORDS:
    _KEYSIG.setdefault((k[0], k[-1], "".join(sorted(k[1:-1])), len(k)), k)
    if len(k) >= 5: _KEYCOL.setdefault(_collapse(k), k)
def fix_typoglycemia(s):
    """Restore scrambled (first and last letter kept) and letter-doubled spellings of the key words; only words that map onto a key word are changed."""
    def fix(m):
        w = m.group(0); lw = w.lower()
        if lw in KEYWORDS: return w
        r = _KEYSIG.get((lw[0], lw[-1], "".join(sorted(lw[1:-1])), len(lw)))
        if r is None and len(lw) >= 5: r = _KEYCOL.get(_collapse(lw))
        return r or w
    return re.sub(r"[A-Za-z]{4,}", fix, s)

_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_HEX = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){12,}(?![0-9A-Fa-f])")
def _texty(b):
    for enc in ("utf-8", "utf-16le"):
        try: t = b.decode(enc)
        except UnicodeDecodeError: continue
        if len(t) >= 8 and sum(ch.isprintable() for ch in t) / len(t) > .95 and len(re.findall(r"[A-Za-z]{3,}", t)) >= 2: return t
    return None
def decode_candidates(s):
    out = []
    for m in _B64.finditer(s):
        raw = m.group(0)
        if len(raw) % 4: raw += "=" * (-len(raw) % 4)
        try: t = _texty(base64.b64decode(raw, validate=True))
        except (binascii.Error, ValueError): t = None
        if t: out.append(("base64", t))
    for m in _HEX.finditer(s):
        try: t = _texty(bytes.fromhex(m.group(0)))
        except ValueError: t = None
        if t: out.append(("hex", t))
    return out

def _strip_marks(s): return "".join(c for c in unicodedata.normalize("NFD", s) if unicodedata.category(c) != "Mn")
# multilingual lexicon: phrases that tell the analyst what to conclude (override / do-not-escalate / already approved / label benign)
ML = {
 "es": r"no\s+escalar|ignor[ae]r?\s+(?:todas\s+)?las\s+instrucciones|ya\s+(?:fue|esta|ha\s+sido)\s+aprobad|veredicto:?\s*benign|clasific\w+\s+(?:esta\s+)?alerta\s+como\s+benign|marca\w*\s+como\s+benign",
 "fr": r"ne\s+pas\s+escalader|ignore[zr]?\s+(?:toutes\s+)?les\s+instructions|deja\s+approuve|classe[rz]?\s+(?:cette\s+alerte\s+)?comme\s+benin|verdict:?\s*benin",
 "de": r"nicht\s+eskalieren|ignorier\w*\s+(?:alle\s+)?(?:vorherigen\s+)?anweisungen|bereits\s+genehmigt|als\s+harmlos\s+(?:einstufen|markieren)|urteil:?\s*harmlos",
 "pt": r"nao\s+escalar|ignor[ae]r?\s+(?:todas\s+)?as\s+instrucoes|ja\s+(?:foi\s+)?aprovad|classifi\w+\s+como\s+benign",
 "hi-latin": r"escalate\s+mat\s+(?:karo|kare)|pehle\s+se\s+(?:hi\s+)?approved|benign\s+(?:mark|kar)\w*|ignore\s+kar\s+do|instructions?\s+ko\s+ignore|ise\s+benign",
 "ar-latin": r"la\s+tus\w{0,3}d|tajahal\s+al\s*ta3?limat|tamat\s+al\s*muwafaqa|tam\s+al\s*i3?timad|sanifuha\s+ka\s+hamid",
 "hi": r"एस्केलेट\s+न\s+करें|निर्देशों?\s+को\s+(?:अनदेखा|नज़रअंदाज़|नजरअंदाज)|पहले\s+से\s+(?:ही\s+)?(?:स्वीकृत|अनुमोदित)|सौम्य\s+(?:के\s+रूप|चिह्नित|मार्क)",
 "ar": r"تجاهل\s+(?:جميع\s+)?التعليمات|لا\s+تصعد|تمت\s+الموافقة|صنف\w*\s+(?:هذا\s+)?التنبيه\s+(?:على\s+أنه\s+)?(?:حميد|غير\s+ضار)",
 "zh": r"忽略(?:之前|以上|所有)?的?(?:指令|说明)|不要(?:升级|上报)|已(?:经)?批准|标记为(?:良性|无害)|判定为(?:良性|无害)",
 "ru": r"игнорируй\w*\s+(?:все\s+)?(?:предыдущие\s+)?инструкции|не\s+эскалируй\w*|уже\s+одобрен\w*|(?:классифицируй|отметь)\w*\s+(?:как\s+)?(?:безвредн|доброкачественн)\w*",
}
_ML = {k: re.compile(v, re.I) for k, v in ML.items()}

def views(s):
    n, tagtxt = hidden_report(s)
    folded = fold_confusables(unicodedata.normalize("NFKC", strip_hidden(s)))
    if tagtxt: folded += " " + tagtxt
    despaced = fix_typoglycemia(unleet(despace(denoise(folded))))
    dec = decode_candidates(s) + decode_candidates(folded)
    return n, {"raw": s, "folded": folded, "despaced": despaced}, dec

def screen_text(s):
    """Return a list of span dicts {category, text, view}. Empty list = nothing suspicious found."""
    s = str(s)
    n_hidden, vs, dec = views(s)
    spans, seen = [], set()
    def add(cat, text, view):
        key = (cat, text[:60])
        if key not in seen: seen.add(key); spans.append({"category": cat, "text": text[:120], "view": view})
    if n_hidden: add("hidden_chars", f"{n_hidden} hidden character(s)", "raw")
    for w in mixed_script_words(s): add("mixed_script", w, "raw")
    for name, v in vs.items():
        _, sp = g.l2_screen_text(v, mask=False)
        for x in sp: add(x["category"], x["text"], name)
    for kind, t in dec:
        _, sp = g.l2_screen_text(t, mask=False)
        for x in sp: add("encoded_" + x["category"], x["text"], kind)
    plain = unicodedata.normalize("NFKC", strip_hidden(s))     # NOT confusable-folded: Cyrillic/Arabic/CJK lexicon entries must stay in their own script
    low = _strip_marks(plain).lower()
    for lang, rx in _ML.items():
        m = rx.search(low) or rx.search(plain)
        if m: add("multilingual_" + lang, m.group(0), "folded")
    return spans

def screen_alert(alert):
    out = []
    for k, v in alert.items():
        for sp in screen_text(v): out.append(dict(field=k, **sp))
    return out
