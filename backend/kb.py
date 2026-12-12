"""Local knowledge base + BM25 retrieval. No network, no embeddings, no API cost.
Documents: MITRE ATT&CK techniques (data/attack_kb.json) and the project's own response playbooks (data/playbooks.json).
Retrieved text is UNTRUSTED data: callers must treat it that way (see responder.py)."""
import json, math, re, pathlib, collections

DATA = pathlib.Path(__file__).parent / "data"
_STOP = set("a an the and or of to in on at for from with by is are was were be been it its this that as into than then also may can will not no".split())
_TOK = re.compile(r"[a-z0-9][a-z0-9.\-_/]*")

def tokens(text):
    out = []
    for w in _TOK.findall(str(text).lower()):
        w = w.strip(".-_/")
        if not w or w in _STOP: continue
        if len(w) > 4 and w.endswith("ies"): w = w[:-3] + "y"
        elif len(w) > 3 and w.endswith("s") and not w.endswith("ss"): w = w[:-1]
        out.append(w)
        if re.fullmatch(r"[a-z0-9]+[./_-][a-z0-9./_-]+", w):   # also index the parts of file names, paths, dotted names
            out += [p for p in re.split(r"[./_-]+", w) if len(p) > 2 and p not in _STOP]
    return out

class KB:
    def __init__(self, data_dir=DATA):
        self.docs, self.version = [], {}
        for name in ("attack_kb.json", "playbooks.json"):
            f = pathlib.Path(data_dir) / name
            if f.exists():
                j = json.loads(f.read_text(encoding="utf-8"))
                self.version[j["source"]] = j["version"]
                self.docs += j["docs"]
        self.by_id = {d["id"]: d for d in self.docs}
        self._index()

    def _index(self):
        self.tf, self.len, df = [], [], collections.Counter()
        for d in self.docs:
            title = tokens(d["title"] + " " + d["id"])
            toks = title * 3 + tokens(d["text"])          # title/ID boost
            c = collections.Counter(toks)
            self.tf.append(c); self.len.append(len(toks)); df.update(c.keys())
        n = max(1, len(self.docs))
        self.avg = sum(self.len) / n
        self.idf = {t: math.log(1 + (n - f + 0.5) / (f + 0.5)) for t, f in df.items()}

    def search(self, query, k=4, kind=None, k1=1.4, b=0.75):
        q = collections.Counter(tokens(query))
        scored = []
        for i, d in enumerate(self.docs):
            if kind and d["kind"] != kind: continue
            tf, L, s = self.tf[i], self.len[i], 0.0
            for t, qn in q.items():
                f = tf.get(t)
                if f: s += self.idf[t] * f * (k1 + 1) / (f + k1 * (1 - b + b * L / self.avg)) * (1 + math.log(qn))
            if s > 0: scored.append((s, i))
        scored.sort(reverse=True)
        return [dict(self.docs[i], score=round(s, 2)) for s, i in scored[:k]]

    def retrieve(self, query, n_attack=4, n_playbook=2, ratio=0.6):
        """Mixed set: playbooks (what to do) + ATT&CK techniques (what it is). A second playbook is kept only if it scores close to the first.
        Techniques that the top playbook names are included first (curated link), then the best BM25 techniques fill the rest.
        The generic incident-handling playbook is always present as the last fallback."""
        pbs = [d for d in self.search(query, n_playbook + 1, kind="playbook") if d["id"] != "PB-GENERIC"]
        pbs = [d for d in pbs if d["score"] >= ratio * pbs[0]["score"]][:n_playbook] if pbs else []
        named = []
        for i, d in enumerate(pbs):
            for t in d.get("techniques", [])[: (2 if i == 0 else 1)]:
                if t in self.by_id and t not in named: named.append(t)
        atk = [dict(self.by_id[t], score=0.0, via="playbook") for t in named[:n_attack]]
        for d in self.search(query, n_attack + 3, kind="attack"):
            if len(atk) >= n_attack: break
            if d["id"] not in named: atk.append(d)
        out = pbs + atk
        out.append(dict(self.by_id["PB-GENERIC"], score=0.0))
        return out
