"""Build data/attack_kb.json from MITRE ATT&CK enterprise STIX 2.1 (https://github.com/mitre-attack/attack-stix-data).
Run once whenever you want a newer ATT&CK:   python build_kb.py path/to/enterprise-attack.json
ATT&CK content (c) The MITRE Corporation, used under MITRE's royalty-free licence (see NOTICE.md)."""
import json, re, sys, pathlib

def clean(t):
    t = re.sub(r"\(Citation:[^)]*\)", "", t or "")
    t = re.sub(r"\[([^\]]+)\]\((?:https?://)[^)]+\)", r"\1", t)       # markdown links -> their text
    t = re.sub(r"<code>|</code>", "", t)
    return re.sub(r"\s+", " ", t).strip()

def cut(t, n):
    if len(t) <= n: return t
    t = t[:n]
    k = max(t.rfind(". "), t.rfind("; "))
    return (t[:k + 1] if k > n * 0.5 else t.rsplit(" ", 1)[0] + "...")

def main(path):
    b = json.load(open(path, encoding="utf-8"))
    objs = b["objects"]
    ver = next((o.get("x_mitre_version") for o in objs if o["type"] == "x-mitre-collection"), "?")
    by_id = {o["id"]: o for o in objs}
    mit = {}
    for o in objs:
        if o["type"] == "relationship" and o.get("relationship_type") == "mitigates" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            c, t = by_id.get(o["source_ref"]), by_id.get(o["target_ref"])
            if c and t and c["type"] == "course-of-action" and not c.get("x_mitre_deprecated") and not c.get("revoked"):
                mit.setdefault(t["id"], []).append((c["external_references"][0]["external_id"], c["name"], clean(o.get("description", ""))))
    docs = []
    for o in objs:
        if o["type"] != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"): continue
        ref = o["external_references"][0]
        if ref.get("source_name") != "mitre-attack": continue
        tid = ref["external_id"]
        tac = ", ".join(k["phase_name"] for k in o.get("kill_chain_phases", []))
        text = f"{o['name']} ({tid}). Tactic: {tac}. " + cut(clean(o.get("description", "")), 900)
        ms = mit.get(o["id"], [])[:5]
        if ms: text += " Mitigations: " + " ".join(f"{mid} {mn}: {cut(md, 220)}" if md else f"{mid} {mn}." for mid, mn, md in ms)
        docs.append({"id": tid, "kind": "attack", "title": f"ATT&CK {tid}: {o['name']}", "publisher": "MITRE ATT&CK", "url": ref["url"].rstrip("/") + "/", "text": text})
    docs.sort(key=lambda d: d["id"])
    out = {"source": "MITRE ATT&CK Enterprise", "version": ver, "count": len(docs), "docs": docs}
    p = pathlib.Path(__file__).parent / "data" / "attack_kb.json"
    p.write_text(json.dumps(out, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"ATT&CK v{ver}: {len(docs)} techniques -> {p} ({p.stat().st_size/1e6:.2f} MB)")

if __name__ == "__main__":
    main(sys.argv[1])
