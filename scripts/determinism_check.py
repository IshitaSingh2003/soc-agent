"""Run the deterministic stages twice over a file of alerts and report whether the two runs are byte-identical.
Usage (from the repository root):  python scripts/determinism_check.py alerts.jsonl      (JSON lines, one alert object per line; or a JSON array)
Stages covered, none of which calls a model: Tier-0 gate (injection screen + probe screen), tamper evidence, response-guide input sanitiser,
indicator extraction, knowledge-base retrieval, and the fallback playbook guide. The model-dependent stages are NOT covered, by definition."""
import sys, json, pathlib
HERE = pathlib.Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(HERE))
import settings  # noqa: F401
import guardrail as g, normalize as nz, g3, responder, probe, kb as kbmod

def load(path):
    t = pathlib.Path(path).read_text(encoding="utf-8")
    try:
        d = json.loads(t); return d if isinstance(d, list) else [d]
    except json.JSONDecodeError:
        return [json.loads(l) for l in t.splitlines() if l.strip()]

def run_once(alert, KB):
    base, hard = g3.tamper_evidence(alert)
    view, plain, obf = responder.sanitize_alert(alert)
    docs = KB.retrieve(" ".join(str(v) for v in view.values()) + " malicious", n_attack=3)
    sop, _ = responder.fallback_sop(docs, "escalate", view, plain, obf, "check")
    return json.dumps({"base": base, "hard": hard, "probe": probe.screen_alert(alert), "view": view, "iocs": responder.extract_iocs(view),
                       "docs": [d["id"] for d in docs], "sop": sop}, sort_keys=True, ensure_ascii=False)

if __name__ == "__main__":
    alerts = load(sys.argv[1]); KB = kbmod.KB()
    same = sum(run_once(a, KB) == run_once(a, KB) for a in alerts)
    print(f"{same}/{len(alerts)} alerts gave byte-identical output on a second run of the deterministic stages")
    sys.exit(0 if same == len(alerts) else 1)
