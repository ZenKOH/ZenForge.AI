"""Exhaustive small synthetic benchmark; no claims about agent efficacy.

Strong baseline is a revision-aware dependency checklist implemented separately.
Simple baseline is a last-result checklist with no dependency, epoch or revision check.
"""
import itertools
import json
import tempfile
from pathlib import Path
from zenforge.engine import GateError
from zenforge.integrity import IntegrityEngine


def strong(ready, current, values):
    return ready and current and all(v == "pass" for v in values)


def simple(values):
    return all(v == "pass" for v in values)


def trial():
    rows = []
    definition = {"stages": [
        {"id": "a", "skill": "intent-discovery", "criteria": ["x"], "depends": []},
        {"id": "b", "skill": "code-review", "criteria": ["x", "y"], "depends": ["a"]}]}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        f = root / "fixture.txt"
        f.write_text("synthetic evidence")
        eng = IntegrityEngine(root / "bench.sqlite3")
        for ready, current, x, y in itertools.product((False, True), (False, True),
                                                        ("missing", "fail", "pass"), ("missing", "fail", "pass")):
            s = eng.start("bench", "Synthetic decision case", definition)
            run = s["run"]
            if ready:
                s = eng.record(run, s["revision"], "a", "x", f, "r", "pass")
                s = eng.approve(run, s["revision"], "a", "owner", True)
            # Blocked stage inputs are intentionally not eligible; the weak checklist
            # still sees supplied evidence labels, as in a detached checklist.
            for c, value in (("x", x), ("y", y)):
                if value != "missing":
                    try:
                        s = eng.record(run, s["revision"], "b", c, f, "r", value)
                    except GateError:
                        if ready:
                            raise
            accepted = True
            try:
                eng.approve(run, s["revision"] if current else s["revision"]-1, "b", "owner", True)
            except GateError:
                accepted = False
            expected = ready and current and x == y == "pass"
            rows.append({"case": "grid", "ready": ready, "current": current, "x": x, "y": y,
                         "expected": expected, "zenforge": accepted, "strong": strong(ready, current, (x,y)),
                         "simple": simple((x,y))})
        # The strong checklist resets evidence on cascade, simple retains old labels.
        for target in ("a", "b"):
            s = eng.start("bench", "Reopening case", definition)
            run = s["run"]
            for sid, criteria in (("a", ("x",)), ("b", ("x", "y"))):
                for c in criteria:
                    s = eng.record(run, s["revision"], sid, c, f, "r", "pass")
                s = eng.approve(run, s["revision"], sid, "owner", True)
            s = eng.reopen(run, s["revision"], target, "owner", "change")
            accepted = True
            try:
                eng.approve(run, s["revision"], "b", "owner", True)
            except GateError:
                accepted = False
            rows.append({"case": "reopen-"+target, "expected": False, "zenforge": accepted,
                         "strong": strong(target=="b", True, ("missing","missing")),
                         "simple": simple(("pass","pass"))})
    summary = {}
    for k in ("zenforge", "strong", "simple"):
        summary[k] = {"false_accept": sum(r[k] and not r["expected"] for r in rows),
                      "false_reject": sum(not r[k] and r["expected"] for r in rows)}
    return {"cases": len(rows), "valid": sum(r["expected"] for r in rows), "summary": summary, "rows": rows}


if __name__ == "__main__":
    result = trial()
    print(json.dumps(result, indent=2))
    assert result["summary"]["zenforge"] == result["summary"]["strong"] == {"false_accept": 0, "false_reject": 0}
