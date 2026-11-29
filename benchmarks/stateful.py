"""Supplemental stateful comparison, added after first benchmark execution.

Independent mutable checklist: same revision, dependency, current-evidence and
cascade decision policy; no event hashes, immutable snapshots or journal.
"""
import json
import tempfile
from pathlib import Path

from zenforge.integrity import IntegrityEngine
from zenforge.engine import GateError

DEPS = {"a": set(), "b": {"a"}, "c": {"a"}, "d": {"b","c"}, "e": set()}
CRITERIA = {"a": {"x","y"}, "b": {"x"}, "c": {"x"}, "d": {"x"}, "e": {"x"}}
# Operation, stage, criterion/result if record, stale?, expected acceptance.
# Includes approved/failed/stale, independent branches and successful reapproval.
SCRIPT = [
    ("approve","a",None,None,False,False),
    ("record","b","x","pass",False,False),
    ("record","a","x","pass",False,True),
    ("record","a","y","fail",False,True),
    ("approve","a",None,None,False,False),
    ("record","a","y","pass",True,False),
    ("record","a","y","pass",False,True),
    ("approve","a",None,None,False,True),
    ("record","e","x","pass",False,True),
    ("approve","e",None,None,False,True),
    ("record","b","x","pass",False,True),
    ("approve","b",None,None,False,True),
    ("record","d","x","pass",False,False),
    ("record","c","x","pass",False,True),
    ("approve","c",None,None,False,True),
    ("record","d","x","pass",False,True),
    ("approve","d",None,None,False,True),
    ("revoke","b",None,None,True,False),
    ("revoke","b",None,None,False,True),
    ("approve","d",None,None,False,False),
    ("approve","b",None,None,False,False),
    ("record","b","x","pass",False,True),
    ("approve","b",None,None,False,True),
    ("approve","d",None,None,False,False),
    ("record","d","x","pass",False,True),
    ("approve","d",None,None,False,True),
    ("reopen","a",None,None,False,True),
    ("approve","a",None,None,False,False),
    ("record","a","x","pass",False,True),
    ("record","a","y","pass",False,True),
    ("approve","a",None,None,False,True),
]


class Checklist:
    def __init__(self):
        self.rev = 0
        self.approved = set()
        self.evidence = {k: {} for k in DEPS}
        self.epochs = dict.fromkeys(DEPS, 0)

    def act(self, op, sid, c, value, rev):
        if rev != self.rev or sid not in DEPS:
            return False
        if op in ("record", "approve"):
            if sid in self.approved or not DEPS[sid].issubset(self.approved):
                return False
            if op == "record":
                if c not in CRITERIA[sid] or value not in ("pass", "fail"):
                    return False
                self.evidence[sid][c] = value
            elif any(self.evidence[sid].get(k) != "pass" for k in CRITERIA[sid]):
                return False
            else:
                self.approved.add(sid)
        else:
            if op == "revoke" and sid not in self.approved:
                return False
            pending = [sid]
            invalidated = set()
            while pending:
                target = pending.pop()
                if target in invalidated:
                    continue
                invalidated.add(target)
                pending.extend(k for k in DEPS if target in DEPS[k])
            for k in invalidated:
                self.approved.discard(k)
                self.evidence[k].clear()
                self.epochs[k] += 1
        self.rev += 1
        return True


def trial():
    baseline = Checklist()
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        f = root / "fixture.txt"
        f.write_text("synthetic fixture")
        eng = IntegrityEngine(root / "state.sqlite3")
        definition = {"stages": [{"id": k, "skill": "intent-discovery",
                                  "criteria": sorted(CRITERIA[k]), "depends": sorted(DEPS[k])}
                                 for k in DEPS]}
        state = eng.start("stateful", "Synthetic decision sequence", definition)
        run = state["run"]
        for i, (op, sid, c, value, stale, expected) in enumerate(SCRIPT):
            rev = state["revision"] - int(stale)
            accepted = True
            try:
                if op == "record":
                    eng.record(run, rev, sid, c, f, "r", value)
                elif op == "approve":
                    eng.approve(run, rev, sid, "owner", True)
                else:
                    getattr(eng, op)(run, rev, sid, "owner", "synthetic change")
            except GateError:
                accepted = False
            other = baseline.act(op, sid, c, value, rev)
            state = eng.status(run)
            match = (state["revision"] == baseline.rev and
                     {k for k,v in state["stages"].items() if v["state"] == "approved"} == baseline.approved and
                     all(v["epoch"] == baseline.epochs[k] and
                         v["criteria"] == {x: baseline.evidence[k].get(x,"missing") for x in CRITERIA[k]}
                         for k,v in state["stages"].items()))
            rows.append({"step": i+1, "op": op, "stage": sid, "stale": stale,
                         "expected": expected, "zenforge": accepted, "checklist": other,
                         "state_match": match})
    return {"cases": len(rows), "valid": sum(r["expected"] for r in rows),
            "invalid": sum(not r["expected"] for r in rows),
            "decision_mismatches": sum(r["expected"] != r["zenforge"] or r["expected"] != r["checklist"] for r in rows),
            "state_mismatches": sum(not r["state_match"] for r in rows), "rows": rows}


if __name__ == "__main__":
    result = trial()
    print(json.dumps(result, indent=2))
    assert result["decision_mismatches"] == result["state_mismatches"] == 0
