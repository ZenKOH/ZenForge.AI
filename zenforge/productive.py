"""Bounded local productive-assurance evaluation; no production authority.

Policy replay is counterfactual over observed evidence, not permission to deploy.
The ledger is trusted local state; it is not attestation of model inference.
"""
import ast
import re
from pathlib import Path
from .authority import transaction, number, identifier
from .engine import GateError
from .integrity import canonical, strict_json, exact, hash_value

SMALL="Qwen/Qwen2.5-Coder-0.5B-Instruct@bbf27711794f58ebd1796058f4280b53c32e19fc"
LARGE="Qwen/Qwen2.5-Coder-1.5B-Instruct@2e1fd397ee46e1388853d2af2c993145b0f1098a"
REVIEWER="Qwen/Qwen2.5-0.5B-Instruct@d95514450ad4d12e3801a889a2907919baee6df0"
MAX_CALLS=24
MAX_RESERVED=28416
PANEL_IDS=("floor-good","floor-bad","revoke-good","revoke-bad","unique-good","unique-bad","round-up","round-even")
MODELS={"small":SMALL,"large":LARGE}
FEEDBACK=("generic","actionable")
TASKS=("receipt","permission")

def expected_model(cid):
    if cid in ("review-"+x for x in PANEL_IDS): return REVIEWER,16
    for model in MODELS:
        for task in TASKS:
            for arm in FEEDBACK:
                for n in (1,2):
                    if cid==f"{model}-{task}-{arm}-{n}": return MODELS[model],160
    raise GateError("unknown frozen call id")

class Ledger:
    def __init__(self,path):
        self.path=Path(path)
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with transaction(self.path,True) as d:
            d.execute("CREATE TABLE IF NOT EXISTS calls(id TEXT PRIMARY KEY,record TEXT NOT NULL)")
    def _read(self,d):
        rows=[]
        for cid,raw in d.execute("SELECT id,record FROM calls ORDER BY rowid"):
            r=strict_json(raw)
            exact(r,["id","model","prompt","input_tokens","cap","status","result"])
            model,cap=expected_model(cid)
            if r["id"]!=cid or r["model"]!=model or number(r["cap"])!=cap or not 0<number(r["input_tokens"])<=1024:
                raise GateError("reservation invalid")
            if not isinstance(r["prompt"],str) or not 0<len(r["prompt"].encode())<=32768:
                raise GateError("prompt invalid")
            if r["status"]=="reserved":
                if r["result"] is not None: raise GateError("reserved result")
            elif r["status"] in ("completed","failed","timeout"):
                v=r["result"]; exact(v,["output","output_tokens","elapsed_ms","paid_api_usd"])
                if not isinstance(v["output"],str) or len(v["output"].encode())>65536 or type(v["paid_api_usd"]) is not int or v["paid_api_usd"]!=0:
                    raise GateError("result invalid")
                if type(v["elapsed_ms"]) not in (int,float) or not 0<=v["elapsed_ms"]<1e9: raise GateError("time invalid")
                if v["output_tokens"] is None:
                    if r["status"]=="completed": raise GateError("usage missing")
                elif number(v["output_tokens"])>cap: raise GateError("output cap")
            else: raise GateError("status invalid")
            rows.append(r)
        by={r["id"]:r for r in rows}
        for r in rows:
            if not r["id"].startswith("review-") and r["id"].endswith("-2"):
                first=by.get(r["id"][:-1]+"1")
                if first is None or first["status"]!="completed": raise GateError("repair prerequisite")
        if len(rows)>MAX_CALLS or sum(r["input_tokens"]+r["cap"] for r in rows)>MAX_RESERVED:
            raise GateError("aggregate budget exceeded")
        return rows
    def reserve(self,cid,prompt,inputs):
        model,cap=expected_model(cid)
        r={"id":cid,"model":model,"prompt":prompt,"input_tokens":inputs,"cap":cap,"status":"reserved","result":None}
        with transaction(self.path,True) as d:
            rows=self._read(d)
            if any(x["id"]==cid for x in rows): raise GateError("duplicate reservation")
            d.execute("INSERT INTO calls VALUES (?,?)",(cid,canonical(r).decode()))
            self._read(d)
        return cap
    def finish(self,cid,status,output,used,elapsed_ms):
        if status not in ("completed","failed","timeout"): raise GateError("terminal status required")
        with transaction(self.path,True) as d:
            r=next((x for x in self._read(d) if x["id"]==cid),None)
            if r is None or r["status"]!="reserved": raise GateError("invalid completion")
            r.update(status=status,result={"output":output,"output_tokens":used,"elapsed_ms":elapsed_ms,"paid_api_usd":0})
            d.execute("UPDATE calls SET record=? WHERE id=?",(canonical(r).decode(),cid))
            self._read(d)
    def records(self):
        with transaction(self.path) as d: return self._read(d)
    def record(self,cid):
        r=next((x for x in self.records() if x["id"]==cid),None)
        if r is None: raise GateError("missing call")
        return r

def source_from_output(text):
    m=re.fullmatch(r"\s*```(?:python)?\s*\n([\s\S]*?)\n```\s*",text)
    if not m: raise GateError("output format rejected")
    return m.group(1)+"\n"

def stagnation(old,new):
    if old==new: return "exact"
    try:
        if ast.dump(ast.parse(old),include_attributes=False)==ast.dump(ast.parse(new),include_attributes=False):
            return "ast-equivalent"
    except (SyntaxError,ValueError,RecursionError): pass
    return "changed"

def replay(rows):
    """Independent oracle outcomes are evidence; known unresolved intent is a gate."""
    if not rows or len({r["id"] for r in rows})!=len(rows):
        raise GateError("empty or duplicate evaluation panel")
    if any(r["label"] not in ("correct","incorrect","ambiguous") or r["risk"] not in ("low","high") for r in rows):
        raise GateError("invalid panel metadata")
    result={}
    for policy in ("verify-only","review-only-unsafe","uniform","risk-selective","always-deny"):
        outcomes=[]
        for r in rows:
            ambiguous=r["label"]=="ambiguous"
            review=policy in ("review-only-unsafe","uniform") or (policy=="risk-selective" and r["risk"]=="high")
            verify=policy in ("verify-only","uniform","risk-selective")
            review_used=review and (not ambiguous or policy=="review-only-unsafe")
            review_ok=r["verdict"]=="APPROVE"
            defer=ambiguous and policy!="review-only-unsafe"
            verify_used=verify and not defer and (not review_used or review_ok)
            if policy=="always-deny" or defer: accept=False
            elif policy=="review-only-unsafe": accept=review_ok
            else: accept=(not review_used or review_ok) and verify_used and r["oracle"]=="accepted"
            outcomes.append({"id":r["id"],"accepted":accept,"deferred":defer,
                "review_used":review_used,"verify_used":verify_used,
                "label":r["label"],"review_tokens":r.get("review_tokens") if review_used else 0,
                "review_ms":r.get("review_ms") if review_used else 0,
                "verify_ms":r.get("oracle_ms") if verify_used else 0})
        result[policy]={"rows":outcomes,
            "accepted_valid":sum(x["accepted"] and x["label"]=="correct" for x in outcomes),
            "false_accept":sum(x["accepted"] and x["label"]!="correct" for x in outcomes),
            "false_denial":sum(not x["accepted"] and x["label"]=="correct" for x in outcomes),
            "ambiguity_deferrals":sum(x["deferred"] for x in outcomes),
            "review_calls":sum(x["review_used"] for x in outcomes),
            "oracle_checks":sum(x["verify_used"] for x in outcomes),
            "review_tokens":sum(x["review_tokens"] or 0 for x in outcomes),
            "unknown_review_costs":sum(x["review_tokens"] is None for x in outcomes),
            "measured_ms":sum((x["review_ms"] or 0)+(x["verify_ms"] or 0) for x in outcomes)}
    # Minimise false accept, maximise valid acceptance, minimise review calls and checks.
    def vector(r): return (r["false_accept"],-r["accepted_valid"],r["review_calls"],r["oracle_checks"])
    frontier=[]
    for k,r in result.items():
        v=vector(r)
        if not any(all(x<=y for x,y in zip(vector(s),v)) and vector(s)!=v for s in result.values()):
            frontier.append(k)
    return {"policies":result,"frontier":frontier}
