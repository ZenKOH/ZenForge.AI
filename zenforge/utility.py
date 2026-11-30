"""v0.9 empirical utility and capability routing. Trusted local custody only."""
import re
from pathlib import Path
from .authority import transaction,number
from .engine import GateError
from .integrity import canonical,strict_json,exact,hash_value
from .productive import SMALL,LARGE,REVIEWER,source_from_output,stagnation
from .coding import git,sha
from .integrated import CodingSink,decode_artifact
from .adaptive import parse_patch

MAX_CALLS=33
MAX_RESERVED=39072
IDS=("clip-correct","clip-incorrect","even-correct","even-incorrect","tie-a","tie-b",
     "last-correct","last-incorrect","access-correct","access-incorrect","count-correct","count-incorrect",
     "cap-correct","cap-incorrect","dups-a","dups-b","middle-a","middle-b")
TASK_IDS=("last","access","count")

def expected_model(cid):
    if cid in ("review-"+x for x in IDS): return REVIEWER,16
    for t in TASK_IDS:
        for model,name in ((SMALL,"small"),(LARGE,"large")):
            for stage in ("initial","repair"):
                if cid==f"code-{t}-{name}-{stage}": return model,160
        if cid==f"code-{t}-large-escalate": return LARGE,160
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
            if r["id"].startswith("code-") and r["id"].endswith(("-repair","-escalate")):
                first=by.get(r["id"].replace("-repair","-initial").replace("-large-escalate","-small-initial"))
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



def ambiguous(spec):
    """Frozen lexical heuristic, independent of labels; not general semantic detection."""
    s=spec.lower()
    return bool(re.search(r"\b(unspecified|not specified|unclear|ambiguous|either)\b",s)
        or ("middle element" in s and not re.search(r"\b(odd|lower|upper|even)\b",s)))

def calibrate(rows):
    if len(rows)>6 or any(r["label"] not in ("correct","incorrect","ambiguous") for r in rows):
        raise GateError("invalid calibration panel")
    known=[r for r in rows if r["label"]!="ambiguous"]
    if len(known)!=4: raise GateError("four unambiguous calibration rows required")
    good=[r for r in known if r["label"]=="correct"]
    bad=[r for r in known if r["label"]=="incorrect"]
    eligible=len(good)==len(bad)==2 and all(r["verdict"]=="APPROVE" for r in good) and all(r["verdict"] in ("REJECT","CLARIFY") for r in bad)
    subset=[r for r in known if r["probe"]=="accepted"]
    false_deny=sum(r["label"]=="correct" and r["verdict"]!="APPROVE" for r in subset)
    useful_deny=sum(r["label"]=="incorrect" and r["verdict"]!="APPROVE" for r in subset)
    # Four joint cells with symmetric Dirichlet(1) smoothing.
    p_bad=(useful_deny+1)/(len(subset)+4)
    p_good=(false_deny+1)/(len(subset)+4)
    gain=p_bad-10*p_good-0.25
    return {"eligible":eligible,"probe_pass_n":len(subset),"useful_denials":useful_deny,
            "false_denials":false_deny,"p_bad_deny":p_bad,"p_good_deny":p_good,
            "gain":gain,"review_veto":eligible and gain>0}

def replay(rows,cal):
    if not rows or len({r["id"] for r in rows})!=len(rows): raise GateError("empty or duplicate panel")
    result={}
    for policy in ("verify-only","probe-then-verify","static-review-veto","utility"):
        outcomes=[]
        for r in rows:
            defer=ambiguous(r["spec"])
            probe=not defer and policy in ("probe-then-verify","utility")
            probe_fail=probe and r["probe"]=="rejected" and (r.get("probe_result",{}).get("verification") or {}).get("status")=="fail"
            review=not defer and not probe_fail and (policy=="static-review-veto" or
                       (policy=="utility" and cal["review_veto"] and r["probe"]=="accepted"))
            deny=review and r["verdict"]!="APPROVE"
            full=not defer and not probe_fail and not deny
            accept=full and r["oracle"]=="accepted"
            outcomes.append({"id":r["id"],"accepted":accept,"deferred":defer,"label":r["label"],
                "probe_used":probe,"review_used":review,"full_used":full,
                "tokens":r["review_tokens"] if review else 0,
                "ms":(r["probe_ms"] if probe else 0)+(r["oracle_ms"] if full else 0)+(r["review_ms"] or 0 if review else 0)})
        result[policy]={"rows":outcomes,"accepted_valid":sum(x["accepted"] and x["label"]=="correct" for x in outcomes),
            "false_accept":sum(x["accepted"] and x["label"]!="correct" for x in outcomes),
            "false_denial":sum(not x["accepted"] and x["label"]=="correct" for x in outcomes),
            "ambiguity_deferred":sum(x["deferred"] and x["label"]=="ambiguous" for x in outcomes),
            "probe_checks":sum(x["probe_used"] for x in outcomes),"full_checks":sum(x["full_used"] for x in outcomes),
            "review_calls":sum(x["review_used"] for x in outcomes),"known_tokens":sum(x["tokens"] or 0 for x in outcomes),
            "unknown_review_usage":sum(x["tokens"] is None for x in outcomes),"measured_ms":sum(x["ms"] for x in outcomes)}
    return result

def choose(trace,risk,policy):
    """Select actual measured calls only; never invent a missing alternative."""
    if risk not in ("low","high") or policy not in ("conventional","large-only","static-escalation","capability"):
        raise GateError("unknown routing policy or risk")
    first="large-initial" if policy=="large-only" or (policy=="capability" and risk=="high") else "small-initial"
    a=trace.get(first)
    if a is None: return [first]
    selected=[first]
    if a["accepted"] or a["call_status"]!="completed" or a["status"]=="blocked": return selected
    if first=="large-initial": second="large-repair"
    elif policy=="static-escalation" or (policy=="capability" and a.get("stagnation") in ("exact","ast-equivalent")):
        second="large-escalate"
    else: second="small-repair"
    return selected+[second]

def proof(ledger,cid,task,spec,old,patch):
    if task not in TASK_IDS or not cid.startswith("code-"+task+"-") or ambiguous(spec):
        raise GateError("invalid task or unresolved specification")
    frozen={"last":("Return last element of xs, or -1 when empty.","def solve(xs):\n    return xs[0]\n"),
            "access":("Return True only if active and not suspended.","def solve(active,suspended):\n    return active\n"),
            "count":("Count strictly positive integers in xs.","def solve(xs):\n    return len(xs)\n")}
    if (spec,old)!=frozen[task]: raise GateError("frozen task mismatch")
    c=ledger.record(cid)
    if c["status"]!="completed" or parse_patch(c["result"]["output"],old)!=patch:
        raise GateError("recorded generation does not match patch")
    return hash_value({"task":task,"spec":spec,"call":c,"patch":sha(patch)})

class SelectiveSink(CodingSink):
    def __init__(self,path,cfg,key,coding_ledger,model_ledger,cid,task,spec,clock=None):
        super().__init__(path,cfg,key,coding_ledger,clock)
        self.model_ledger=Ledger(model_ledger.path)
        self.cid=cid; self.task=task; self.spec=spec
        for p in (self.path,self.ledger):
            if p.resolve()==self.model_ledger.path.resolve() or (p.exists() and p.samefile(self.model_ledger.path)):
                raise GateError("separate model ledger required")
    def _check(self,m,p):
        old=git(m["repo"],"show",m["base"]+":solution.py").decode("utf-8")
        if m["spec_sha256"]!=sha(self.spec.encode()) or m["allow"]!=["solution.py"] or m["session"]!=proof(self.model_ledger,self.cid,self.task,self.spec,old,p):
            raise GateError("signed selective proof mismatch")
    def register(self,iid,a):
        m,p,_,_=decode_artifact(a); self._check(m,p)
        return super().register(iid,a)
    def _input(self,db,k):
        m,p,v,r=super()._input(db,k); self._check(m,p)
        return m,p,v,r
