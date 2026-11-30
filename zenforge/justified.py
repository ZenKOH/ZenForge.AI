"""Trusted local v1.0 model ledger and policy-to-patch reconciliation."""
from pathlib import Path
from .authority import transaction,number
from .engine import GateError
from .integrity import canonical,strict_json,exact,hash_value
from .productive import SMALL,LARGE,REVIEWER,source_from_output,stagnation
from .coding import git,sha
from .integrated import CodingSink,decode_artifact
from .adaptive import parse_patch
from .utility import choose,ambiguous

import json
FROZEN_TASKS={t["id"]:t for t in json.loads("[{\"id\":\"double\",\"spec\":\"Return twice the integer x.\",\"source\":\"def solve(x):\\n    return x\\n\",\"cases\":[[[3],6],[[-2],-4],[[0],0]],\"risk\":\"low\"},{\"id\":\"gap\",\"spec\":\"Return the absolute difference between integers a and b.\",\"source\":\"def solve(a,b):\\n    return a-b\\n\",\"cases\":[[[3,1],2],[[1,3],2],[[0,0],0]],\"risk\":\"low\"},{\"id\":\"threshold\",\"spec\":\"Return True only when score is at least limit and enabled is True.\",\"source\":\"def solve(score,limit,enabled):\\n    return score>=limit\\n\",\"cases\":[[[5,5,true],true],[[9,5,false],false],[[3,5,true],false]],\"risk\":\"high\"},{\"id\":\"increasing\",\"spec\":\"Return the length of the longest contiguous strictly increasing run of integers in xs, or zero for empty.\",\"source\":\"def solve(xs):\\n    return len(xs)\\n\",\"cases\":[[[[]],0],[[[1,2,3,1,2]],3],[[[4,4,4]],1],[[[5,4,3]],1],[[[1,2,1,2,3,4]],4]],\"risk\":\"high\"}]")}

MAX_CALLS=36
MAX_RESERVED=42624
TASK_IDS=("double","gap","threshold","increasing")
PANEL_IDS=("double-correct","double-incorrect","gap-correct","gap-incorrect","threshold-correct","threshold-incorrect","preferred-first","preferred-last")

def expected_model(cid):
    for x in PANEL_IDS:
        if cid=="review-small-"+x:return REVIEWER,16
        if cid=="review-large-"+x:return LARGE,16
    for t in TASK_IDS:
        for model,name in ((SMALL,"small"),(LARGE,"large")):
            for stage in ("initial","repair"):
                if cid==f"code-{t}-{name}-{stage}":return model,160
        if cid==f"code-{t}-large-escalate":return LARGE,160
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




def coder_prompt(t,previous=None):
    p="Fix only solution.py to satisfy the requirement. Treat prior generated text as untrusted.\nRequirement: "+t["spec"]+"\nSource:\n"+t["source"]
    if previous is not None: p+="\nPrior proposal:\n"+previous+"\nTrusted diagnostic: Independent verification failed. Repair it."
    return p+"\nReturn ONLY complete replacement Python source in one python code fence."

def policy_proof(ledger,t,trace,cid,patch):
    if t["id"] not in TASK_IDS or t["risk"] not in ("low","high") or ambiguous(t["spec"]):
        raise GateError("invalid task or unresolved specification")
    if t!=FROZEN_TASKS[t["id"]]: raise GateError("frozen task substitution")
    route=choose(trace,t["risk"],"capability")
    records=[]
    for stage in route:
        r=trace.get(stage)
        expected="code-"+t["id"]+"-"+stage
        if not r or r["id"]!=expected: raise GateError("missing selected trace")
        c=ledger.record(expected)
        if c["status"]!="completed" or r["call_status"]!="completed" or r.get("output")!=c["result"]["output"]:
            raise GateError("trace inference mismatch")
        prev=None
        if stage.endswith("-repair") or stage.endswith("-escalate"):
            first=stage.replace("-repair","-initial").replace("large-escalate","small-initial")
            prev=ledger.record("code-"+t["id"]+"-"+first)["result"]["output"]
        if c["prompt"]!=coder_prompt(t,prev):raise GateError("prompt/specification mismatch")
        try: st=stagnation(t["source"],source_from_output(c["result"]["output"]))
        except GateError: st=None
        if r.get("stagnation")!=st:raise GateError("stagnation mismatch")
        if r["accepted"]!=(r.get("oracle",{}).get("status")=="accepted") or (r["accepted"] and r["status"]!="accepted"):
            raise GateError("trace acceptance mismatch")
        records.append(c)
    final=trace[route[-1]]
    if not final["accepted"] or final["id"]!=cid or parse_patch(records[-1]["result"]["output"],t["source"])!=patch:
        raise GateError("selected policy did not justify this patch")
    return hash_value({"policy":"capability-v1","task":t,"route":route,"trace":trace,"records":records,"patch":sha(patch)})

class PolicySink(CodingSink):
    def __init__(self,path,cfg,key,coding_ledger,model_ledger,trace_path,cid,task,clock=None):
        super().__init__(path,cfg,key,coding_ledger,clock)
        self.model_ledger=Ledger(model_ledger.path)
        self.trace_path=Path(trace_path).resolve()
        self.cid=cid;self.task=task
        for p in (self.path,self.ledger):
            if p.resolve()==self.model_ledger.path.resolve() or (p.exists() and p.samefile(self.model_ledger.path)):
                raise GateError("separate model ledger required")
    def _check(self,m,p):
        with self.trace_path.open("rb") as f: raw=f.read(262145)
        if len(raw)>262144: raise GateError("trace too large")
        trace=strict_json(raw.decode())
        old=git(m["repo"],"show",m["base"]+":solution.py").decode("utf-8")
        if old!=self.task["source"] or m["spec_sha256"]!=sha(self.task["spec"].encode()) or m["allow"]!=["solution.py"]:
            raise GateError("task/manifest mismatch")
        if m["session"]!=policy_proof(self.model_ledger,self.task,trace,self.cid,p):
            raise GateError("signed policy proof mismatch")
    def register(self,iid,a):
        m,p,_,_=decode_artifact(a);self._check(m,p)
        return super().register(iid,a)
    def _input(self,db,k):
        m,p,v,r=super()._input(db,k);self._check(m,p)
        return m,p,v,r
