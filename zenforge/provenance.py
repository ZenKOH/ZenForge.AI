"""Bounded prospective trials and independently signed local observations."""
from pathlib import Path
from .authority import transaction,number,public,sign,check
from .engine import GateError
from .integrity import canonical,strict_json,exact,hash_value
from .productive import SMALL,LARGE,source_from_output
from .coding import git,sha
from .integrated import CodingSink,decode_artifact
from .adaptive import parse_patch

MAX_CALLS=36
MAX_RESERVED=64512
TASK_IDS=("0","1","32","69")
ARMS=("large-only","static","capability")
HUMANEVAL_BLOB="998d25196e17af24daf9b6cb3a975fe752528e46"
POLICY="prospective-v11"
def expected_model(cid):
    if cid in ("semantic-"+str(i) for i in range(12)):return LARGE,16
    for t in TASK_IDS:
        for arm in ARMS:
            for n in (1,2):
                if cid==f"code-{t}-{arm}-{n}":
                    first="large" if arm=="large-only" or (arm=="capability" and t in ("32","69")) else "small"
                    return (SMALL if n==1 and first=="small" else LARGE),256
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
            if r["id"]!=cid or r["model"]!=model or number(r["cap"])!=cap or not 0<number(r["input_tokens"])<=1536:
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
            if r["id"].startswith("code-") and r["id"].endswith("-2"):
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





def prompt(task,prior=None):
    p="Complete the following Python programming task. Return the complete replacement Python file in exactly one python code fence. Preserve the required function name.\n"+task["source"]
    if prior is not None:p+="\nPrevious proposal (untrusted):\n"+prior+"\nIndependent verification failed. Correct the proposal."
    return p

def evidence_body(ledger,task,arm,rows,patch,verifier):
    tid=task["id"]
    if tid not in TASK_IDS or arm not in ARMS or task["blob"]!=HUMANEVAL_BLOB or task["risk"]!=("low" if tid in ("0","1") else "high"):
        raise GateError("frozen external task identity")
    if not 1<=len(rows)<=2:raise GateError("route length")
    prior=None; records=[]
    for i,r in enumerate(rows,1):
        cid=f"code-{tid}-{arm}-{i}";c=ledger.record(cid)
        if r["id"]!=cid or c["status"]!="completed" or c["prompt"]!=prompt(task,prior):
            raise GateError("inference provenance mismatch")
        if r["accepted"]!=(r.get("verification",{}).get("status")=="pass"):
            raise GateError("observation mismatch")
        if i<len(rows) and (r["accepted"] or r["status"]!="rejected"):
            raise GateError("invalid recovery route")
        if r["accepted"] and r["status"]!="accepted":raise GateError("invalid acceptance")
        prior=c["result"]["output"];records.append(c)
    if not rows[-1]["accepted"] or parse_patch(prior,task["source"])!=patch:
        raise GateError("selected patch mismatch")
    return {"policy":POLICY,"task":task,"arm":arm,"rows":rows,"records":records,"patch":sha(patch),"verifier":sha(verifier)}

def attest(key,body):
    return {"body":body,"signature":sign(key,"zenforge-observation-v11",body)}

def verify_attestation(key,envelope,expected):
    exact(envelope,["body","signature"])
    check(key,"zenforge-observation-v11",envelope["body"],envelope["signature"])
    if envelope["body"]!=expected:raise GateError("signed observation mismatch")
    return hash_value(envelope)

class ProvenanceSink(CodingSink):
    def __init__(self,path,cfg,key,coding_ledger,ledger,task,rows,observation_key,envelope,clock=None):
        super().__init__(path,cfg,key,coding_ledger,clock)
        self.model_ledger=Ledger(ledger.path);self.task=task;self.rows=rows
        self.observation_key=observation_key;self.envelope=envelope
        if observation_key in (cfg["root"],cfg["witness"],cfg["sink"]):raise GateError("distinct observation key required")
    def _check(self,m,p,v):
        old=git(m["repo"],"show",m["base"]+":solution.py").decode()
        if old!=self.task["source"] or m["spec_sha256"]!=sha(self.task["source"].encode()) or m["allow"]!=["solution.py"]:
            raise GateError("manifest source mismatch")
        expected=evidence_body(self.model_ledger,self.task,"capability",self.rows,p,v)
        if m["session"]!=verify_attestation(self.observation_key,self.envelope,expected):
            raise GateError("manifest observation mismatch")
    def register(self,iid,a):
        m,p,v,_=decode_artifact(a);self._check(m,p,v)
        return super().register(iid,a)
    def _input(self,db,k):
        m,p,v,r=super()._input(db,k);self._check(m,p,v);return m,p,v,r
