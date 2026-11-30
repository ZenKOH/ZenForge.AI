"""v0.7 bounded multi-step evidence reconciliation, trusted local runtime.

Review is additional evidence, never a substitute for executable verification.
No paid API, remote mutation, or independent attestation of actual inference.
"""
import re
import time
from pathlib import Path
from .authority import transaction, number, identifier
from .engine import GateError
from .integrity import canonical, hash_value, strict_json, exact
from .coding import git, sha
from .integrated import CodingSink, decode_artifact

CODER="Qwen/Qwen2.5-Coder-0.5B-Instruct@bbf27711794f58ebd1796058f4280b53c32e19fc"
REVIEWER="Qwen/Qwen2.5-0.5B-Instruct@d95514450ad4d12e3801a889a2907919baee6df0"
RISKS={"receipt":"low","permission":"high","extract":"high"}
ARMS=("conventional","uniform","adaptive")
MAX_CALLS=30
MAX_RESERVED=35520


def needs_review(task,arm):
    if task not in RISKS or arm not in ARMS:
        raise GateError("unknown frozen task or arm")
    return arm=="uniform" or (arm=="adaptive" and RISKS[task]=="high")


def call_id(task,arm,attempt,role):
    needs_review(task,arm)
    if type(attempt) is not int or attempt not in (1,2) or role not in ("coder","reviewer"):
        raise GateError("invalid attempt or role")
    if role=="reviewer" and not needs_review(task,arm):
        raise GateError("review not in frozen policy")
    return f"{task}-{arm}-{attempt}-{role}"


def parse_patch(text,old):
    import difflib
    m=re.fullmatch(r"\s*```(?:python)?\s*\n([\s\S]*?)\n```\s*",text)
    if not m: raise GateError("output format rejected")
    new=m.group(1)+"\n"
    p="".join(difflib.unified_diff(old.splitlines(True),new.splitlines(True),
                                 fromfile="a/solution.py",tofile="b/solution.py")).encode()
    if not p: raise GateError("no change")
    return p


class Session:
    def __init__(self,path,session="frozen-v7"):
        self.path=Path(path).resolve(); self.session=identifier(session)
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with transaction(self.path,True) as d:
            d.execute("CREATE TABLE IF NOT EXISTS v7_calls(session TEXT,id TEXT,record TEXT NOT NULL,PRIMARY KEY(session,id))")
            d.execute("CREATE TABLE IF NOT EXISTS v7_outcomes(session TEXT,id TEXT,record TEXT NOT NULL,PRIMARY KEY(session,id))")

    def _records(self,d):
        rows=d.execute("SELECT id,record FROM v7_calls WHERE session=? ORDER BY rowid",(self.session,)).fetchall()
        records=[]
        for cid,raw in rows:
            r=strict_json(raw)
            exact(r,["id","task","arm","attempt","role","model","prompt","input_tokens","cap","patch","status","result"])
            if r["id"]!=cid or cid!=call_id(r["task"],r["arm"],r["attempt"],r["role"]):
                raise GateError("call identity mismatch")
            model,limit=(CODER,160) if r["role"]=="coder" else (REVIEWER,16)
            if r["model"]!=model or not 0<number(r["input_tokens"])<=1024 or number(r["cap"])!=limit:
                raise GateError("reservation invalid")
            if not isinstance(r["prompt"],str) or not 0<len(r["prompt"].encode())<=32768:
                raise GateError("invalid prompt")
            if r["role"]=="coder" and r["patch"] is not None:
                raise GateError("unexpected coder patch binding")
            if r["role"]=="reviewer" and (not isinstance(r["patch"],str) or not re.fullmatch(r"[0-9a-f]{64}",r["patch"])):
                raise GateError("review patch binding missing")
            if r["status"]=="reserved":
                if r["result"] is not None: raise GateError("reserved result")
            elif r["status"] in ("completed","failed","timeout"):
                v=r["result"]; exact(v,["output","output_tokens","elapsed_ms","paid_api_usd"])
                if not isinstance(v["output"],str) or len(v["output"].encode())>65536 or type(v["paid_api_usd"]) is not int or v["paid_api_usd"]!=0:
                    raise GateError("invalid model result")
                if type(v["elapsed_ms"]) not in (int,float) or not 0<=v["elapsed_ms"]<1e9:
                    raise GateError("invalid model time")
                if v["output_tokens"] is None:
                    if r["status"]=="completed": raise GateError("completed usage missing")
                elif number(v["output_tokens"])>r["cap"]: raise GateError("output cap exceeded")
            else: raise GateError("invalid call status")
            records.append(r)
        by_id={r["id"]:r for r in records}
        for r in records:
            if r["attempt"]==2:
                first=by_id.get(call_id(r["task"],r["arm"],1,"coder"))
                if first is None or first["status"]!="completed":
                    raise GateError("repair without completed first inference")
            if r["role"]=="reviewer":
                coder=by_id.get(call_id(r["task"],r["arm"],r["attempt"],"coder"))
                if coder is None or coder["status"]!="completed":
                    raise GateError("review without completed coder")
        if len(records)>MAX_CALLS or sum(r["input_tokens"]+r["cap"] for r in records)>MAX_RESERVED:
            raise GateError("session aggregate exceeded")
        return records

    def records(self):
        with transaction(self.path) as d: return self._records(d)

    def reserve(self,task,arm,attempt,role,prompt,inputs,patch=None):
        cid=call_id(task,arm,attempt,role)
        model,cap=(CODER,160) if role=="coder" else (REVIEWER,16)
        r={"id":cid,"task":task,"arm":arm,"attempt":attempt,"role":role,"model":model,
           "prompt":prompt,"input_tokens":inputs,"cap":cap,"patch":patch,"status":"reserved","result":None}
        with transaction(self.path,True) as d:
            rows=self._records(d)
            if any(x["id"]==cid for x in rows): raise GateError("reservation already exists; no retry")
            if attempt==2 and not any(x["id"]==call_id(task,arm,1,"coder") and x["status"]=="completed" for x in rows):
                raise GateError("repair requires completed first call")
            if role=="reviewer" and not any(x["id"]==call_id(task,arm,attempt,"coder") and x["status"]=="completed" for x in rows):
                raise GateError("review requires completed coder")
            d.execute("INSERT INTO v7_calls VALUES (?,?,?)",(self.session,cid,canonical(r).decode()))
            self._records(d)
        return cid

    def finish(self,cid,status,output,used,elapsed_ms):
        if status not in ("completed","failed","timeout"): raise GateError("terminal status required")
        with transaction(self.path,True) as d:
            rows=self._records(d)
            r=next((x for x in rows if x["id"]==cid),None)
            if r is None or r["status"]!="reserved": raise GateError("invalid completion")
            r["status"]=status
            r["result"]={"output":output,"output_tokens":used,"elapsed_ms":elapsed_ms,"paid_api_usd":0}
            d.execute("UPDATE v7_calls SET record=? WHERE session=? AND id=?",(canonical(r).decode(),self.session,cid))
            self._records(d)

    def record(self,cid):
        r=next((x for x in self.records() if x["id"]==cid),None)
        if r is None: raise GateError("missing reservation")
        return r

    def outcome(self,cid,row):
        identifier(cid)
        with transaction(self.path,True) as d:
            d.execute("INSERT INTO v7_outcomes VALUES (?,?,?)",(self.session,cid,canonical(row).decode()))

    def outcomes(self):
        with transaction(self.path) as d:
            return [strict_json(r[0]) for r in d.execute("SELECT record FROM v7_outcomes WHERE session=? ORDER BY rowid",(self.session,))]

    def proof(self,task,arm,attempt,old,patch):
        # Independent read, aggregate validation, exact re-derivation from recorded output.
        rows={r["id"]:r for r in self.records()}
        c=rows.get(call_id(task,arm,attempt,"coder"))
        if c is None or c["status"]!="completed" or parse_patch(c["result"]["output"],old)!=patch:
            raise GateError("coder output/patch reconciliation failed")
        review=None
        if needs_review(task,arm):
            review=rows.get(call_id(task,arm,attempt,"reviewer"))
            if (review is None or review["status"]!="completed" or review["patch"]!=sha(patch)
                    or review["result"]["output"].strip()!="APPROVE"):
                raise GateError("required independent review not approved")
        return hash_value({"session":self.session,"coder":c,"review":review,"patch":sha(patch)})


class ReconciledSink(CodingSink):
    """Trusted sink independently reconciles budget/proposal on registration and dispatch."""
    def __init__(self,path,cfg,key,ledger,session,task,arm,attempt,spec,clock=None):
        super().__init__(path,cfg,key,ledger,clock)
        self.session=Session(session.path,session.session)
        self.task=task; self.arm=arm; self.attempt=attempt; self.spec=spec
        call_id(task,arm,attempt,"coder")
        for p in (self.path,self.ledger):
            if p.resolve()==self.session.path or (p.exists() and p.samefile(self.session.path)):
                raise GateError("separate model ledger required")

    def _reconcile(self,m,patch):
        if m["spec_sha256"]!=sha(self.spec.encode()):
            raise GateError("task specification mismatch")
        old=git(m["repo"],"show",m["base"]+":solution.py").decode("utf-8")
        if m["allow"]!=["solution.py"] or self.session.proof(self.task,self.arm,self.attempt,old,patch)!=m["session"]:
            raise GateError("signed budget reference mismatch")

    def register(self,iid,a):
        m,p,_,_=decode_artifact(a)
        self._reconcile(m,p)
        return super().register(iid,a)

    def _input(self,db,k):
        m,p,v,r=super()._input(db,k)
        self._reconcile(m,p)
        return m,p,v,r
