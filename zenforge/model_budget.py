"""Persistent zero-paid-API inference reservation ledger.

No endpoint, credential, or model invocation is provided by the budget layer.
The trusted local harness reserves before generation; no automatic retry.
"""
from pathlib import Path
from .authority import identifier, transaction, number
from .engine import GateError
from .integrity import canonical, hash_value, strict_json

MAX_CALLS=12
MAX_INPUT=1024
MAX_OUTPUT=160
MAX_TOTAL=14208
MAX_SECONDS=120


class Budget:
    def __init__(self,path,session):
        self.path=Path(path); self.session=identifier(session)
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with transaction(self.path,True) as d:
            d.execute("CREATE TABLE IF NOT EXISTS calls(session TEXT,id TEXT,prompt TEXT,input INT,cap INT,status TEXT,result TEXT,PRIMARY KEY(session,id))")

    def reserve(self,cid,prompt,inputs,cap):
        identifier(cid); number(inputs); number(cap)
        if not isinstance(prompt,str) or not 0<len(prompt.encode())<=32768 or not 0<inputs<=MAX_INPUT or not 0<cap<=MAX_OUTPUT:
            raise GateError("inference per-call budget exceeded")
        with transaction(self.path,True) as d:
            if d.execute("SELECT 1 FROM calls WHERE session=? AND id=?",(self.session,cid)).fetchone():
                raise GateError("call already reserved; no automatic retry")
            count,total=d.execute("SELECT count(*),coalesce(sum(input+cap),0) FROM calls WHERE session=?",(self.session,)).fetchone()
            if count>=MAX_CALLS or total+inputs+cap>MAX_TOTAL:
                raise GateError("session budget exceeded")
            d.execute("INSERT INTO calls VALUES (?,?,?,?,?,'reserved',NULL)",(self.session,cid,prompt,inputs,cap))

    def finish(self,cid,status,output,used,elapsed_ms):
        if status not in ("completed","failed","timeout") or not isinstance(output,str) or len(output.encode())>65536:
            raise GateError("invalid model result")
        if status=="completed" and used is None:
            raise GateError("completed inference requires measured output usage")
        if used is not None:
            number(used)
        if type(elapsed_ms) not in (int,float) or not 0<=elapsed_ms<1e9:
            raise GateError("invalid elapsed time")
        with transaction(self.path,True) as d:
            r=d.execute("SELECT cap,status FROM calls WHERE session=? AND id=?",(self.session,cid)).fetchone()
            if not r or r[1]!="reserved" or (used is not None and used>r[0]):
                raise GateError("invalid reservation completion")
            result={"output":output,"output_tokens":used,"elapsed_ms":elapsed_ms,"paid_api_usd":0}
            d.execute("UPDATE calls SET status=?,result=? WHERE session=? AND id=?",(status,canonical(result).decode(),self.session,cid))

    def records(self):
        with transaction(self.path) as d:
            return [{"id":cid,"prompt":p,"input_tokens":n,"reserved_output":cap,"status":s,
                     "result":strict_json(r) if r else None} for cid,p,n,cap,s,r in d.execute(
                     "SELECT id,prompt,input,cap,status,result FROM calls WHERE session=? ORDER BY rowid",(self.session,))]

    def digest(self,cid):
        for r in self.records():
            if r["id"]==cid:
                return hash_value({"session":self.session,"record":r})
        raise GateError("unknown reservation")
