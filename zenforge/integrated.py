"""v0.6 integrated coding acceptance; trusted local broker and sink.

Only detached candidate objects are created. Signed acceptance, not existence
of a Git object, is the effect. No remote mutation or branch update.
"""
import base64
import copy
import json
import os
import re
import tempfile
from pathlib import Path

from .authority import number, identifier, transaction
from .engine import GateError
from .integrity import canonical, hash_value, strict_json, exact
from .transactional import (Sink, CAP, EFFECT, context, signed, verified,
                            effect_key, proposal, verify_effect, crash_at)
from .coding import (GovernedCoding, DockerRunner, MAX_PATCH, MAX_FILE, sha,
                     allowed_path, patch_check, exact_base, git, HEX)

RESULT="zenforge-v6-coding-result"


def bounded_read(path,limit):
    with Path(path).open("rb") as f:
        data=f.read(limit+1)
    if not 0<len(data)<=limit:
        raise GateError("artifact byte budget exceeded")
    return data


def manifest(repo,base,task,spec,patch,allow,verifier_bytes,runner,session):
    repo=Path(repo).resolve()
    exact_base(repo,base)
    identifier(task)
    if not isinstance(spec,str) or not 0<len(spec.encode())<=8192:
        raise GateError("invalid task specification")
    patch_check(patch)
    if not isinstance(verifier_bytes,bytes) or not 0<len(verifier_bytes)<=MAX_FILE:
        raise GateError("invalid verifier bytes")
    if type(runner) is not DockerRunner:
        raise GateError("restricted runner required")
    if (not isinstance(allow,(list,tuple)) or not allow or not all(allowed_path(p) for p in allow)
            or len(set(allow))!=len(allow)):
        raise GateError("invalid file policy")
    if not isinstance(session,str) or not re.fullmatch(r"[0-9a-f]{64}",session):
        raise GateError("session digest required")
    return {"repo":str(repo),"base":base,"task":task,"spec_sha256":sha(spec.encode()),
            "patch_sha256":sha(patch),"patch_bytes":len(patch),"allow":sorted(allow),
            "verifier_sha256":sha(verifier_bytes),"runner":runner.policy(),"session":session}


def action_for(m):
    return {"kind":"record-proposal","label":"coding-manifest","text":canonical(m).decode()}


def artifact(m,spec,patch,verifier):
    return {"manifest":m,"spec":spec,"patch":base64.b64encode(patch).decode(),
            "verifier":base64.b64encode(verifier).decode()}


def decode_artifact(a):
    exact(a,["manifest","spec","patch","verifier"])
    for field,limit in (("patch",MAX_PATCH),("verifier",MAX_FILE)):
        if not isinstance(a[field],str) or len(a[field])>4*((limit+2)//3):
            raise GateError("encoded artifact byte budget exceeded")
    try:
        p=base64.b64decode(a["patch"],validate=True)
        v=base64.b64decode(a["verifier"],validate=True)
    except (ValueError,TypeError) as exc:
        raise GateError("invalid artifact encoding") from exc
    m=a["manifest"]
    exact(m,["repo","base","task","spec_sha256","patch_sha256","patch_bytes","allow","verifier_sha256","runner","session"])
    exact(m["runner"],["image","timeout","output_limit","memory_mb","cpus","pids"])
    runner=DockerRunner(**m["runner"])
    if manifest(m["repo"],m["base"],m["task"],a["spec"],p,m["allow"],v,runner,m["session"])!=m:
        raise GateError("artifact does not match signed manifest")
    return m,p,v,runner


class CodingSink(Sink):
    """Trusted in-process extension, using the broker's existing dispatch lock.

    A local signed result and original v0.4 effect receipt commit together.
    Neither a model nor an untrusted caller receives the signing key.
    """
    def __init__(self,path,cfg,key,ledger,clock=None):
        super().__init__(path,cfg,key,clock)
        self.ledger=Path(ledger).resolve()
        if self.path.resolve()==self.ledger or (self.ledger.exists() and self.path.samefile(self.ledger)):
            raise GateError("separate ledger required")
        with transaction(self.path,True) as db:
            db.execute("CREATE TABLE IF NOT EXISTS coding_inputs(key TEXT PRIMARY KEY,artifact TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS coding_results(key TEXT PRIMARY KEY,result TEXT NOT NULL)")

    def register(self,iid,a):
        identifier(iid)
        m,_,_,_=decode_artifact(a)
        if m["task"]!=iid:
            raise GateError("task must match intent")
        k=effect_key(self.cfg,iid); raw=canonical(a).decode()
        with transaction(self.path,True) as db:
            old=db.execute("SELECT artifact FROM coding_inputs WHERE key=?",(k,)).fetchone()
            if old and old[0]!=raw:
                raise GateError("immutable coding inputs")
            db.execute("INSERT OR IGNORE INTO coding_inputs VALUES (?,?)",(k,raw))
        return hash_value(action_for(m))

    def _input(self,db,k):
        row=db.execute("SELECT artifact FROM coding_inputs WHERE key=?",(k,)).fetchone()
        if not row:
            raise GateError("coding input missing")
        return decode_artifact(strict_json(row[0]))

    def _result(self,db,iid,digest):
        k=effect_key(self.cfg,iid)
        row=db.execute("SELECT receipt,proposal FROM effects WHERE key=?",(k,)).fetchone()
        rr=db.execute("SELECT result FROM coding_results WHERE key=?",(k,)).fetchone()
        if not row and not rr:
            return None
        if not row or not rr:
            raise GateError("incomplete coding receipt")
        r=strict_json(row[0]); b=verify_effect(self.cfg,r,iid,digest)
        m,_,_,_=self._input(db,k)
        if proposal(strict_json(row[1]))!=digest or action_for(m)!=b["capability"]["body"]["action"]:
            raise GateError("coding action mismatch")
        result=strict_json(rr[0])
        x=verified(self.cfg["sink"],RESULT,result)
        exact(x,["context","intent","digest","receipt_sha256","candidate","tree","verification_sha256"])
        if (x["context"]!=context(self.cfg) or x["intent"]!=iid or x["digest"]!=digest
                or x["receipt_sha256"]!=hash_value(r) or not HEX.fullmatch(x["candidate"])
                or not HEX.fullmatch(x["tree"]) or not re.fullmatch(r"[0-9a-f]{64}",x["verification_sha256"])):
            raise GateError("coding result mismatch")
        repo=m["repo"]
        if (git(repo,"rev-parse",x["candidate"]+"^{tree}").decode().strip()!=x["tree"]
                or git(repo,"rev-parse",x["candidate"]+"^").decode().strip()!=m["base"]):
            raise GateError("candidate object mismatch")
        return r,result

    def lookup(self,iid,digest):
        with transaction(self.path) as db:
            pair=self._result(db,iid,digest)
            return pair[0] if pair else None

    def result(self,iid,digest):
        with transaction(self.path) as db:
            pair=self._result(db,iid,digest)
            if pair is None:
                raise GateError("no authorised coding result")
            return pair[1]

    def perform(self,cap,fault=None):
        b=verified(self.cfg["witness"],CAP,cap)
        exact(b,["context","intent","key","digest","action","revision","head","until","issued"])
        iid=identifier(b["intent"]); k=effect_key(self.cfg,iid)
        if b["context"]!=context(self.cfg) or b["key"]!=k or proposal(b["action"])!=b["digest"]:
            raise GateError("invalid coding capability")
        with transaction(self.path,True) as db:
            old=self._result(db,iid,b["digest"])
            if old:
                return old[0]
            m,patch,v,runner=self._input(db,k)
            if m["task"]!=iid or action_for(m)!=b["action"]:
                raise GateError("signed manifest mismatch")
            if not number(b["issued"])<=number(self.clock())<number(b["until"]):
                raise GateError("coding capability expired")
            with tempfile.TemporaryDirectory(prefix="zenforge-v6-verifier-") as tmp:
                vf=Path(tmp)/"verify.py"; vf.write_bytes(v)
                # Context-bound ledger task prevents cross-realm reuse.
                task=k
                result=GovernedCoding(self.ledger).run(task,m["repo"],m["base"],patch,
                                      m["allow"],vf,runner)
            if result["status"]!="accepted":
                raise GateError("coding verification "+result["status"])
            now=number(self.clock())
            if not number(b["issued"])<=now<number(b["until"]):
                raise GateError("expired before signed candidate acceptance")
            r=signed(self.key,EFFECT,{"context":b["context"],"intent":iid,"key":k,
                "digest":b["digest"],"time":now,"capability":cap})
            x=signed(self.key,RESULT,{"context":b["context"],"intent":iid,"digest":b["digest"],
                "receipt_sha256":hash_value(r),"candidate":result["candidate"],"tree":result["tree"],
                "verification_sha256":hash_value(result["verification"])})
            db.execute("INSERT INTO effects VALUES (?,?,?)",(k,canonical(r).decode(),canonical(b["action"]).decode()))
            db.execute("INSERT INTO coding_results VALUES (?,?)",(k,canonical(x).decode()))
            crash_at("before-sink-commit",fault)
        crash_at("after-sink-commit",fault)
        return r
