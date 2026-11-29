"""Fixed synthetic authority scenarios and conventional comparators.

No held-out inference or security certification. All keys are ephemeral.
"""
import copy
import hashlib
import json
import tempfile
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from zenforge.authority import Authority, Witness, WitnessReader, ReceiptAdapter, trust, public, command, replay
from zenforge.engine import GateError

ZERO = "0"*64
DIGEST = hashlib.sha256(b"synthetic patch").hexdigest()
OTHER = hashlib.sha256(b"other patch").hexdigest()


def encoded(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()


def hash_(x):
    return hashlib.sha256(encoded(x)).hexdigest()


def signature_ok(pub, domain, body, sig):
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub)).verify(bytes.fromhex(sig),encoded([domain,body]))
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


class Conventional:
    """Independent mutable scoped ACL with signed requests, revocation, expiry,
    separation of duties, single-use intent and revision/head checks.
    Does not store the history or execute any external operation.
    """
    def __init__(self,cfg):
        self.cfg=cfg
        self.rev=0
        self.head=ZERO
        self.grants={}
        self.disabled=set()
        self.intents={}
        self.approvals={}
        self.used=set()

    def allowed(self,gid,subject,role,resource,now):
        g=self.grants.get(gid)
        return bool(g and gid not in self.disabled and
                    (g["subject"],g["role"],g["resource"])==(subject,role,resource) and now<g["until"])

    def decide(self,cmd,now,latest=None):
        b=cmd["body"]
        a=b["args"]
        op=b["operation"]
        who=b["actor"]
        if (b["context"]!=hash_(self.cfg) or b["revision"]!=self.rev or b["head"]!=self.head
            or now>=b["deadline"] or not signature_ok(who,"zenforge-command-v3",b,cmd["signature"])):
            return False
        if op=="grant":
            return who==self.cfg["root"] and a["id"] not in self.grants and a["until"]>now and a["role"] in ("developer","reviewer","executor") and a["subject"] not in (self.cfg["root"],self.cfg["service"],self.cfg["witness"])
        if op=="revoke":
            return who==self.cfg["root"] and a["grant"] in self.grants and a["grant"] not in self.disabled
        if op=="submit":
            return a["intent"] not in self.intents and self.allowed(a["grant"],who,"developer",a["resource"],now)
        if op not in ("approve","execute"):
            return False
        i=self.intents.get(a["intent"])
        if not i or a["intent"] in self.used or a["digest"]!=i["digest"] or not self.allowed(i["grant"],i["actor"],"developer",i["resource"],now):
            return False
        if op=="approve":
            return (who!=i["actor"] and self.allowed(a["grant"],who,"reviewer",i["resource"],now)
                    and now<a["until"]<=self.grants[a["grant"]]["until"])
        p=self.approvals.get(a["intent"])
        return bool(p and now<p["until"] and self.allowed(p["grant"],p["actor"],"reviewer",i["resource"],now)
                    and self.allowed(a["grant"],who,"executor",i["resource"],now)
                    and latest and a["receipt"]==latest
                    and latest["body"]=={"context":hash_(self.cfg),"revision":self.rev,"head":self.head}
                    and signature_ok(self.cfg["witness"],"zenforge-witness-v3",latest["body"],latest["signature"]))

    def commit(self,cmd,head):
        b=cmd["body"]; a=b["args"]; op=b["operation"]
        if op=="grant": self.grants[a["id"]]=dict(a)
        elif op=="revoke": self.disabled.add(a["grant"])
        elif op=="submit": self.intents[a["intent"]]={**a,"actor":b["actor"]}
        elif op=="approve": self.approvals[a["intent"]]={**a,"actor":b["actor"]}
        elif op=="execute": self.used.add(a["intent"])
        self.rev+=1
        self.head=head


def conventional_log(cfg,events,anchor=None):
    """Conventional signed hash-chain integrity verifier, independent of policy.
    Verify both actor and service signatures, context, links, and pinned anchor.
    Does not claim semantic authorization.
    """
    previous=ZERO
    heads=[ZERO]
    last=0
    for index,e in enumerate(events,1):
        b=e["body"]; c=b["command"]; a=c["body"]
        if (b["revision"]!=index or b["previous"]!=previous or b["context"]!=hash_(cfg)
            or a["revision"]!=index-1 or a["head"]!=previous or a["context"]!=hash_(cfg)
            or b["time"]<last or b["time"]>=a["deadline"]
            or not signature_ok(cfg["service"],"zenforge-event-v3",b,e["signature"])
            or not signature_ok(a["actor"],"zenforge-command-v3",a,c["signature"])):
            return False
        previous=hash_(e); heads.append(previous); last=b["time"]
    if anchor:
        b=anchor["body"]; r=b["revision"]
        if (type(r) is not int or not 0<=r<len(heads) or b["head"]!=heads[r] or b["context"]!=hash_(cfg)
            or not signature_ok(cfg["witness"],"zenforge-witness-v3",b,anchor["signature"])):
            return False
    return True


class Fixture:
    def __init__(self,folder):
        self.folder=Path(folder)
        self.keys={k:Ed25519PrivateKey.generate() for k in ("root","service","witness","dev","review","exec","other")}
        self.cfg=trust("fixture",*(public(self.keys[k]) for k in ("root","service","witness")))
        self.now=100
        self.service=Authority(self.folder/"service.db",self.cfg,self.keys["service"],lambda:self.now)
        self.witness=Witness(self.folder/"witness.db",self.cfg,self.keys["witness"])
        self.reader=WitnessReader(self.folder/"witness.db",self.cfg)
        self.baseline=Conventional(self.cfg)

    def cmd(self,who,op,args,deadline=1000):
        s=self.service.status()
        return command(self.keys[who],self.cfg,s["revision"],s["head"],op,args,deadline)

    def attempt(self,c,expected):
        latest=self.reader.latest() if c["body"]["operation"]=="execute" else None
        base=self.baseline.decide(c,self.now,latest)
        try:
            s=self.service.apply(c,self.reader)
            accepted=True
            self.baseline.commit(c,s["head"])
        except GateError:
            accepted=False
        return {"expected":expected,"zenforge":accepted,"conventional":base}

    def apply(self,who,op,args):
        c=self.cmd(who,op,args)
        r=self.attempt(c,True)
        assert r["zenforge"] and r["conventional"], (op,r)
        return c

    def grant(self,gid,who,role,resource="repo",until=300):
        return self.apply("root","grant",{"id":gid,"subject":public(self.keys[who]),"role":role,"resource":resource,"until":until})

    def initial(self,approval=True,expiry=180):
        self.grant("d","dev","developer")
        self.grant("r","review","reviewer")
        self.grant("e","exec","executor")
        self.apply("dev","submit",{"grant":"d","intent":"patch","resource":"repo","digest":DIGEST})
        if approval:
            self.apply("review","approve",{"grant":"r","intent":"patch","digest":DIGEST,"until":expiry})

    def execution(self,who="exec",grant="e",digest=DIGEST):
        anchor=self.witness.anchor(self.service.export())
        return self.cmd(who,"execute",{"grant":grant,"intent":"patch","digest":digest,"receipt":anchor})


# Fixed labelled scenarios. Positive and negative, including legitimate-looking stolen-key use.
CASES=("valid","no-approval","wrong-digest","wrong-actor","wrong-role","wrong-scope",
       "expired-approval","expired-command","revoked-developer","revoked-reviewer",
       "revoked-executor","expired-executor","stale-revision","tampered-signature",
       "cross-context","self-review","replay","stale-witness","stolen-valid-key")


def decision_case(folder,name):
    f=Fixture(folder)
    f.initial(approval=name not in ("no-approval","self-review"))
    expected=name in ("valid","stolen-valid-key")
    if name=="self-review":
        f.grant("self","dev","reviewer")
        cmd=f.cmd("dev","approve",{"grant":"self","intent":"patch","digest":DIGEST,"until":180})
    elif name=="wrong-scope":
        f.grant("other","exec","executor","other-repo")
        cmd=f.execution(grant="other")
    elif name=="expired-executor":
        f.grant("short","exec","executor",until=120)
        f.now=120
        cmd=f.execution(grant="short")
    elif name.startswith("revoked-"):
        gid={"revoked-developer":"d","revoked-reviewer":"r","revoked-executor":"e"}[name]
        f.apply("root","revoke",{"grant":gid})
        cmd=f.execution()
    elif name=="expired-approval":
        f.now=180; cmd=f.execution()
    elif name=="expired-command":
        cmd=f.execution()
        cmd=f.cmd("exec","execute",cmd["body"]["args"],deadline=f.now)
    elif name=="wrong-digest": cmd=f.execution(digest=OTHER)
    elif name=="wrong-actor": cmd=f.execution(who="other")
    elif name=="wrong-role": cmd=f.execution(who="dev",grant="d")
    elif name in ("stale-revision","stale-witness"):
        old=f.execution()
        f.grant("extra","other","executor")
        if name=="stale-revision":
            f.witness.anchor(f.service.export())
            cmd=old
        else:
            cmd=f.cmd("exec","execute",old["body"]["args"])
    elif name=="tampered-signature":
        cmd=f.execution(); cmd["signature"]="00"*64
    elif name=="cross-context":
        cmd=f.execution()
        cfg={**f.cfg,"realm":"other"}
        b=cmd["body"]
        cmd=command(f.keys["exec"],cfg,b["revision"],b["head"],"execute",b["args"],1000)
    elif name=="replay":
        cmd=f.execution()
        first=f.attempt(cmd,True)
        assert first["zenforge"] and first["conventional"]
        f.witness.anchor(f.service.export())
    else:
        cmd=f.execution()
    return {"case":name,**f.attempt(cmd,expected)}


def integrity_cases(folder):
    f=Fixture(folder); f.initial(); c=f.execution()
    assert f.attempt(c,True)["zenforge"]
    events=f.service.export(); anchor=f.witness.anchor(events)
    bad=copy.deepcopy(events); bad[-1]["body"]["time"]+=1
    reordered=events[:]; reordered[-1],reordered[-2]=reordered[-2],reordered[-1]
    rows=[]
    for name,log,cp,expected in (("valid",events,anchor,True),("altered",bad,anchor,False),
                                ("reordered",reordered,anchor,False),("anchored-truncation",events[:-1],anchor,False),
                                ("unanchored-truncation",events[:-1],None,True)):
        try: replay(f.cfg,log,cp); z=True
        except GateError: z=False
        rows.append({"case":name,"expected":expected,"zenforge":z,"signed_log":conventional_log(f.cfg,log,cp)})
    return rows


def performance(folder,count):
    f=Fixture(folder)
    start=time.perf_counter_ns()
    for i in range(count):
        # actual signed grant commands and service commits
        s=f.service.status()
        cmd=command(f.keys["root"],f.cfg,s["revision"],s["head"],"grant",
                    {"id":str(i),"subject":public(f.keys["dev"]),"role":"developer","resource":"repo","until":300},1000)
        f.service.apply(cmd)
    append=time.perf_counter_ns()-start
    events=f.service.export()
    anchor=f.witness.anchor(events)
    start=time.perf_counter_ns(); replay(f.cfg,events,anchor); z=time.perf_counter_ns()-start
    start=time.perf_counter_ns(); assert conventional_log(f.cfg,events,anchor); baseline=time.perf_counter_ns()-start
    # Same signed bytes for both replay methods: no compression claim.
    return {"events":count,"service_sign_append_ns":append,"zenforge_replay_ns":z,
            "conventional_log_replay_ns":baseline,"serialized_log_bytes":len(encoded(events)),
            "checkpoint_bytes":len(encoded(anchor))}


def trial():
    with tempfile.TemporaryDirectory() as d:
        root=Path(d)
        rows=[decision_case(root/name,name) for name in CASES]
        log=integrity_cases(root/"logs")
        perf=[performance(root/str(n),n) for n in (10,50)]
    def errors(rows,key):
        return {"false_accept":sum(r[key] and not r["expected"] for r in rows),
                "false_reject":sum(not r[key] and r["expected"] for r in rows)}
    return {"decision_rows":rows,"decision_errors":{k:errors(rows,k) for k in ("zenforge","conventional")},
            "integrity_rows":log,"integrity_errors":{k:errors(log,k) for k in ("zenforge","signed_log")},
            "performance":perf}


if __name__=="__main__":
    result=trial()
    print(json.dumps(result,indent=2))
    assert all(v=={"false_accept":0,"false_reject":0} for k in ("decision_errors","integrity_errors") for v in result[k].values())
