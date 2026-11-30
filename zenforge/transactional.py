"""v0.4 trusted witness/broker and constrained durable effect sink.

Local prototype, not a distributed consensus protocol. The witness is the
authority; its SQLite state is trusted. No external repository or shell access.
"""
import copy
import os
import sqlite3
import time
from pathlib import Path

from .authority import public, sign, check, number, hex_value, identifier, transaction
from .engine import GateError
from .integrity import canonical, hash_value, strict_json, exact, replay as evidence_replay, ZERO

COMMAND = "zenforge-v4-command"
EVENT = "zenforge-v4-event"
STATE = "zenforge-v4-state"
CAP = "zenforge-v4-capability"
EFFECT = "zenforge-v4-effect"
ROLES = ("developer", "reviewer", "executor")


def trust(realm, root, witness, sink):
    identifier(realm)
    for k in (root,witness,sink):
        hex_value(k)
    if len({root,witness,sink}) != 3:
        raise GateError("distinct trust keys required")
    return {"realm":realm,"root":root,"witness":witness,"sink":sink}


def context(cfg):
    exact(cfg,["realm","root","witness","sink"])
    return hash_value(trust(**cfg))


def signed(key, domain, body):
    return {"body":body,"signature":sign(key,domain,body)}


def verified(pub, domain, envelope):
    exact(envelope,["body","signature"])
    check(pub,domain,envelope["body"],envelope["signature"])
    return envelope["body"]


def command(key,cfg,state,cid,op,args,deadline):
    return signed(key,COMMAND,{"context":context(cfg),"revision":state["revision"],
        "head":state["head"],"id":cid,"actor":public(key),"operation":op,"args":args,"deadline":deadline})


def initial(cfg):
    return {"context":context(cfg),"revision":0,"head":ZERO,"time":0,
            "grants":{},"revoked":[],"evidence":{},"intents":{},"approvals":{},"jobs":{}}


def proposal(action):
    exact(action,["kind","label","text"])
    if action["kind"]!="record-proposal":
        raise GateError("unsupported effect")
    label=identifier(action["label"])
    if len(label)>80 or not all(c.isascii() and (c.isalnum() or c in "-_.") for c in label):
        raise GateError("invalid logical proposal label")
    if not isinstance(action["text"],str) or not 0<len(action["text"].encode("utf-8"))<=16384:
        raise GateError("proposal must be 1–16384 bytes")
    return hash_value(action)


def active(s,gid,actor,role,resource,now):
    identifier(gid)
    g=s["grants"].get(gid)
    if (g is None or gid in s["revoked"] or g["subject"]!=actor or g["role"]!=role
            or g["resource"]!=resource or now>=g["until"]):
        raise GateError("inactive or out-of-scope grant")
    return g


def new_grant(cfg,s,a,now):
    exact(a,["id","subject","role","resource","until"])
    gid=identifier(a["id"])
    hex_value(a["subject"])
    identifier(a["resource"])
    if (gid in s["grants"] or a["subject"] in (cfg["root"],cfg["witness"],cfg["sink"])
            or a["role"] not in ROLES or number(a["until"])<=now):
        raise GateError("invalid grant")
    s["grants"][gid]=dict(a)


def evidence_binding(a,old,approved=True):
    exact(a,["resource","bundle","checkpoint","stage","digest"])
    identifier(a["resource"]); identifier(a["stage"]); hex_value(a["digest"])
    exact(a["bundle"],["schema","events"])
    if type(a["bundle"]["schema"]) is not int or a["bundle"]["schema"]!=2:
        raise GateError("v0.2 bundle required")
    p=evidence_replay(a["bundle"]["events"],a["checkpoint"])
    cp=a["checkpoint"]
    if cp is None or cp["revision"]!=p.rev or a["stage"] not in p.stages:
        raise GateError("full checkpoint and known stage required")
    if (a["stage"] in p.approved)!=approved:
        raise GateError("stage approval does not match publication type")
    if not approved and (not old or old["run"]!=p.run or old["stage"]!=a["stage"] or old["digest"]!=a["digest"]):
        raise GateError("invalidation must refer to current binding")
    if old and old["run"]==p.run:
        if p.rev<=old["revision"]:
            raise GateError("evidence revision must increase")
        evidence_replay(a["bundle"]["events"],{"run":old["run"],"revision":old["revision"],"head":old["head"]})
    return {"run":p.run,"revision":p.rev,"head":p.head,"stage":a["stage"],"digest":a["digest"],"approved":approved}


def intent_active(s,i,now):
    active(s,i["grant"],i["actor"],"developer",i["resource"],now)
    if s["evidence"].get(i["resource"])!=i["evidence"]:
        raise GateError("evidence superseded")


def execution_active(s,iid,job,now):
    i=s["intents"][iid]
    intent_active(s,i,now)
    a=s["approvals"].get(iid)
    if a is None or a["digest"]!=i["digest"] or a["evidence"]!=i["evidence"] or now>=a["until"]:
        raise GateError("approval missing or expired")
    active(s,a["grant"],a["actor"],"reviewer",i["resource"],now)
    active(s,job["grant"],job["actor"],"executor",i["resource"],now)
    if now>=job["deadline"] or job["approval"]!=a["revision"]:
        raise GateError("execution deadline or approval superseded")
    return min(job["deadline"],a["until"],s["grants"][i["grant"]]["until"],
               s["grants"][a["grant"]]["until"],s["grants"][job["grant"]]["until"])


def apply_command(cfg,s,cmd,now):
    exact(cmd,["body","signature"])
    b=cmd["body"]
    exact(b,["context","revision","head","id","actor","operation","args","deadline"])
    verified(b["actor"],COMMAND,cmd)
    identifier(b["id"]); number(now)
    if (b["context"]!=s["context"] or number(b["revision"])!=s["revision"] or b["head"]!=s["head"]
            or now<s["time"] or now>=number(b["deadline"])):
        raise GateError("stale context, revision or time")
    op,a,actor=b["operation"],b["args"],b["actor"]
    if op in ("grant","revoke","rotate","publish","invalidate"):
        if actor!=cfg["root"]:
            raise GateError("root required")
        if op=="grant":
            new_grant(cfg,s,a,now)
        elif op=="revoke":
            exact(a,["grant"])
            gid=identifier(a["grant"])
            if gid not in s["grants"] or gid in s["revoked"]:
                raise GateError("invalid revocation")
            s["revoked"].append(gid)
        elif op=="rotate":
            exact(a,["old","new"])
            gid=identifier(a["old"]); old=s["grants"].get(gid)
            if not old or gid in s["revoked"]:
                raise GateError("invalid rotation")
            new=a["new"]
            new_grant(cfg,s,new,now)
            if (new["subject"]==old["subject"] or new["role"]!=old["role"]
                    or new["resource"]!=old["resource"]):
                raise GateError("rotation must replace key without changing scope")
            s["revoked"].append(gid)
        else:
            if not isinstance(a,dict):
                raise GateError("invalid evidence")
            resource=identifier(a.get("resource"))
            s["evidence"][resource]=evidence_binding(a,s["evidence"].get(resource),op=="publish")
    elif op=="submit":
        exact(a,["grant","intent","resource","action"])
        iid=identifier(a["intent"]); resource=identifier(a["resource"])
        active(s,a["grant"],actor,"developer",resource,now)
        digest=proposal(a["action"])
        binding=s["evidence"].get(resource)
        if iid in s["intents"] or binding is None or not binding["approved"] or binding["digest"]!=digest:
            raise GateError("intent reused or unbound evidence")
        s["intents"][iid]={**a,"actor":actor,"digest":digest,"evidence":copy.deepcopy(binding)}
    elif op in ("approve","queue"):
        exact(a,["grant","intent","digest","until"] if op=="approve" else ["grant","intent","digest"])
        iid=identifier(a["intent"]); i=s["intents"].get(iid)
        if i is None or iid in s["jobs"] or a["digest"]!=i["digest"]:
            raise GateError("missing, queued or mismatched intent")
        intent_active(s,i,now)
        if op=="approve":
            g=active(s,a["grant"],actor,"reviewer",i["resource"],now)
            if actor==i["actor"] or not now<number(a["until"])<=g["until"]:
                raise GateError("self-review or invalid expiry")
            s["approvals"][iid]={**a,"actor":actor,"revision":s["revision"]+1,"evidence":copy.deepcopy(i["evidence"])}
        else:
            approval=s["approvals"].get(iid)
            job={"grant":a["grant"],"actor":actor,"deadline":b["deadline"],
                 "approval":approval["revision"] if approval else None,"state":"pending","receipt":None}
            execution_active(s,iid,job,now)
            s["jobs"][iid]=job
    else:
        raise GateError("unsupported command")


def effect_key(cfg,iid):
    return hash_value([context(cfg),iid])


def capability(cfg,s,iid,until,key,issued):
    i=s["intents"][iid]
    return signed(key,CAP,{"context":context(cfg),"intent":iid,"key":effect_key(cfg,iid),
        "digest":i["digest"],"action":i["action"],"revision":s["revision"],"head":s["head"],"until":until,"issued":issued})


def verify_effect(cfg,r,iid,digest):
    b=verified(cfg["sink"],EFFECT,r)
    exact(b,["context","intent","key","digest","time","capability"])
    cap=verified(cfg["witness"],CAP,b["capability"])
    exact(cap,["context","intent","key","digest","action","revision","head","until","issued"])
    if (b["context"]!=context(cfg) or b["intent"]!=iid or b["key"]!=effect_key(cfg,iid)
            or b["digest"]!=digest or any(b[k]!=cap[k] for k in ("context","intent","key","digest"))
            or proposal(cap["action"])!=digest or not number(cap["issued"])<=number(b["time"])<number(cap["until"])):
        raise GateError("effect receipt mismatch")
    return b


def crash_at(actual,requested):
    if actual==requested:
        os._exit(73)


class Sink:
    """Separate durable sink; effects are inert proposal records, not file edits."""
    def __init__(self,path,cfg,key,clock=None):
        self.path=Path(path); self.cfg=dict(cfg); self.key=key; self.clock=clock or (lambda:int(time.time()))
        context(cfg)
        if public(key)!=cfg["sink"]:
            raise GateError("wrong sink key")
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with transaction(self.path,True) as db:
            db.execute("CREATE TABLE IF NOT EXISTS effects(key TEXT PRIMARY KEY,receipt TEXT NOT NULL,proposal TEXT NOT NULL)")

    def lookup(self,iid,digest):
        with transaction(self.path) as db:
            row=db.execute("SELECT receipt,proposal FROM effects WHERE key=?",(effect_key(self.cfg,iid),)).fetchone()
            if row:
                r=strict_json(row[0]); verify_effect(self.cfg,r,iid,digest)
                if proposal(strict_json(row[1]))!=digest:
                    raise GateError("stored effect payload mismatch")
                return r
        return None

    def perform(self,cap,fault=None):
        b=verified(self.cfg["witness"],CAP,cap)
        exact(b,["context","intent","key","digest","action","revision","head","until","issued"])
        iid=identifier(b["intent"])
        if b["context"]!=context(self.cfg) or b["key"]!=effect_key(self.cfg,iid) or proposal(b["action"])!=b["digest"]:
            raise GateError("invalid capability")
        with transaction(self.path,True) as db:
            old=db.execute("SELECT receipt FROM effects WHERE key=?",(b["key"],)).fetchone()
            if old:
                r=strict_json(old[0]); verify_effect(self.cfg,r,iid,b["digest"])
                if proposal(strict_json(old[1]))!=b["digest"]:
                    raise GateError("stored effect payload mismatch")
                return r
            now=number(self.clock())
            if not number(b["issued"])<=now<number(b["until"]):
                raise GateError("capability expired or clock reversed")
            r=signed(self.key,EFFECT,{"context":b["context"],"intent":iid,"key":b["key"],
                "digest":b["digest"],"time":now,"capability":cap})
            db.execute("INSERT INTO effects VALUES (?,?,?)",(b["key"],canonical(r).decode(),canonical(b["action"]).decode()))
            crash_at("before-sink-commit",fault)
        crash_at("after-sink-commit",fault)
        return r

    def count(self):
        with transaction(self.path) as db:
            return db.execute("SELECT count(*) FROM effects").fetchone()[0]


def apply_delivery(cfg,s,payload,now):
    exact(payload,["intent","state","receipt"])
    iid=identifier(payload["intent"]); job=s["jobs"].get(iid)
    if job is None or job["state"]!="pending":
        raise GateError("job not pending")
    if payload["state"]=="delivered":
        b=verify_effect(cfg,payload["receipt"],iid,s["intents"][iid]["digest"])
        if b["time"]>now:
            raise GateError("effect time in future")
    elif payload["state"]=="cancelled":
        if payload["receipt"] is not None:
            raise GateError("cancelled with receipt")
        try:
            execution_active(s,iid,job,now)
        except GateError:
            pass
        else:
            raise GateError("cannot cancel valid job")
    else:
        raise GateError("invalid delivery state")
    job["state"]=payload["state"]; job["receipt"]=payload["receipt"]


def apply_event(cfg,s,e):
    b=verified(cfg["witness"],EVENT,e)
    exact(b,["context","revision","previous","time","kind","payload"])
    if (b["context"]!=s["context"] or number(b["revision"])!=s["revision"]+1
            or b["previous"]!=s["head"] or number(b["time"])<s["time"]):
        raise GateError("invalid event chain")
    if b["kind"]=="command":
        apply_command(cfg,s,b["payload"],b["time"])
    elif b["kind"]=="delivery":
        apply_delivery(cfg,s,b["payload"],b["time"])
    else:
        raise GateError("invalid event kind")
    s["revision"]=b["revision"]; s["head"]=hash_value(e); s["time"]=b["time"]


class Broker:
    """Authoritative witness. Each event and signed materialized state commit together."""
    def __init__(self,path,cfg,key,clock=None):
        self.path=Path(path); self.cfg=dict(cfg); self.ctx=context(cfg); self.key=key
        self.clock=clock or (lambda:int(time.time()))
        if public(key)!=cfg["witness"]:
            raise GateError("wrong witness key")
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with transaction(self.path,True) as db:
            db.execute("CREATE TABLE IF NOT EXISTS states(context TEXT PRIMARY KEY,snapshot TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS events(context TEXT,revision INTEGER,event TEXT NOT NULL,PRIMARY KEY(context,revision))")
            db.execute("CREATE TABLE IF NOT EXISTS requests(context TEXT,id TEXT,digest TEXT NOT NULL,revision INTEGER NOT NULL,PRIMARY KEY(context,id))")
            db.execute("INSERT OR IGNORE INTO states VALUES (?,?)",(self.ctx,canonical(signed(key,STATE,initial(cfg))).decode()))

    def _load(self,db):
        row=db.execute("SELECT snapshot FROM states WHERE context=?",(self.ctx,)).fetchone()
        if row is None:
            raise GateError("missing witness state")
        envelope=strict_json(row[0])
        s=verified(self.cfg["witness"],STATE,envelope)
        if s["context"]!=self.ctx:
            raise GateError("wrong witness state")
        return s

    def status(self):
        with transaction(self.path) as db:
            return self._load(db)

    def measured_status(self):
        """Count actual SELECTs on the signed-snapshot read path."""
        queries=[]
        with transaction(self.path) as db:
            db.set_trace_callback(queries.append)
            s=self._load(db)
        history_reads=sum("FROM EVENTS" in q.upper() for q in queries)
        return s,history_reads

    def checkpoint(self):
        with transaction(self.path) as db:
            row=db.execute("SELECT snapshot FROM states WHERE context=?",(self.ctx,)).fetchone()
            envelope=strict_json(row[0]); verified(self.cfg["witness"],STATE,envelope)
            return envelope

    def _commit(self,db,s,kind,payload,now):
        e=signed(self.key,EVENT,{"context":self.ctx,"revision":s["revision"]+1,"previous":s["head"],
                               "time":now,"kind":kind,"payload":payload})
        apply_event(self.cfg,s,e)
        db.execute("INSERT INTO events VALUES (?,?,?)",(self.ctx,s["revision"],canonical(e).decode()))
        db.execute("UPDATE states SET snapshot=? WHERE context=?",(canonical(signed(self.key,STATE,s)).decode(),self.ctx))
        return e

    def submit(self,cmd,fault=None):
        exact(cmd,["body","signature"]); b=cmd["body"]
        exact(b,["context","revision","head","id","actor","operation","args","deadline"])
        verified(b["actor"],COMMAND,cmd); cid=identifier(b["id"])
        with transaction(self.path,True) as db:
            s=self._load(db)
            old=db.execute("SELECT digest,revision FROM requests WHERE context=? AND id=?",(self.ctx,cid)).fetchone()
            if old:
                if old[0]!=hash_value(cmd):
                    raise GateError("request id collision")
                return {"revision":old[1],"duplicate":True}
            now=number(self.clock())
            self._commit(db,s,"command",cmd,now)
            db.execute("INSERT INTO requests VALUES (?,?,?,?)",(self.ctx,cid,hash_value(cmd),s["revision"]))
            result={"revision":s["revision"],"duplicate":False}
            crash_at("before-broker-commit",fault)
        crash_at("after-broker-commit",fault)
        return result

    def dispatch(self,iid,sink,fault=None):
        identifier(iid)
        if (not isinstance(sink,Sink) or context(sink.cfg)!=self.ctx
                or self.path.samefile(sink.path)):
            raise GateError("separate pinned sink required")
        with transaction(self.path,True) as db:
            s=self._load(db); job=s["jobs"].get(iid)
            if job is None:
                raise GateError("unknown job")
            if job["state"]!="pending":
                if job["state"]=="delivered" and sink.lookup(iid,s["intents"][iid]["digest"])!=job["receipt"]:
                    raise GateError("acknowledged effect missing or mismatched")
                return copy.deepcopy(job)
            now=number(self.clock())
            if now<s["time"]:
                raise GateError("clock rollback")
            i=s["intents"][iid]
            r=sink.lookup(iid,i["digest"])
            if r is None:
                now=number(self.clock())
                if now<s["time"]:
                    raise GateError("clock rollback")
                try:
                    until=execution_active(s,iid,job,now)
                except GateError:
                    outcome={"intent":iid,"state":"cancelled","receipt":None}
                else:
                    r=sink.perform(capability(self.cfg,s,iid,until,self.key,now),fault)
                    outcome={"intent":iid,"state":"delivered","receipt":r}
            else:
                outcome={"intent":iid,"state":"delivered","receipt":r}
            # If crash or clock failure follows sink commit, reconcile existing effect on retry.
            now=number(self.clock())
            self._commit(db,s,"delivery",outcome,now)
            result=copy.deepcopy(s["jobs"][iid])
            crash_at("before-ack-commit",fault)
        crash_at("after-broker-commit",fault)
        return result

    def audit(self):
        with transaction(self.path) as db:
            s=initial(self.cfg); prior=[copy.deepcopy(s)]
            requests={}
            rows=db.execute("SELECT revision,event FROM events WHERE context=? ORDER BY revision",(self.ctx,))
            for rev,raw in rows:
                e=strict_json(raw); b=verified(self.cfg["witness"],EVENT,e)
                exact(b,["context","revision","previous","time","kind","payload"])
                if rev!=s["revision"]+1:
                    raise GateError("event index mismatch")
                if b["kind"]=="delivery" and b["payload"]["state"]=="delivered":
                    iid=b["payload"]["intent"]
                    receipt=verify_effect(self.cfg,b["payload"]["receipt"],iid,s["intents"][iid]["digest"])
                    cap=receipt["capability"]["body"]; n=number(cap["revision"])
                    if n>=len(prior) or cap["head"]!=prior[n]["head"]:
                        raise GateError("unknown capability issuance state")
                    q=prior[n]
                    if iid not in q["jobs"] or q["jobs"][iid]["state"]!="pending" or receipt["time"]<q["time"]:
                        raise GateError("invalid issuance state")
                    if cap["issued"]<q["time"] or execution_active(q,iid,q["jobs"][iid],cap["issued"])!=cap["until"]:
                        raise GateError("invalid capability lifetime")
                apply_event(self.cfg,s,e)
                if b["kind"]=="command":
                    cid=b["payload"]["body"]["id"]
                    if cid in requests:
                        raise GateError("duplicate request history")
                    requests[cid]=(hash_value(b["payload"]),rev)
                prior.append(copy.deepcopy(s))
            actual={cid:(dg,rev) for cid,dg,rev in db.execute("SELECT id,digest,revision FROM requests WHERE context=?",(self.ctx,))}
            if actual!=requests or s!=self._load(db):
                raise GateError("materialized state or request index mismatch")
            return {"revision":s["revision"],"head":s["head"],"events_verified":len(prior)-1}


class ProposalAdapter:
    """Only records a synthetic proposal through the governed queue and sink."""
    def __init__(self,broker,sink):
        self.broker=broker; self.sink=sink

    def enqueue(self,cmd):
        exact(cmd,["body","signature"])
        exact(cmd["body"],["context","revision","head","id","actor","operation","args","deadline"])
        if cmd["body"]["operation"]!="queue":
            raise GateError("queue command required")
        return self.broker.submit(cmd)

    def deliver(self,iid):
        return self.broker.dispatch(iid,self.sink)
