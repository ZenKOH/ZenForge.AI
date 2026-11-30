"""Prespecified matched local fault matrix. Child processes really exit.

Strong baseline: independently implemented SQLite capability ACL + transactional
outbox + durable idempotent sink. Same operation, fault boundaries and clock.
Weak control: non-idempotent sink; no production or distributed comparison.
"""
import json
import multiprocessing as mp
import os
import sqlite3
import tempfile
import time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
from zenforge.authority import public, transaction
from zenforge.engine import GateError
from zenforge.integrity import IntegrityEngine, hash_value, canonical
from zenforge.transactional import Broker, Sink, trust, command, crash_at

ACTION={"kind":"record-proposal","label":"example.py","text":"# synthetic patch"}
DIGEST=hash_value(ACTION)
PHASES=(
    ("queue-before","queue","before-broker-commit"),
    ("queue-after","queue","after-broker-commit"),
    ("revoke-before","revoke","before-broker-commit"),
    ("revoke-after","revoke","after-broker-commit"),
    ("sink-before","dispatch","before-sink-commit"),
    ("sink-after","dispatch","after-sink-commit"),
    ("ack-before","dispatch","before-ack-commit"),
    ("ack-after","dispatch","after-broker-commit"),
    ("normal-retry","dispatch",None),
    ("revoke-before-delivery","revoked-delivery",None),
)


class Fixture:
    def __init__(self,folder):
        self.folder=Path(folder); self.folder.mkdir(parents=True,exist_ok=True)
        self.keys={n:Ed25519PrivateKey.generate() for n in ("root","witness","sink","dev","review","exec","new")}
        self.cfg=trust("fixture",*(public(self.keys[n]) for n in ("root","witness","sink")))
        self.now=100
        self.b=Broker(self.folder/"broker.db",self.cfg,self.keys["witness"],lambda:self.now)
        self.sink=Sink(self.folder/"sink.db",self.cfg,self.keys["sink"],lambda:self.now)
        self.counter=0
        self.v2=IntegrityEngine(self.folder/"evidence.db")
        self.run=self.v2.start("software-development","Synthetic patch")["run"]
        self.file=self.folder/"brief.txt"; self.file.write_text("reviewed synthetic brief")
        self.v2.record(self.run,0,"intent","brief",self.file,"r","pass")
        self.v2.approve(self.run,1,"intent","r",True)
        for gid,who,role in (("d","dev","developer"),("r","review","reviewer"),("e","exec","executor")):
            self.apply("root","grant",{"id":gid,"subject":public(self.keys[who]),"role":role,"resource":"repo","until":300})
        self.publish()
        self.apply("dev","submit",{"grant":"d","intent":"patch","resource":"repo","action":ACTION})
        self.apply("review","approve",{"grant":"r","intent":"patch","digest":DIGEST,"until":180})

    def cmd(self,who,op,args,deadline=200):
        self.counter+=1
        return command(self.keys[who],self.cfg,self.b.status(),str(self.counter),op,args,deadline)

    def apply(self,who,op,args):
        return self.b.submit(self.cmd(who,op,args))

    def publish(self):
        return self.apply("root","publish",{"resource":"repo","bundle":self.v2.export(self.run),
            "checkpoint":self.v2.checkpoint(self.run),"stage":"intent","digest":DIGEST})

    def queue(self):
        return self.cmd("exec","queue",{"grant":"e","intent":"patch","digest":DIGEST})

    def revoke(self):
        return self.cmd("root","revoke",{"grant":"e"})

    def private(self,n):
        return self.keys[n].private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption())

    def restart(self):
        self.b=Broker(self.folder/"broker.db",self.cfg,self.keys["witness"],lambda:self.now)
        self.sink=Sink(self.folder/"sink.db",self.cfg,self.keys["sink"],lambda:self.now)


def zen_worker(folder,cfg,wkey,skey,op,cmd,fault):
    b=Broker(Path(folder)/"broker.db",cfg,Ed25519PrivateKey.from_private_bytes(wkey),lambda:100)
    s=Sink(Path(folder)/"sink.db",cfg,Ed25519PrivateKey.from_private_bytes(skey),lambda:100)
    if op=="dispatch":
        b.dispatch("patch",s,fault)
    else:
        b.submit(cmd,fault)


def run_child(target,args):
    # spawn avoids unsafe fork of a multi-threaded interpreter on macOS.
    p=mp.get_context("spawn").Process(target=target,args=args)
    p.start(); p.join(20)
    if p.is_alive():
        p.kill(); p.join()
        raise RuntimeError("fault-injection child timed out")
    code=p.exitcode; p.close()
    return code


def zen_case(folder,name,op,fault):
    f=Fixture(folder)
    if op!="queue":
        f.b.submit(f.queue())
    if op=="revoked-delivery":
        f.b.submit(f.revoke())
    cmd=f.queue() if op=="queue" else f.revoke() if op=="revoke" else None
    actual="dispatch" if op=="revoked-delivery" else op
    code=run_child(zen_worker,(str(f.folder),f.cfg,f.private("witness"),f.private("sink"),actual,cmd,fault))
    f.restart()
    pre=f.sink.count()
    before=f.b.status()
    if op in ("queue","revoke"):
        expected_committed=fault=="after-broker-commit"
        present=("patch" in before["jobs"]) if op=="queue" else ("e" in before["revoked"])
        assert present==expected_committed,(name,present)
        r=f.b.submit(cmd)
        assert r["duplicate"]==expected_committed
    final=f.b.dispatch("patch",f.sink)
    again=f.b.dispatch("patch",f.sink)
    assert final==again
    expected=0 if op in ("revoke","revoked-delivery") else 1
    assert code==(73 if fault else 0),(name,code)
    assert f.sink.count()==expected and final["state"]==("delivered" if expected else "cancelled")
    audit=f.b.audit()
    return {"case":name,"exit":code,"effects_before_retry":pre,"effects":f.sink.count(),
            "state":final["state"],"expected_effects":expected,"audit_events":audit["events_verified"]}


class Conventional:
    """Separate conventional SQL outbox and scoped capability checks.

    Trusted local database; no signed event history or v0.2 provenance. Fixed
    fixture uses same scope, independent review, digest, deadline and revocation.
    """
    def __init__(self,folder,weak=False):
        self.folder=Path(folder); self.folder.mkdir(parents=True,exist_ok=True)
        self.db=self.folder/"base.db"; self.sink=self.folder/"base-sink.db"; self.weak=weak
        with transaction(self.db,True) as d:
            d.execute("CREATE TABLE IF NOT EXISTS grants(id TEXT PRIMARY KEY,role TEXT,subject TEXT,resource TEXT,expiry INT,revoked INT)")
            d.execute("CREATE TABLE IF NOT EXISTS intents(id TEXT PRIMARY KEY,resource TEXT,digest TEXT,developer TEXT,reviewer TEXT,expiry INT)")
            d.execute("CREATE TABLE IF NOT EXISTS outbox(id TEXT PRIMARY KEY,digest TEXT,grantid TEXT,actor TEXT,expiry INT,state TEXT)")
            d.execute("CREATE TABLE IF NOT EXISTS requests(id TEXT PRIMARY KEY,op TEXT)")
            d.executemany("INSERT OR IGNORE INTO grants VALUES (?,?,?,?,?,0)",[("d","developer","dev","repo",300),("r","reviewer","review","repo",300),("e","executor","exec","repo",300)])
            d.execute("INSERT OR IGNORE INTO intents VALUES (?,?,?,?,?,?)",("patch","repo",DIGEST,"dev","review",180))
        with transaction(self.sink,True) as d:
            d.execute("CREATE TABLE IF NOT EXISTS effects(seq INTEGER PRIMARY KEY,id TEXT,digest TEXT)")
            if not weak:
                d.execute("CREATE UNIQUE INDEX IF NOT EXISTS unique_effect ON effects(id)")

    def valid(self,d,gid,role,who,resource,now):
        row=d.execute("SELECT role,subject,resource,expiry,revoked FROM grants WHERE id=?",(gid,)).fetchone()
        return bool(row and tuple(row[:3])==(role,who,resource) and now<row[3] and not row[4])

    def authorised(self,d,gid,actor,digest,expiry,now=100):
        i=d.execute("SELECT resource,digest,developer,reviewer,expiry FROM intents WHERE id='patch'").fetchone()
        return bool(i and i[1]==digest and i[2]!=i[3] and now<min(i[4],expiry)
                    and self.valid(d,"d","developer",i[2],i[0],now)
                    and self.valid(d,"r","reviewer",i[3],i[0],now)
                    and self.valid(d,gid,"executor",actor,i[0],now))

    def mutate(self,op,fault=None):
        with transaction(self.db,True) as d:
            if d.execute("SELECT 1 FROM requests WHERE id=?",(op,)).fetchone():
                return
            if op=="queue":
                if not self.authorised(d,"e","exec",DIGEST,200):
                    raise GateError("not authorized")
                d.execute("INSERT INTO outbox VALUES (?,?,?,?,?,?)",("patch",DIGEST,"e","exec",200,"pending"))
            else:
                d.execute("UPDATE grants SET revoked=1 WHERE id='e'")
            d.execute("INSERT INTO requests VALUES (?,?)",(op,op))
            crash_at("before-broker-commit",fault)
        crash_at("after-broker-commit",fault)

    def dispatch(self,fault=None):
        with transaction(self.db,True) as d:
            row=d.execute("SELECT digest,grantid,actor,expiry,state FROM outbox WHERE id='patch'").fetchone()
            if row[4]!="pending":
                return row[4]
            with transaction(self.sink,True) as s:
                existing=s.execute("SELECT digest FROM effects WHERE id='patch'").fetchone()
                if existing and not self.weak:
                    assert existing[0]==row[0]
                    status="delivered"
                elif self.authorised(d,row[1],row[2],row[0],row[3]):
                    s.execute("INSERT INTO effects(id,digest) VALUES (?,?)",("patch",row[0]))
                    crash_at("before-sink-commit",fault)
                    status="delivered"
                else:
                    status="cancelled"
            crash_at("after-sink-commit",fault)
            d.execute("UPDATE outbox SET state=? WHERE id='patch'",(status,))
            crash_at("before-ack-commit",fault)
        crash_at("after-broker-commit",fault)
        return status

    def count(self):
        with transaction(self.sink) as d:
            return d.execute("SELECT count(*) FROM effects").fetchone()[0]


def base_worker(folder,weak,op,fault):
    b=Conventional(folder,weak)
    if op=="dispatch": b.dispatch(fault)
    else: b.mutate(op,fault)


def base_case(folder,name,op,fault,weak=False):
    b=Conventional(folder,weak)
    if op!="queue": b.mutate("queue")
    if op=="revoked-delivery": b.mutate("revoke")
    actual="dispatch" if op=="revoked-delivery" else op
    code=run_child(base_worker,(str(folder),weak,actual,fault))
    b=Conventional(folder,weak); pre=b.count()
    if op in ("queue","revoke"):
        with transaction(b.db) as d:
            committed=bool(d.execute("SELECT 1 FROM requests WHERE id=?",(op,)).fetchone())
        assert committed==(fault=="after-broker-commit")
        b.mutate(op)
    state=b.dispatch(); assert b.dispatch()==state
    expected=0 if op in ("revoke","revoked-delivery") else 1
    assert code==(73 if fault else 0)
    if not weak: assert b.count()==expected
    return {"case":name,"exit":code,"effects_before_retry":pre,"effects":b.count(),
            "state":state,"expected_effects":expected}


def performance(folder,n):
    f=Fixture(folder)
    # Count exactly n commands on a fresh realm; fixture evidence setup excluded.
    b=Broker(f.folder/"perf.db",f.cfg,f.keys["witness"],lambda:100)
    for i in range(n):
        c=command(f.keys["root"],f.cfg,b.status(),str(i),"grant",{"id":str(i),
            "subject":public(f.keys["dev"]),"role":"developer","resource":"repo","until":300},200)
        b.submit(c)
    start=time.perf_counter_ns(); snap,reads=b.measured_status(); hot=time.perf_counter_ns()-start
    start=time.perf_counter_ns(); result=b.audit(); full=time.perf_counter_ns()-start
    with transaction(b.path) as d:
        event_bytes=d.execute("SELECT sum(length(CAST(event AS BLOB))) FROM events").fetchone()[0]
    return {"commands":n,"hot_status_ns":hot,"full_audit_ns":full,"hot_history_reads":reads,
            "audit_events":result["events_verified"],"snapshot_bytes":len(canonical(b.checkpoint())),
            "event_bytes":event_bytes,"revision":snap["revision"]}


# Supplemental decision comparison, specified after first fault matrix execution.
# Conventional baseline uses already authenticated actor labels; signature
# verification and evidence provenance are not part of this comparator.
def decisions(folder):
    rows=[]
    for name in ("valid","wrong-actor","wrong-role","wrong-digest","expired-command","expired-approval","revoked"):
        f=Fixture(folder/("z-"+name))
        b=Conventional(folder/("b-"+name))
        who,gid,digest,deadline="exec","e",DIGEST,200
        now=100
        if name=="wrong-actor": who="new"
        elif name=="wrong-role": who,gid="dev","d"
        elif name=="wrong-digest": digest="f"*64
        elif name=="expired-command": deadline=100
        elif name=="expired-approval": now=180
        elif name=="revoked":
            f.b.submit(f.revoke()); b.mutate("revoke")
        f.now=now
        c=f.cmd(who,"queue",{"grant":gid,"intent":"patch","digest":digest},deadline)
        try: f.b.submit(c); z=True
        except GateError: z=False
        with transaction(b.db) as db:
            conventional=b.authorised(db,gid,who,digest,deadline,now)
        rows.append({"case":name,"expected":name=="valid","zenforge":z,"conventional":conventional})
    return rows


def trial():
    with tempfile.TemporaryDirectory() as d:
        root=Path(d)
        z=[zen_case(root/("z-"+n),n,o,f) for n,o,f in PHASES]
        b=[base_case(root/("b-"+n),n,o,f) for n,o,f in PHASES]
        weak=base_case(root/"weak","sink-after","dispatch","after-sink-commit",True)
        perf=[performance(root/("perf-"+str(n)),n) for n in (10,50)]
        decisions_rows=decisions(root)
    mismatches=sum((x["effects"],x["state"],x["exit"],x["effects_before_retry"])!=
                   (y["effects"],y["state"],y["exit"],y["effects_before_retry"]) for x,y in zip(z,b))
    errors={k:{"false_accept":sum(r[k] and not r["expected"] for r in decisions_rows),
               "false_reject":sum(not r[k] and r["expected"] for r in decisions_rows)} for k in ("zenforge","conventional")}
    return {"zenforge":z,"strong":b,"weak":weak,"matched_mismatches":mismatches,"performance":perf,
            "decision_rows":decisions_rows,"decision_errors":errors}


if __name__=="__main__":
    r=trial()
    print(json.dumps(r,indent=2))
    assert r["matched_mismatches"]==0 and r["weak"]["effects"]==2
    assert all(v=={"false_accept":0,"false_reject":0} for v in r["decision_errors"].values())
