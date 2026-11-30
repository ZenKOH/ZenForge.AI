"""Installed synthetic demonstration; no real agent or repository changes."""
import argparse
import json
import tempfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .authority import public
from .integrity import IntegrityEngine, hash_value
from .transactional import Broker, Sink, ProposalAdapter, trust, command


def demo():
    root,witness,sinkkey,dev,review,executor=[Ed25519PrivateKey.generate() for _ in range(6)]
    cfg=trust("demo",public(root),public(witness),public(sinkkey))
    with tempfile.TemporaryDirectory() as tmp:
        p=Path(tmp); clock=lambda:100
        b=Broker(p/"broker.db",cfg,witness,clock)
        sink=Sink(p/"sink.db",cfg,sinkkey,clock)
        counter=0
        def cmd(key,op,args):
            nonlocal counter
            counter+=1
            return command(key,cfg,b.status(),str(counter),op,args,200)
        for gid,key,role in (("d",dev,"developer"),("r",review,"reviewer"),("e",executor,"executor")):
            b.submit(cmd(root,"grant",{"id":gid,"subject":public(key),"role":role,"resource":"demo","until":200}))
        v2=IntegrityEngine(p/"evidence.db")
        run=v2.start("software-development","Synthetic proposal")["run"]
        f=p/"brief.txt"; f.write_text("synthetic reviewed brief")
        v2.record(run,0,"intent","brief",f,"reviewer","pass")
        v2.approve(run,1,"intent","reviewer",True)
        action={"kind":"record-proposal","label":"example.py","text":"# synthetic proposal"}
        dg=hash_value(action)
        b.submit(cmd(root,"publish",{"resource":"demo","bundle":v2.export(run),"checkpoint":v2.checkpoint(run),"stage":"intent","digest":dg}))
        b.submit(cmd(dev,"submit",{"grant":"d","intent":"patch","resource":"demo","action":action}))
        b.submit(cmd(review,"approve",{"grant":"r","intent":"patch","digest":dg,"until":180}))
        adapter=ProposalAdapter(b,sink)
        adapter.enqueue(cmd(executor,"queue",{"grant":"e","intent":"patch","digest":dg}))
        result=adapter.deliver("patch")
        return {"state":result["state"],"effects":sink.count(),"audit":b.audit(),"external_execution":False}


def main():
    p=argparse.ArgumentParser(description="ZenForge v0.4 local transactional proposal demo")
    p.add_argument("operation",choices=["demo"])
    p.parse_args()
    print(json.dumps(demo(),indent=2))


if __name__=="__main__":
    main()
