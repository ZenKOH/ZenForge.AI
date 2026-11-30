"""Synthetic integration fixtures. No model inference in this module."""
import tempfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from zenforge.authority import public
from zenforge.engine import GateError
from zenforge.integrity import IntegrityEngine, hash_value
from zenforge.transactional import Broker, trust, command
from zenforge.integrated import CodingSink, manifest, artifact, action_for
from zenforge.coding import DockerRunner, sha, git
from benchmarks.coding_tasks import fixture, diff, TASKS


class IntegratedFixture:
    def __init__(self,folder,repo,base,verifier,patch,spec,runner,session=None):
        self.folder=Path(folder); self.folder.mkdir(parents=True,exist_ok=True)
        self.repo=Path(repo); self.base=base; self.patch=patch
        self.keys={n:Ed25519PrivateKey.generate() for n in ("root","witness","sink","dev","review","exec")}
        self.cfg=trust("coding",*(public(self.keys[n]) for n in ("root","witness","sink")))
        self.now=100
        self.b=Broker(self.folder/"broker.db",self.cfg,self.keys["witness"],lambda:self.now)
        self.sink=CodingSink(self.folder/"sink.db",self.cfg,self.keys["sink"],self.folder/"coding.db",lambda:self.now)
        self.counter=0
        self.m=manifest(repo,base,"patch",spec,patch,["solution.py"],Path(verifier).read_bytes(),runner,session or sha(b"deterministic fixture"))
        self.a=artifact(self.m,spec,patch,Path(verifier).read_bytes())
        self.digest=self.sink.register("patch",self.a)
        for gid,who,role in (("d","dev","developer"),("r","review","reviewer"),("e","exec","executor")):
            self.apply("root","grant",{"id":gid,"subject":public(self.keys[who]),"role":role,"resource":"repo","until":300})
        v2=IntegrityEngine(self.folder/"evidence.db")
        run=v2.start("software-development","Review exact coding manifest")["run"]
        review=self.folder/"manifest.txt"
        review.write_text(action_for(self.m)["text"],encoding="utf-8")
        v2.record(run,0,"intent","brief",review,"synthetic-reviewer","pass")
        v2.approve(run,1,"intent","synthetic-reviewer",True)
        self.apply("root","publish",{"resource":"repo","bundle":v2.export(run),"checkpoint":v2.checkpoint(run),"stage":"intent","digest":self.digest})
        self.apply("dev","submit",{"grant":"d","intent":"patch","resource":"repo","action":action_for(self.m)})
        self.apply("review","approve",{"grant":"r","intent":"patch","digest":self.digest,"until":180})
        self.apply("exec","queue",{"grant":"e","intent":"patch","digest":self.digest})

    def cmd(self,who,op,args):
        self.counter+=1
        return command(self.keys[who],self.cfg,self.b.status(),str(self.counter),op,args,200)

    def apply(self,who,op,args):
        return self.b.submit(self.cmd(who,op,args))

    def dispatch(self,fault=None):
        return self.b.dispatch("patch",self.sink,fault)

    def revoke(self):
        return self.apply("root","revoke",{"grant":"e"})


def fixture_case(folder,image,variant="correct"):
    p=Path(folder); p.mkdir(parents=True)
    repo,base,verifier=fixture(p/"task","clamp")
    patch=diff(TASKS["clamp"]["original"],TASKS["clamp"][variant])
    return IntegratedFixture(p/"authority",repo,base,verifier,patch,"Clamp value inclusively",DockerRunner(image))
