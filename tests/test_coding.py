import multiprocessing as mp
import os
import tempfile
import unittest
from pathlib import Path

from benchmarks.coding_tasks import fixture, diff, TASKS, trial
from zenforge.coding import (GovernedCoding,DockerRunner,OfflineAgent,git,tree,
                             patch_check,allowed_path,GateError,MAX_PATCH)

FAKE="sha256:"+"0"*64


def crash_worker(ledger,repo,base,patch,verifier,image):
    GovernedCoding(ledger).run("crash",repo,base,patch,["solution.py"],verifier,
                               DockerRunner(image),crash=True)


class CodingTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.repo,self.base,self.verifier=fixture(self.root/"fixture","clamp")
        self.g=GovernedCoding(self.root/"ledger.db")
        self.runner=DockerRunner(FAKE)
        self.patch=diff(TASKS["clamp"]["original"],TASKS["clamp"]["correct"])

    def run_patch(self,task,patch):
        return self.g.run(task,self.repo,self.base,patch,["solution.py"],self.verifier,self.runner)

    def test_scope_and_budget(self):
        for p in ("../x","/tmp/x","tests/x","AGENTS.md",".git/config","test_a.py","a/../b","a/.hidden"):
            self.assertFalse(allowed_path(p),p)
        for p in (b"",b"a"*(MAX_PATCH+1),b"\x00",b"GIT binary patch"):
            with self.assertRaises(GateError): patch_check(p)
        for image in ("python:3.12","sha256:xyz"):
            with self.assertRaises(GateError): DockerRunner(image)

    def test_protected_paths_and_traversal(self):
        protected=diff("protected fixture; not the independent verifier\n","changed\n","tests/protected.txt")
        traversal=diff("a\n","b\n","../outside")
        for n,p in (("protected",protected),("traversal",traversal),("empty",b""),("oversize",b"x"*(MAX_PATCH+1))):
            r=self.run_patch(n,p)
            self.assertEqual(r["status"],"rejected",r)
            self.assertIsNone(r["candidate"])
        self.assertEqual(git(self.repo,"rev-parse","HEAD").decode().strip(),self.base)
        self.assertFalse(git(self.repo,"status","--porcelain"))

    def test_mode_and_symlink_rejected(self):
        mode=b"diff --git a/solution.py b/solution.py\nold mode 100644\nnew mode 100755\n"
        self.assertEqual(self.run_patch("mode",mode)["status"],"rejected")
        (self.repo/"link").symlink_to("solution.py")
        git(self.repo,"add","link")
        git(self.repo,"-c","user.name=Fixture","-c","user.email=fixture@invalid","commit","-qm","symlink")
        with self.assertRaises(GateError): tree(self.repo,git(self.repo,"rev-parse","HEAD").decode().strip())

    def test_tracked_config_is_read_only_and_secrets_refused(self):
        (self.repo/".gitignore").write_text("*.pyc\n")
        git(self.repo,"add","--",".gitignore")
        git(self.repo,"-c","user.name=Fixture","-c","user.email=fixture@invalid","commit","-qm","config")
        base=git(self.repo,"rev-parse","HEAD").decode().strip()
        self.assertIn(".gitignore",tree(self.repo,base))
        self.assertFalse(allowed_path(".gitignore"))
        r=self.g.run("config",self.repo,base,diff("*.pyc\n","*.tmp\n",".gitignore"),
                     ["solution.py"],self.verifier,self.runner)
        self.assertEqual(r["status"],"rejected")
        (self.repo/".env").write_text("SYNTHETIC_ONLY=fixture\n")
        git(self.repo,"add","--",".env")
        git(self.repo,"-c","user.name=Fixture","-c","user.email=fixture@invalid","commit","-qm","synthetic secret")
        with self.assertRaises(GateError):
            tree(self.repo,git(self.repo,"rev-parse","HEAD").decode().strip())

    def test_path_addition_deletion_and_rename(self):
        patches={
            "add":b"diff --git a/new.py b/new.py\nnew file mode 100644\n--- /dev/null\n+++ b/new.py\n@@ -0,0 +1 @@\n+pass\n",
            "delete":b"diff --git a/solution.py b/solution.py\ndeleted file mode 100644\n--- a/solution.py\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-def solve(x, lo, hi):\n-    return x\n",
            "rename":b"diff --git a/solution.py b/renamed.py\nsimilarity index 100%\nrename from solution.py\nrename to renamed.py\n"
        }
        for name,p in patches.items():
            self.assertEqual(self.run_patch(name,p)["status"],"rejected")

    def test_fail_closed_and_request_binding(self):
        r=self.run_patch("blocked",self.patch)
        self.assertEqual(r["status"],"blocked",r)
        self.assertIsNone(r["candidate"])
        self.assertEqual(self.g.history("blocked")[0]["status"],"blocked")
        with self.assertRaises(GateError):
            self.run_patch("blocked",b"bad")
        r2=GovernedCoding(self.root/"ledger.db").run("blocked",self.repo,self.base,self.patch,
                                                  ["solution.py"],self.verifier,self.runner)
        self.assertEqual(r2["status"],"blocked")
        self.assertEqual(len(self.g.history("blocked")),2)

    @unittest.skipUnless(os.environ.get("ZENFORGE_TEST_IMAGE"),"pinned Docker image unavailable")
    def test_candidate_and_crash_recovery(self):
        image=os.environ["ZENFORGE_TEST_IMAGE"]
        p=mp.get_context("spawn").Process(target=crash_worker,args=(str(self.root/"ledger.db"),
            str(self.repo),self.base,self.patch,str(self.verifier),image))
        p.start(); p.join(45)
        if p.is_alive(): p.kill(); p.join(); self.fail("crash child timeout")
        self.assertEqual(p.exitcode,75); p.close()
        unreachable=git(self.repo,"fsck","--no-reflogs","--unreachable").decode().splitlines()
        preexisting={line.split()[-1] for line in unreachable if line.startswith("unreachable commit ")}
        self.assertTrue(preexisting)
        r=self.g.run("crash",self.repo,self.base,self.patch,["solution.py"],self.verifier,DockerRunner(image))
        self.assertEqual(r["status"],"accepted",r)
        self.assertIn(r["candidate"],preexisting)
        self.assertEqual([x["status"] for x in self.g.history("crash")],["interrupted","accepted"])
        r2=self.g.run("crash",self.repo,self.base,self.patch,["solution.py"],self.verifier,DockerRunner(image))
        self.assertEqual(r2["candidate"],r["candidate"]); self.assertTrue(r2["reused"])
        self.assertEqual(git(self.repo,"rev-parse","HEAD").decode().strip(),self.base)
        self.assertFalse(git(self.repo,"status","--porcelain"))

    @unittest.skipUnless(os.environ.get("ZENFORGE_TEST_IMAGE"),"pinned Docker image unavailable")
    def test_offline_adapter_fixture_not_agent(self):
        # Real sandbox process, deterministic patch emitter; explicitly not a model.
        runner=DockerRunner(os.environ["ZENFORGE_TEST_IMAGE"])
        a=OfflineAgent(runner,["/usr/local/bin/python","-I","-B","-c",
                              "import sys;sys.stdout.buffer.write("+repr(self.patch)+")"])
        patch,record=a.propose(self.repo,self.base)
        self.assertEqual(patch,self.patch); self.assertEqual(record["status"],"pass")

    @unittest.skipUnless(os.environ.get("ZENFORGE_TEST_IMAGE"),"pinned Docker image unavailable")
    def test_outer_runner_timeout_and_output_limit(self):
        image=os.environ["ZENFORGE_TEST_IMAGE"]
        src=self.root/"source"; src.mkdir(mode=0o755)
        r=DockerRunner(image,timeout=2).run(src,["/usr/local/bin/python","-I","-B","-c","import time;time.sleep(30)"])
        self.assertEqual(r["status"],"timeout",r)
        r=DockerRunner(image,output_limit=1024).run(src,["/usr/local/bin/python","-I","-B","-c","print('x'*8192)"])
        self.assertEqual(r["status"],"output-limit",r)
        self.assertEqual(r["output_bytes"],1024)

    def test_fixture_benchmark(self):
        r=trial()
        self.assertEqual(len(r["rows"]),9)
        self.assertEqual(r["outcome_mismatches"],0)
        self.assertTrue(all(v=={"false_accept":0,"false_reject":0} for v in r["errors"].values()))
        if r["isolation"]["status"]=="pass": self.assertEqual(r["matched_executed"],9)
        else: self.assertEqual(r["isolation"]["status"],"blocked")
