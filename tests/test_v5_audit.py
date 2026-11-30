import tempfile
import unittest
from pathlib import Path
from benchmarks.coding_tasks import fixture, diff, TASKS
from zenforge.coding import git, tree, GovernedCoding, DockerRunner, OfflineAgent
from zenforge.engine import GateError

class AuditV5(unittest.TestCase):
    def test_replace_ref_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            repo,base,verifier=fixture(Path(d)/"f","clamp")
            before=tree(repo,base)
            (repo/"solution.py").write_text("changed\n")
            git(repo,"add","solution.py")
            git(repo,"-c","user.name=Fixture","-c","user.email=fixture@invalid","commit","-qm","other")
            other=git(repo,"rev-parse","HEAD").decode().strip()
            git(repo,"replace",base,other)
            self.assertEqual(tree(repo,base),before)

    def test_casefold_collision(self):
        with tempfile.TemporaryDirectory() as d:
            repo,base,verifier=fixture(Path(d)/"f","clamp")
            # Construct collision in index even on case-insensitive filesystems.
            oid=tree(repo,base)["solution.py"][1]
            git(repo,"update-index","--add","--cacheinfo","100644",oid,"SOLUTION.py")
            with self.assertRaises(GateError): tree(repo,git(repo,"write-tree").decode().strip())

    def test_invalid_policy_and_runner(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); repo,base,verifier=fixture(p/"f","clamp")
            runner=DockerRunner("sha256:"+"0"*64)
            g=GovernedCoding(p/"ledger.db")
            with self.assertRaises(GateError): g.run("task",repo,base,b"x",[[]],verifier,runner)
            class Unsafe(DockerRunner): pass
            with self.assertRaises(GateError): OfflineAgent(Unsafe(runner.image),["/bin/sh"])
