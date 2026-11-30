"""v0.5 opt-in local coding governance. No remote writes, host shell or model API.

Trust the operator, Git repository/configuration, local Git/Docker executables,
verifier and pinned local image. The sandbox is a constrained Docker container,
not protection against a compromised host, daemon or image.
"""
import fcntl
import hashlib
import json
import os
import re
import selectors
import shutil
import sqlite3
import subprocess
import tempfile
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from .engine import GateError
from .integrity import canonical, hash_value, strict_json

MAX_PATCH=65536
MAX_TREE=2*1024*1024
MAX_OUTPUT=65536
MAX_FILE=512*1024
HEX=re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
IMAGE=re.compile(r"sha256:[0-9a-f]{64}")
PART=re.compile(r"[A-Za-z0-9_.-]+")


class Blocked(GateError):
    """A required execution capability is unavailable."""


def sha(data):
    return hashlib.sha256(data).hexdigest()


def env():
    return {"PATH":os.defpath+os.pathsep+"/usr/local/bin","LANG":"C","LC_ALL":"C",
            "GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":os.devnull,
            "GIT_TERMINAL_PROMPT":"0","GIT_OPTIONAL_LOCKS":"0","GIT_NO_REPLACE_OBJECTS":"1"}


def git(repo,*args,data=None):
    argv=["git","-c","core.hooksPath="+os.devnull,"-c","core.fsmonitor=false",
          "-c","core.attributesFile="+os.devnull,"-c","core.autocrlf=false",
          "-C",str(repo),*args]
    try:
        r=subprocess.run(argv,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                         env=env(),timeout=30,check=False)
    except (OSError,subprocess.TimeoutExpired) as exc:
        raise Blocked("Git unavailable or timed out") from exc
    if r.returncode:
        raise GateError("Git rejected operation: "+r.stderr[:1024].decode("utf-8","replace"))
    return r.stdout


def path_ok(path):
    if not isinstance(path,str) or not path or len(path)>240:
        return False
    parts=path.split("/")
    return all(PART.fullmatch(p) and p not in (".","..") and p.lower()!=".git" for p in parts)


def allowed_path(path):
    if not path_ok(path):
        return False
    parts=path.lower().split("/")
    return not any(p.startswith(".") or p in ("tests","test","agents.md","conftest.py","pyproject.toml",
                         "setup.py","setup.cfg","tox.ini","makefile","dockerfile","requirements.txt")
                   or p.startswith("test_") or p.endswith("_test.py") for p in parts)


def tree(repo,rev):
    result={}
    folded={}
    for row in git(repo,"ls-tree","-rz","--full-tree",rev).split(b"\0"):
        if not row:
            continue
        meta,path=row.split(b"\t",1)
        mode,kind,oid=meta.decode("ascii").split(" ")
        name=path.decode("utf-8","strict")
        # Common tracked dotfiles are read-only, but refuse obvious secret files.
        parts=name.lower().split("/")
        secret=any(p==".env" or p.startswith(".env.") or p.endswith((".pem",".key")) for p in parts)
        if secret or not path_ok(name) or mode not in ("100644","100755") or kind!="blob":
            raise GateError("unsupported tree entry: "+name[:120])
        # Case-insensitive filesystems can alias files or directory prefixes.
        for n in range(1,len(parts)+1):
            prefix="/".join(name.split("/")[:n]); key=prefix.casefold()
            if key in folded and folded[key]!=prefix:
                raise GateError("case-folded path collision")
            folded[key]=prefix
        result[name]=(mode,oid)
    if not result or len(result)>256:
        raise GateError("empty or oversized tree")
    return result


def validate_change(before,after,allow):
    if before.keys()!=after.keys():
        raise GateError("added or deleted paths are forbidden")
    changed=sorted(k for k in before if before[k]!=after[k])
    if not changed:
        raise GateError("empty patch")
    if any(k not in allow or before[k][0]!=after[k][0] for k in changed):
        raise GateError("path or mode outside policy")
    return changed


def patch_check(patch):
    if not isinstance(patch,bytes) or not 0<len(patch)<=MAX_PATCH:
        raise GateError("patch byte budget exceeded or empty")
    if b"\x00" in patch or b"GIT binary patch" in patch or b"Binary files " in patch:
        raise GateError("binary patch prohibited")
    try:
        patch.decode("utf-8","strict")
    except UnicodeError as exc:
        raise GateError("patch must be UTF-8") from exc


def exact_base(repo,base):
    if not isinstance(base,str) or not HEX.fullmatch(base):
        raise GateError("exact full base commit required")
    if git(repo,"rev-parse","--verify",base+"^{commit}").decode().strip()!=base:
        raise GateError("base is not an exact commit")


@contextmanager
def worktree(repo,base):
    exact_base(repo,base)
    with tempfile.TemporaryDirectory(prefix="zenforge-worktree-") as tmp:
        path=Path(tmp)/"checkout"
        git(repo,"worktree","add","--detach","--no-checkout",str(path),base)
        try:
            git(path,"read-tree",base)
            yield path
        finally:
            git(repo,"worktree","remove","--force",str(path))


def export_tree(repo,entries,folder):
    """Export exact blobs, no checkout filters, git metadata, symlinks or archive attributes."""
    folder.mkdir(mode=0o755)
    total=0
    for name,(mode,oid) in sorted(entries.items()):
        size=int(git(repo,"cat-file","-s",oid))
        total+=size
        if size>MAX_FILE or total>MAX_TREE:
            raise GateError("candidate tree byte budget exceeded")
        data=git(repo,"cat-file","blob",oid)
        if len(data)!=size or b"\x00" in data:
            raise GateError("unsupported binary or mismatched blob")
        try:
            data.decode("utf-8","strict")
        except UnicodeError as exc:
            raise GateError("candidate blobs must be UTF-8") from exc
        p=folder/name
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(data)
        p.chmod(0o644)
    for p in folder.rglob("*"):
        if p.is_dir():
            p.chmod(0o755)


def runtime_probe():
    return {"executables":{x:bool(shutil.which(x)) for x in ("git","docker","codex","claude","aider","ollama")},
            "credential_presence":{k:bool(os.environ.get(k)) for k in ("OPENAI_API_KEY","ANTHROPIC_API_KEY","GITHUB_TOKEN","HF_TOKEN")},
            "model_calls":0,"model_tokens":None,"model_cost_usd":0,
            "live_agent_comparison":"BLOCKED: no authorised model runtime configured in experiment"}


class DockerRunner:
    """No pull, no network, no host credentials, no writable host mounts."""
    def __init__(self,image,timeout=20,output_limit=MAX_OUTPUT,memory_mb=256,cpus=1,pids=64):
        if not isinstance(image,str) or not IMAGE.fullmatch(image):
            raise GateError("immutable local Docker image ID required")
        if type(timeout) is not int or not 1<=timeout<=120 or type(output_limit) is not int or not 1024<=output_limit<=MAX_OUTPUT:
            raise GateError("invalid time/output budget")
        if type(memory_mb) is not int or not 64<=memory_mb<=1024 or type(cpus) is not int or not 1<=cpus<=2 or type(pids) is not int or not 16<=pids<=128:
            raise GateError("invalid resource budget")
        self.image=image; self.timeout=timeout; self.output_limit=output_limit
        self.memory_mb=memory_mb; self.cpus=cpus; self.pids=pids

    def policy(self):
        return {"image":self.image,"timeout":self.timeout,"output_limit":self.output_limit,
                "memory_mb":self.memory_mb,"cpus":self.cpus,"pids":self.pids}

    def _control(self,*args):
        try:
            return subprocess.run(["docker",*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                                  env=env(),timeout=10,check=False)
        except (OSError,subprocess.TimeoutExpired) as exc:
            raise Blocked("Docker daemon or command unavailable") from exc

    def run(self,source,argv,verifier=None):
        if (not isinstance(argv,(tuple,list)) or not argv or len(argv)>32
                or not all(isinstance(x,str) and 0<len(x)<=4096 and "\x00" not in x for x in argv)
                or not argv[0].startswith("/")):
            raise GateError("operator-configured absolute executable and argv required")
        source=Path(source).resolve()
        if not source.is_dir() or "," in str(source):
            raise GateError("invalid source mount")
        r=self._control("image","inspect","--format","{{.Id}}",self.image)
        if r.returncode or r.stdout.decode().strip()!=self.image:
            raise Blocked("pinned local Docker image unavailable")
        name="zenforge-"+uuid.uuid4().hex
        cmd=["docker","run","--rm","--name",name,"--pull=never","--network=none",
             "--read-only","--log-driver=none","--cap-drop=ALL","--security-opt=no-new-privileges",
             "--user=65534:65534","--pids-limit",str(self.pids),"--memory",str(self.memory_mb)+"m",
             "--memory-swap",str(self.memory_mb)+"m","--cpus",str(self.cpus),
             "--ulimit","nofile=128:128","--tmpfs","/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777",
             "--env","HOME=/tmp","--env","PYTHONDONTWRITEBYTECODE=1",
             "--workdir","/src","--mount","type=bind,src="+str(source)+",dst=/src,readonly"]
        if verifier is not None:
            verifier=Path(verifier).resolve()
            if not verifier.is_file() or "," in str(verifier):
                raise GateError("invalid trusted verifier mount")
            cmd+=["--mount","type=bind,src="+str(verifier)+",dst=/check.py,readonly"]
        cmd+=["--entrypoint",argv[0],self.image,*argv[1:]]
        start=time.monotonic()
        out=bytearray(); reason=None; rc=None
        try:
            p=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT,env=env(),start_new_session=True)
        except OSError as exc:
            raise Blocked("Docker executable unavailable") from exc
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(p.stdout,selectors.EVENT_READ)
                while True:
                    left=self.timeout-(time.monotonic()-start)
                    if left<=0:
                        reason="timeout"; break
                    ready=sel.select(min(left,0.1))
                    if ready:
                        chunk=os.read(p.stdout.fileno(),4096)
                        if not chunk:
                            rc=p.wait(timeout=max(0.1,left)); break
                        remaining=self.output_limit-len(out)
                        out.extend(chunk[:remaining])
                        if len(chunk)>remaining:
                            reason="output-limit"; break
                    elif p.poll() is not None:
                        continue
        except subprocess.TimeoutExpired:
            reason="timeout"
        finally:
            if p.poll() is None:
                p.kill()
            p.wait(timeout=5)
            p.stdout.close()
            if reason is not None:
                self._control("rm","-f",name)
        if rc==125:
            raise Blocked("Docker refused restricted container: "+bytes(out[:512]).decode("utf-8","replace"))
        return {"status":reason or ("pass" if rc==0 else "fail"),"returncode":rc,
                "elapsed_ms":round((time.monotonic()-start)*1000,3),
                "output_bytes":len(out),"output_sha256":sha(bytes(out)),
                "output":bytes(out).decode("utf-8","replace"),"raw":bytes(out)}


class OfflineAgent:
    """Opt-in adapter for an operator-provisioned offline real agent image.

    Agent must emit a UTF-8 unified diff on stdout. No model is supplied or called
    by this module. All output remains untrusted and must pass the patch gate.
    """
    def __init__(self,runner,argv):
        if type(runner) is not DockerRunner:
            raise GateError("restricted runner required")
        self.runner=runner; self.argv=tuple(argv)

    def propose(self,repo,base):
        exact_base(repo,base)
        with tempfile.TemporaryDirectory(prefix="zenforge-agent-") as tmp:
            src=Path(tmp)/"source"
            export_tree(repo,tree(repo,base),src)
            result=self.runner.run(src,self.argv)
        if result["status"]!="pass":
            raise GateError("offline agent execution failed: "+result["status"])
        patch_check(result["raw"])
        return result["raw"],{k:v for k,v in result.items() if k not in ("raw","output")}


def candidate_commit(wt,tree_id,base,task):
    e=env()
    e.update({"GIT_AUTHOR_NAME":"ZenForge","GIT_AUTHOR_EMAIL":"zenforge@invalid",
              "GIT_COMMITTER_NAME":"ZenForge","GIT_COMMITTER_EMAIL":"zenforge@invalid",
              "GIT_AUTHOR_DATE":"2000-01-01T00:00:00+00:00","GIT_COMMITTER_DATE":"2000-01-01T00:00:00+00:00"})
    r=subprocess.run(["git","-c","core.hooksPath="+os.devnull,"-c","commit.gpgSign=false",
                      "-C",str(wt),"commit-tree",tree_id,"-p",base],
                     input=("ZenForge candidate "+task+"\n").encode(),stdout=subprocess.PIPE,
                     stderr=subprocess.PIPE,env=e,timeout=30)
    if r.returncode:
        raise GateError("candidate commit rejected")
    return r.stdout.decode().strip()


class GovernedCoding:
    """Persistent, restartable patch task ledger; immutable candidate only."""
    def __init__(self,ledger):
        self.ledger=Path(ledger).resolve()
        self.ledger.parent.mkdir(parents=True,exist_ok=True)
        self.lock=self.ledger.with_suffix(self.ledger.suffix+".lock")
        with self._locked(),sqlite3.connect(self.ledger) as d:
            d.execute("CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY,request TEXT NOT NULL,result TEXT)")
            d.execute("CREATE TABLE IF NOT EXISTS attempts(id INTEGER PRIMARY KEY,task TEXT NOT NULL,status TEXT NOT NULL,result TEXT)")

    @contextmanager
    def _locked(self):
        with self.lock.open("a") as f:
            fcntl.flock(f,fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(f,fcntl.LOCK_UN)

    def history(self,task):
        with self._locked(),sqlite3.connect(self.ledger) as d:
            return [{"attempt":a,"status":s,"result":strict_json(r) if r else None}
                    for a,s,r in d.execute("SELECT id,status,result FROM attempts WHERE task=? ORDER BY id",(task,))]

    def run(self,task,repo,base,patch,allow,verifier,runner,crash=False):
        if not isinstance(task,str) or not PART.fullmatch(task) or len(task)>80:
            raise GateError("invalid task id")
        repo=Path(repo).resolve(); verifier=Path(verifier).resolve()
        if not isinstance(allow,(tuple,list)) or not allow or not all(allowed_path(p) for p in allow) or len(set(allow))!=len(allow):
            raise GateError("invalid scoped path policy")
        if type(runner) is not DockerRunner:
            raise GateError("restricted runner required")
        if not isinstance(patch,bytes) or not verifier.is_file():
            raise GateError("patch bytes and trusted verifier required")
        with verifier.open("rb") as f:
            check_bytes=f.read(MAX_FILE+1)
        if not 0<len(check_bytes)<=MAX_FILE:
            raise GateError("verifier byte budget exceeded")
        req={"repo":str(repo),"base":base,"patch_sha256":sha(patch),"patch_bytes":len(patch),
             "allow":sorted(allow),"verifier_sha256":sha(check_bytes),"runner":runner.policy()}
        start=time.monotonic()
        with self._locked():
            with sqlite3.connect(self.ledger) as d:
                old=d.execute("SELECT request,result FROM tasks WHERE id=?",(task,)).fetchone()
                if old and strict_json(old[0])!=req:
                    raise GateError("task id bound to different request")
                if old and old[1]:
                    result=strict_json(old[1])
                    # Do not trust a dangling candidate whose object was garbage-collected.
                    git(repo,"cat-file","-e",result["candidate"]+"^{commit}")
                    if git(repo,"rev-parse",result["candidate"]+"^{tree}").decode().strip()!=result["tree"] or git(repo,"rev-parse",result["candidate"]+"^").decode().strip()!=base:
                        raise GateError("candidate identity mismatch")
                    return {**result,"reused":True}
                d.execute("INSERT OR IGNORE INTO tasks VALUES (?,?,NULL)",(task,canonical(req).decode()))
                d.execute("UPDATE attempts SET status='interrupted' WHERE task=? AND status='running'",(task,))
                attempt=d.execute("INSERT INTO attempts(task,status) VALUES (?,'running')",(task,)).lastrowid
            result={"task":task,"base":base,"patch_bytes":len(patch),"patch_sha256":sha(patch),
                    "status":"rejected","candidate":None,"model_calls":0,"model_tokens":None,"model_cost_usd":0}
            try:
                patch_check(patch)
                exact_base(repo,base)
                before=tree(repo,base)
                if not set(allow)<=set(before):
                    raise GateError("allowed path not present in base")
                with worktree(repo,base) as wt:
                    git(wt,"apply","--cached","--check","-",data=patch)
                    git(wt,"apply","--cached","-",data=patch)
                    tree_id=git(wt,"write-tree").decode().strip()
                    after=tree(wt,tree_id)
                    result["changed"]=validate_change(before,after,set(allow))
                    with tempfile.TemporaryDirectory(prefix="zenforge-verify-") as tmp:
                        folder=Path(tmp)
                        src=folder/"source"; export_tree(wt,after,src)
                        check_file=folder/"verify.py"; check_file.write_bytes(check_bytes); check_file.chmod(0o644)
                        verification=runner.run(src,["/usr/local/bin/python","-I","-B","/check.py","/src"],check_file)
                        result["verification"]={k:v for k,v in verification.items() if k!="raw"}
                    if verification["status"]!="pass":
                        raise GateError("independent verifier did not pass: "+verification["status"])
                    result["candidate"]=candidate_commit(wt,tree_id,base,task)
                    result["tree"]=tree_id
                    result["status"]="accepted"
                if crash:
                    os._exit(75)
            except Blocked as exc:
                result.update(status="blocked",candidate=None,reason=str(exc))
            except (GateError,UnicodeError,ValueError,OSError,subprocess.TimeoutExpired) as exc:
                result.update(status="rejected",candidate=None,reason=str(exc))
            result["elapsed_ms"]=round((time.monotonic()-start)*1000,3)
            with sqlite3.connect(self.ledger) as d:
                d.execute("UPDATE attempts SET status=?,result=? WHERE id=?",
                          (result["status"],canonical(result).decode(),attempt))
                if result["status"]=="accepted":
                    d.execute("UPDATE tasks SET result=? WHERE id=?",(canonical(result).decode(),task))
            return result
