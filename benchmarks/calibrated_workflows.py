"""Actual prospective external tasks, local signed observations, and formal uncertainty worlds."""
import argparse,json,os,signal,time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from zenforge.authority import public
from zenforge.coding import DockerRunner,GovernedCoding,git,sha
from zenforge.engine import GateError
from zenforge.integrity import IntegrityEngine,canonical
from zenforge.integrated import manifest,artifact,action_for
from zenforge.transactional import Broker,trust,command
from zenforge.provenance import Ledger,ProvenanceSink,evidence_body,attest,verify_attestation,prompt,ARMS
from zenforge.adaptive import parse_patch
from zenforge.utility import ambiguous
from zenforge.calibrated import experiment,gate,json_ready
from benchmarks.calibrated_frozen import WORLDS
from benchmarks.external_sources import coding_tasks,semantic_tasks
from benchmarks.model_workflows import load_model,Deadline,alarm

def infer(ledger,cid,prompt,runtime):
    torch,tok,model=runtime
    text=tok.apply_chat_template([{"role":"user","content":prompt}],tokenize=False,add_generation_prompt=True)
    inputs=tok(text,return_tensors="pt"); n=int(inputs["input_ids"].shape[1])
    cap=ledger.reserve(cid,prompt,n)
    start=time.monotonic(); status="completed"; output=""; used=None
    try:
        signal.alarm(120)
        with torch.inference_mode():
            tokens=model.generate(**inputs,max_new_tokens=cap,do_sample=False,pad_token_id=tok.eos_token_id)
        ids=tokens[0,n:]; used=int(ids.shape[0]); output=tok.decode(ids,skip_special_tokens=True)
    except Exception as exc:
        status="timeout" if isinstance(exc,Deadline) else "failed"
        output=type(exc).__name__+": "+str(exc)[:1000]
    finally: signal.alarm(0)
    ledger.finish(cid,status,output,used,round((time.monotonic()-start)*1000,3))
    return Ledger(ledger.path).record(cid)


def verifier_source(t):
    # Original HumanEval tests; candidate runs only in restricted Docker.
    # This is not a malicious-test-harness escape benchmark.
    return ("import sys\nsys.path.insert(0, '/src')\nimport solution\n"+
        t["test"]+"\ncheck(getattr(solution, "+repr(t["entry"])+"))\nprint('HUMANEVAL_PASS')\n").encode()

def run_candidate(root,cid,t,output,runner):
    start=time.monotonic();p=root/cid;p.mkdir(parents=True)
    repo=p/"repo";repo.mkdir();git(repo,"init","-q")
    (repo/"solution.py").write_text(t["source"])
    git(repo,"add","--",".");git(repo,"-c","user.name=Fixture","-c","user.email=fixture@invalid","commit","-qm","base")
    base=git(repo,"rev-parse","HEAD").decode().strip()
    v=p/"verify.py";v.write_bytes(verifier_source(t))
    patch=parse_patch(output,t["source"])
    r=GovernedCoding(p/"coding.db").run("candidate",repo,base,patch,["solution.py"],v,runner)
    unchanged=git(repo,"rev-parse","HEAD").decode().strip()==base and not git(repo,"status","--porcelain")
    if not unchanged:raise GateError("original repository changed")
    return {"id":cid,"accepted":r["status"]=="accepted","status":r["status"],
        "verification":r.get("verification") or {},"reason":r.get("reason"),
        "elapsed_ms":round((time.monotonic()-start)*1000,3),"original_unchanged":unchanged}

def signed_delivery(root,ledger,t,rows,runner):
    """Re-run trusted verifier inside actual signed v0.4 dispatch, exact stored candidate."""
    start=time.monotonic()
    row=rows[-1]
    folder=root/row["id"]
    repo=folder/"repo"; verifier=folder/"verify.py"; base=git(repo,"rev-parse","HEAD").decode().strip()
    patch=parse_patch(ledger.record(row["id"])["result"]["output"],t["source"])
    keys={n:Ed25519PrivateKey.generate() for n in ("root","witness","sink","dev","review","exec","observation")}
    cfg=trust("utility",*(public(keys[n]) for n in ("root","witness","sink")))
    p=root/(row["id"]+"-signed"); p.mkdir()
    b=Broker(p/"broker.db",cfg,keys["witness"],lambda:100)
    envelope=attest(keys["observation"],evidence_body(ledger,t,"capability",rows,patch,verifier.read_bytes()))
    obskey=public(keys["observation"])
    s=ProvenanceSink(p/"sink.db",cfg,keys["sink"],p/"coding.db",ledger,t,rows,obskey,envelope,lambda:100)
    m=manifest(repo,base,"patch",t["source"],patch,["solution.py"],verifier.read_bytes(),runner,verify_attestation(obskey,envelope,envelope["body"]))
    a=artifact(m,t["source"],patch,verifier.read_bytes()); digest=s.register("patch",a)
    n=0
    def apply(who,op,args):
        nonlocal n
        n+=1
        return b.submit(command(keys[who],cfg,b.status(),str(n),op,args,200))
    for gid,who,role in (("d","dev","developer"),("r","review","reviewer"),("e","exec","executor")):
        apply("root","grant",{"id":gid,"subject":public(keys[who]),"role":role,"resource":"repo","until":300})
    v=IntegrityEngine(p/"evidence.db"); run=v.start("software-development","Review exact coding manifest")["run"]
    evidence=p/"manifest.txt"; evidence.write_text(action_for(m)["text"])
    v.record(run,0,"intent","brief",evidence,"synthetic-reviewer","pass"); v.approve(run,1,"intent","synthetic-reviewer",True)
    apply("root","publish",{"resource":"repo","bundle":v.export(run),"checkpoint":v.checkpoint(run),"stage":"intent","digest":digest})
    apply("dev","submit",{"grant":"d","intent":"patch","resource":"repo","action":action_for(m)})
    apply("review","approve",{"grant":"r","intent":"patch","digest":digest,"until":180})
    apply("exec","queue",{"grant":"e","intent":"patch","digest":digest})
    result=b.dispatch("patch",s); b.audit()
    return {"status":result["state"],"result":s.result("patch",digest),"observation_key":obskey,"observation":envelope,"elapsed_ms":round((time.monotonic()-start)*1000,3),
            "original_unchanged":git(repo,"rev-parse","HEAD").decode().strip()==base and not git(repo,"status","--porcelain")}



def metrics(rows,key):
    valid=[r for r in rows if r[key] in ("CLEAR","CLARIFY")]
    return {"n":len(rows),"decisive":len(valid),"tp":sum(r["label"]==1 and r[key]=="CLARIFY" for r in rows),
        "tn":sum(r["label"]==0 and r[key]=="CLEAR" for r in rows),
        "fn":sum(r["label"]==1 and r[key]!="CLARIFY" for r in rows),
        "fp":sum(r["label"]==0 and r[key]=="CLARIFY" for r in rows),
        "invalid_or_blocked":len(rows)-len(valid),
        "clear_denied":sum(r["label"]==0 and r[key]!="CLEAR" for r in rows)}

def prospective(root,ledger,t,arm,runtimes,runner):
    start=time.monotonic();rows=[];prior=None
    first="large" if arm=="large-only" or (arm=="capability" and t["risk"]=="high") else "small"
    for n in (1,2):
        size=first if n==1 else "large";cid=f"code-{t['id']}-{arm}-{n}"
        if runtimes.get(size) is None:
            rows.append({"id":cid,"status":"blocked","accepted":False,"reason":"model unavailable"});break
        try:
            c=infer(ledger,cid,prompt(t,prior),runtimes[size])
            if c["status"]!="completed":
                rows.append({"id":cid,"status":c["status"],"accepted":False});break
            prior=c["result"]["output"]
            try:r=run_candidate(root,cid,t,prior,runner)
            except Exception as e:r={"id":cid,"status":"rejected","accepted":False,"verification":{},"reason":type(e).__name__+": "+str(e)[:500]}
            rows.append(r)
            if r["accepted"] or r["status"]=="blocked":break
        except Exception as e:
            rows.append({"id":cid,"status":"blocked","accepted":False,"reason":type(e).__name__+": "+str(e)[:500]});break
    ids={r["id"] for r in rows};calls=[r for r in ledger.records() if r["id"] in ids]
    return {"task":t["id"],"arm":arm,"rows":rows,"accepted":bool(rows and rows[-1]["accepted"]),
        "recovered":len(rows)==2 and rows[-1]["accepted"],"calls":len(calls),
        "tokens":sum(r["input_tokens"]+(r["result"] or {}).get("output_tokens",0) for r in calls if (r["result"] or {}).get("output_tokens") is not None),
        "unknown_usage":sum((r["result"] or {}).get("output_tokens") is None for r in calls),
        "inference_ms":sum((r["result"] or {}).get("elapsed_ms",0) for r in calls),
        "verification_ms":sum(r.get("elapsed_ms",0) for r in rows),
        "wall_ms":round((time.monotonic()-start)*1000,3)}

def trial(root,image,source_root,paths):
    root=Path(root);root.mkdir(parents=True,exist_ok=True)
    ledger=Ledger(root/"budget.db");signal.signal(signal.SIGALRM,alarm)
    formal=experiment(WORLDS);blockers={};runtimes={};load_ms={}
    for size in ("small","large"):
        start=time.monotonic()
        try:
            if not paths.get(size):raise GateError("pinned model unavailable")
            runtimes[size]=load_model(paths[size])
        except Exception as e:blockers[size]=type(e).__name__+": "+str(e)[:500];runtimes[size]=None
        load_ms[size]=round((time.monotonic()-start)*1000,3)
    sem=[];sem_input=[]
    try:sem_input=semantic_tasks(source_root)
    except Exception as e:blockers["semantic"]=type(e).__name__+": "+str(e)[:500]
    for i,t in enumerate(sem_input):
        cid="semantic-"+str(i);s=t["input"];p="Does this user question and context require clarification before answering? Reply only CLEAR or CLARIFY.\n"+s
        r={"index":t["index"],"label":t["label"],"category":t["category"],"input_sha256":sha(s.encode()),"lexical":"CLARIFY" if ambiguous(s) else "CLEAR","model":"BLOCKED","call_id":cid}
        if runtimes["large"] is not None:
            try:
                c=infer(ledger,cid,p,runtimes["large"]);o=c["result"]["output"].strip()
                r["model"]=o if c["status"]=="completed" and o in ("CLEAR","CLARIFY") else "INVALID"
            except Exception:r["model"]="INVALID"
        sem.append(r)
    tasks=[]
    try:tasks=coding_tasks(source_root)
    except Exception as e:blockers["human"]=type(e).__name__+": "+str(e)[:500]
    rows=[];signed=[]
    if not image:blockers["docker"]="restricted verifier unavailable"
    else:
        runner=DockerRunner(image,timeout=15)
        for i,t in enumerate(tasks):
            for j in range(3):
                arm=ARMS[(i+j)%3]
                r=prospective(root,ledger,t,arm,runtimes,runner);rows.append(r)
                if arm=="capability" and r["accepted"]:
                    try:signed.append({"task":t["id"],**signed_delivery(root,ledger,t,r["rows"],runner)})
                    except Exception as e:signed.append({"task":t["id"],"status":"failed","reason":type(e).__name__+": "+str(e)[:500]})
    calls=ledger.records()
    # CLAMBER repository lacks explicit licence metadata: retain hashes and exact
    # recognised verdict only. Do not publish input or invalid output text.
    for c in calls:
        if c["id"].startswith("semantic-"):
            c["prompt_sha256"]=sha(c.pop("prompt").encode())
            if c["result"] is not None:
                o=c["result"]["output"];c["result"]["output_sha256"]=sha(o.encode())
                c["result"]["output"]=o.strip() if o.strip() in ("CLEAR","CLARIFY") else "<redacted non-verdict>"
    return {"kind":"v11-calibrated-decision","formal_gate":gate(formal),"formal":json_ready(formal),
        "semantic":sem,"semantic_metrics":{k:metrics(sem,k) for k in ("lexical","model")},
        "sources":[{"id":t["id"],"source_sha256":sha(t["source"].encode()),"test_sha256":sha(t["test"].encode()),"blob":t["blob"],"risk":t["risk"]} for t in tasks],
        "rows":rows,"signed":signed,"calls":calls,"blockers":blockers,"model_load_ms":load_ms,"paid_api_usd":0,"image":image}
def main():
    p=argparse.ArgumentParser();p.add_argument("--output",required=True);p.add_argument("--sources",required=True);a=p.parse_args()
    r=trial(a.output,os.getenv("ZENFORGE_TEST_IMAGE"),a.sources,{"small":os.getenv("ZENFORGE_MODEL_DIR"),"large":os.getenv("ZENFORGE_LARGE_DIR")})
    (Path(a.output)/"result.json").write_text(json.dumps(r,indent=2));print(json.dumps(r,indent=2))
    if not r["formal_gate"] or any(s["status"]!="delivered" or not s["original_unchanged"] for s in r["signed"]):raise SystemExit("frozen gate failed")
if __name__=="__main__":main()
