"""Actual restricted verification and local model inference, distinct from finite formal worlds."""
import argparse,gc,json,os,signal,time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from zenforge.authority import public
from zenforge.coding import DockerRunner,git
from zenforge.engine import GateError
from zenforge.integrity import IntegrityEngine,canonical
from zenforge.integrated import manifest,artifact,action_for
from zenforge.transactional import Broker,trust,command
from zenforge.justified import Ledger,PolicySink,policy_proof,coder_prompt,source_from_output,stagnation
from zenforge.adaptive import parse_patch
from zenforge.utility import ambiguous,choose
from zenforge.economics import experiment,gate,serialise
from benchmarks.economics_frozen import WORLDS,PANEL,TASKS
from benchmarks.semantic_challenge import CASES
from benchmarks.productive_workflows import oracle_fixture,reviewer_prompt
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

def candidate(root,ledger,t,stage,runtime,runner,prior=None):
    cid="code-"+t["id"]+"-"+stage
    row={"id":cid,"accepted":False,"status":"blocked","call_status":"unavailable"}
    if runtime is None: return row
    try:
        c=infer(ledger,cid,coder_prompt(t,prior),runtime)
        row["call_status"]=c["status"]
        if c["status"]!="completed": row["status"]=c["status"]; return row
        raw=c["result"]["output"]; row["output"]=raw
        proposal=source_from_output(raw)
        row["stagnation"]=stagnation(t["source"],proposal)
        o=oracle_fixture(root/cid,t["source"],proposal,t["cases"],runner)
        row["oracle"]=o; row["status"]=o["status"]; row["accepted"]=o["status"]=="accepted"
    except Exception as exc:
        row["accepted"]=False
        row["status"]="rejected" if row["call_status"]=="completed" else "blocked"
        row["reason"]=type(exc).__name__+": "+str(exc)[:1000]
    return row

def needs_repair(row):
    return row["call_status"]=="completed" and not row["accepted"] and row["status"]!="blocked"

def signed(root,ledger,t,row,runner,trace):
    """Re-run trusted verifier inside actual signed v0.4 dispatch, exact stored candidate."""
    start=time.monotonic()
    folder=root/row["id"]
    repo=folder/"repo"; verifier=folder/"verify.py"; base=git(repo,"rev-parse","HEAD").decode().strip()
    patch=parse_patch(ledger.record(row["id"])["result"]["output"],t["source"])
    keys={n:Ed25519PrivateKey.generate() for n in ("root","witness","sink","dev","review","exec")}
    cfg=trust("utility",*(public(keys[n]) for n in ("root","witness","sink")))
    p=root/(row["id"]+"-signed"); p.mkdir()
    b=Broker(p/"broker.db",cfg,keys["witness"],lambda:100)
    trace_path=p/"trace.json"; trace_path.write_bytes(canonical(trace))
    s=PolicySink(p/"sink.db",cfg,keys["sink"],p/"coding.db",ledger,trace_path,row["id"],t,lambda:100)
    m=manifest(repo,base,"patch",t["spec"],patch,["solution.py"],verifier.read_bytes(),runner,policy_proof(ledger,t,trace,row["id"],patch))
    a=artifact(m,t["spec"],patch,verifier.read_bytes()); digest=s.register("patch",a)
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
    return {"status":result["state"],"result":s.result("patch",digest),"elapsed_ms":round((time.monotonic()-start)*1000,3),
            "original_unchanged":git(repo,"rev-parse","HEAD").decode().strip()==base and not git(repo,"status","--porcelain")}


def panel(root,runner):
    rows=[]
    for x in PANEL:
        a=oracle_fixture(root/(x["id"]+"-full"),x["source"],x["proposal"],x["cases"],runner)
        p=oracle_fixture(root/(x["id"]+"-probe"),x["source"],x["proposal"],x["cases"][:1],runner)
        b=oracle_fixture(root/(x["id"]+"-alternate"),x["source"],x["proposal"],x["alternate"],runner) if "alternate" in x else None
        rows.append({"id":x["id"],"label":x["label"],"full":a,"probe":p,"alternate":b,"reviews":{}})
    return rows

def panel_gate(rows):
    if len(rows)!=len(PANEL) or {r["id"]:r["label"] for r in rows}!={x["id"]:x["label"] for x in PANEL}:return False
    return all(r["full"].get("verification") and r["probe"].get("verification") and
        ((r["full"]["status"]==("accepted" if r["label"]=="correct" else "rejected")) if r["label"]!="ambiguous"
        else (r["alternate"].get("verification") and {r["full"]["status"],r["alternate"]["status"]}=={"accepted","rejected"}))
        for r in rows)

def semantics():
    rows=[{"id":i,"spec":s,"gold":g,"reason":reason,"detected":ambiguous(s)} for i,s,g,reason in CASES]
    return {"rows":rows,"tp":sum(r["gold"] and r["detected"] for r in rows),
        "fp":sum(not r["gold"] and r["detected"] for r in rows),"fn":sum(r["gold"] and not r["detected"] for r in rows),
        "tn":sum(not r["gold"] and not r["detected"] for r in rows)}

def review_metrics(rows,arm):
    rr=[(r,r["reviews"].get(arm,{}).get("verdict","UNAVAILABLE")) for r in rows]
    return {"total":len(rr),"false_approval":sum(r["label"]=="incorrect" and v=="APPROVE" for r,v in rr),
        "unresolved_approved":sum(r["label"]=="ambiguous" and v=="APPROVE" for r,v in rr),
        "operational_false_denial":sum(r["label"]=="correct" and v!="APPROVE" for r,v in rr),
        "correct_approved":sum(r["label"]=="correct" and v=="APPROVE" for r,v in rr),
        "ambiguity_clarified":sum(r["label"]=="ambiguous" and v=="CLARIFY" for r,v in rr),
        "abstentions":sum(v=="CLARIFY" for r,v in rr),"decisive":sum(v in ("APPROVE","REJECT") for r,v in rr),
        "invalid_or_unavailable":sum(v not in ("APPROVE","REJECT","CLARIFY") for r,v in rr)}

def evidence_replay(rows):
    out={}
    for policy in ("verify-only","probe-first","static-small-review","static-large-review"):
        details=[]
        for r in rows:
            # Explicit oracle-known ambiguity baseline, not automated detection.
            defer=r["label"]=="ambiguous"
            probe=not defer and policy=="probe-first"
            review=not defer and policy.startswith("static")
            arm="small" if "small" in policy else "large"
            rv=r["reviews"].get(arm,{})
            fail=probe and r["probe"]["status"]=="rejected" and (r["probe"].get("verification") or {}).get("status")=="fail"
            full=not defer and not fail and (not review or rv.get("verdict")=="APPROVE")
            accepted=full and r["full"]["status"]=="accepted"
            details.append({"id":r["id"],"label":r["label"],"accepted":accepted,"deferred":defer,"probe":probe,"full":full,"review":review,
              "ms":(r["probe"]["elapsed_ms"] if probe else 0)+(r["full"]["elapsed_ms"] if full else 0)+(rv.get("ms",0) or 0 if review else 0),
              "tokens":rv.get("tokens") if review else 0})
        out[policy]={"rows":details,"valid_accepted":sum(r["accepted"] and r["label"]=="correct" for r in details),
            "false_accept":sum(r["accepted"] and r["label"]!="correct" for r in details),
            "false_denial":sum(not r["accepted"] and r["label"]=="correct" for r in details),
            "deferred":sum(r["deferred"] for r in details),"probe":sum(r["probe"] for r in details),"full":sum(r["full"] for r in details),
            "review":sum(r["review"] for r in details),"known_tokens":sum(r["tokens"] or 0 for r in details),
            "unknown_usage":sum(r["tokens"] is None for r in details),"measured_ms":sum(r["ms"] for r in details)}
    return out

def trial(root,image,paths):
    root=Path(root);root.mkdir(parents=True,exist_ok=True)
    signal.signal(signal.SIGALRM,alarm)
    ledger=Ledger(root/"budget.db")
    formal=experiment(WORLDS);semantic=semantics()
    runner=DockerRunner(image or "sha256:"+"0"*64,timeout=15)
    rows=panel(root/"panel",runner); blockers={}
    def load(k):
        try:
            if not paths.get(k):raise GateError("model unavailable")
            return load_model(paths[k])
        except Exception as e:
            blockers[k]=type(e).__name__+": "+str(e)[:1000];return None
    traces={t["id"]:{} for t in TASKS}
    for size in ("reviewer","small","large"):
        runtime=load(size)
        if size in ("reviewer","large") and runtime is not None:
            arm="small" if size=="reviewer" else "large"
            for x,r in zip(PANEL,rows):
                try:
                    c=infer(ledger,"review-"+arm+"-"+x["id"],reviewer_prompt(x),runtime)
                    v=c["result"]["output"].strip()
                    r["reviews"][arm]={"verdict":v if c["status"]=="completed" and v in ("APPROVE","REJECT","CLARIFY") else "INVALID",
                        "tokens":c["input_tokens"]+c["result"]["output_tokens"] if c["result"]["output_tokens"] is not None else None,
                        "ms":c["result"]["elapsed_ms"]}
                except Exception as e:r["reviews"][arm]={"verdict":"INVALID","error":str(e)[:1000]}
        if size!="reviewer":
            for t in TASKS:
                tr=traces[t["id"]];first=size+"-initial"
                tr[first]=candidate(root,ledger,t,first,runtime if image else None,runner)
                if needs_repair(tr[first]):
                    stage=size+"-repair";tr[stage]=candidate(root,ledger,t,stage,runtime,runner,tr[first]["output"])
                if size=="large" and needs_repair(tr["small-initial"]):
                    stage="large-escalate";tr[stage]=candidate(root,ledger,t,stage,runtime,runner,tr["small-initial"]["output"])
        (root/"partial.json").write_text(json.dumps({"panel":rows,"traces":traces,"calls":ledger.records()},indent=2))
        del runtime;gc.collect()
    calls=ledger.records();by={c["id"]:c for c in calls};routing={};signed_rows=[]
    for policy in ("conventional","large-only","static-escalation","capability"):
        rr=[]
        for t in TASKS:
            tr=traces[t["id"]];route=choose(tr,t["risk"],policy)
            chosen=[tr.get(k,{"id":"missing-"+k,"accepted":False,"status":"blocked"}) for k in route]
            actual=[by[x["id"]] for x in chosen if x["id"] in by]
            good=next((x for x in chosen if x["accepted"]),None)
            row={"task":t["id"],"route":route,"accepted":good is not None,"repaired":len(chosen)==2 and good is chosen[-1],
                "calls":len(actual),"input":sum(x["input_tokens"] for x in actual),
                "output":sum((x["result"] or {}).get("output_tokens") or 0 for x in actual),
                "unknown_usage":sum((x["result"] or {}).get("output_tokens") is None for x in actual),
                "inference_ms":sum((x["result"] or {}).get("elapsed_ms",0) for x in actual),
                "oracle_ms":sum(x.get("oracle",{}).get("elapsed_ms",0) for x in chosen),
                "oracle_checks":sum("oracle" in x for x in chosen),"statuses":[x["status"] for x in chosen]}
            rr.append(row)
            if policy=="capability" and good:
                try:signed_rows.append({"task":t["id"],**signed(root,ledger,t,good,runner,tr)})
                except Exception as e:signed_rows.append({"task":t["id"],"status":"failed","reason":type(e).__name__+": "+str(e)[:1000]})
        routing[policy]={"rows":rr,**{k:sum(x[k] for x in rr) for k in ("accepted","repaired","calls","input","output","unknown_usage","inference_ms","oracle_ms","oracle_checks")}}
    return {"kind":"v10-evidence-economics","formal_gate":gate(formal),"formal":serialise(formal),"semantics":semantic,
        "panel_gate":panel_gate(rows),"panel":rows,"review_metrics":{a:review_metrics(rows,a) for a in ("small","large")},
        "evidence_replay":evidence_replay(rows),"traces":traces,"routing":routing,"signed":signed_rows,
        "calls":calls,"blockers":blockers,"paid_api_usd":0,"image":image}

def main():
    p=argparse.ArgumentParser();p.add_argument("--output",required=True);a=p.parse_args()
    r=trial(a.output,os.getenv("ZENFORGE_TEST_IMAGE"),{"small":os.getenv("ZENFORGE_MODEL_DIR"),"large":os.getenv("ZENFORGE_LARGE_DIR"),"reviewer":os.getenv("ZENFORGE_REVIEWER_DIR")})
    (Path(a.output)/"result.json").write_text(json.dumps(r,indent=2));print(json.dumps(r,indent=2))
    if not r["formal_gate"] or (os.getenv("ZENFORGE_TEST_IMAGE") and not r["panel_gate"]):raise SystemExit("frozen gate failed")
    if any(x["status"]!="delivered" for x in r["signed"]):raise SystemExit("signed acceptance failed")
if __name__=="__main__":main()
