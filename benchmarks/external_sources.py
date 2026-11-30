"""Fetch pinned public data only; do not modify or redistribute source repositories."""
import argparse,gzip,hashlib,json,urllib.request
from pathlib import Path
from zenforge.provenance import HUMANEVAL_BLOB

SOURCES={
    "human":("https://raw.githubusercontent.com/openai/human-eval/b9453e8f1865df0a0057a1383767caa400acfbcf/data/HumanEval.jsonl.gz",HUMANEVAL_BLOB),
    "semantic":("https://raw.githubusercontent.com/zt991211/CLAMBER/26ab703196cb3636e1238db33f765b0b83737e5b/clamber_benchmark.jsonl","f898b7abfbd00a9d2d63095e52ac566ce9d4327c")}
def blob_sha(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def download(root):
    p=Path(root);p.mkdir(parents=True,exist_ok=True)
    status={}
    for k,(url,digest) in SOURCES.items():
        try:
            with urllib.request.urlopen(url,timeout=45) as f:b=f.read(5_000_001)
            if len(b)>5_000_000 or blob_sha(b)!=digest:raise ValueError("pinned blob mismatch")
            (p/k).write_bytes(b);status[k]={"status":"available","blob":digest,"bytes":len(b)}
        except Exception as e:status[k]={"status":"blocked","reason":type(e).__name__+": "+str(e)[:500]}
    (p/"status.json").write_text(json.dumps(status))
    print(json.dumps(status))
def read(root,k):
    b=(Path(root)/k).read_bytes()
    if blob_sha(b)!=SOURCES[k][1]:raise ValueError("pinned blob mismatch")
    if k=="human":b=gzip.decompress(b)
    return [json.loads(x) for x in b.decode("utf-8").splitlines() if x.strip()]
def coding_tasks(root):
    rows={r["task_id"]:r for r in read(root,"human")}
    out=[]
    for i in ("0","1","32","69"):
        r=rows["HumanEval/"+i]
        source=r["prompt"].rstrip()+"\n    raise NotImplementedError\n"
        out.append({"id":i,"risk":"low" if i in ("0","1") else "high","source":source,
                    "test":r["test"],"entry":r["entry_point"],"blob":HUMANEVAL_BLOB})
    return out
def semantic_tasks(root):
    counts={0:0,1:0};out=[]
    for i,r in enumerate(read(root,"semantic")):
        label=int(r["require_clarification"])
        if label not in counts or counts[label]>=6:continue
        s="Question: "+str(r["question"])+"\nContext: "+str(r.get("context",""))
        out.append({"index":i,"label":label,"input":s,"category":r.get("category")})
        counts[label]+=1
        if counts=={0:6,1:6}:break
    if counts!={0:6,1:6}:raise ValueError("balanced selection unavailable")
    return out
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--output",required=True);a=p.parse_args();download(a.output)
