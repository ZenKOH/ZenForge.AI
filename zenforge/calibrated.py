"""Exact finite deterministic policies over a frozen finite uncertainty set."""
from fractions import Fraction as F
from itertools import product,combinations
from .economics import serialise

TERMINALS=("accept","deny","defer")
METRICS=("loss","cost","false_accept","false_denial","productive","deferred","valid_missed")

def policies(channels,values):
    # All deterministic trees, including early stopping and contingent second channel.
    def rec(remaining):
        yield from TERMINALS
        for k in remaining:
            branches=list(rec(tuple(x for x in remaining if x!=k)))
            for children in product(branches,repeat=len(values[k])):
                yield (k,tuple(zip(values[k],children)))
    return list(rec(tuple(channels)))

def fixed_policies(order,values):
    if not order:
        yield from TERMINALS
        return
    k,*rest=order
    children=list(fixed_policies(rest,values))
    for c in product(children,repeat=len(values[k])):
        yield (k,tuple(zip(values[k],c)))

def score(policy,world,costs):
    channels=tuple(world["channels"])
    rows=[]
    for model in world["models"]:
        mass=sum(s[2] for s in model["states"])
        m={k:F(0) for k in METRICS}
        for state in model["states"]:
            _,valid,n,*obs=state
            p=F(n,mass);q=policy;c=F(0)
            while not isinstance(q,str):
                k,children=q;c+=costs[k];q=dict(children)[obs[channels.index(k)]]
            fa=int(q=="accept" and not valid);fd=int(q=="deny" and valid)
            prod=int(q=="accept" and valid);defer=int(q=="defer")
            v={"loss":c+4*fa+4*fd+defer,"cost":c,"false_accept":fa,"false_denial":fd,
               "productive":prod,"deferred":defer,"valid_missed":int(valid and q!="accept")}
            for k in METRICS:m[k]+=p*v[k]
        rows.append({"model":model["name"],**m})
    return rows

def solve(world,scale=F(1)):
    channels=tuple(world["channels"]); costs={k:F(v)*scale for k,v in world["channels"].items()}
    if not 0<len(channels)<=2 or any(c<0 for c in costs.values()):raise ValueError("bounded channels required")
    values={k:tuple(sorted({s[3+i] for m in world["models"] for s in m["states"]})) for i,k in enumerate(channels)}
    floor=F(world["floor"])
    def evaluate(p):
        rows=score(p,world,costs)
        return {"policy":p,"worlds":rows,"worst_loss":max(r["loss"] for r in rows),
            "min_productive":min(r["productive"] for r in rows),
            "max_false_accept":max(r["false_accept"] for r in rows),
            "feasible":all(r["productive"]>=floor for r in rows)}
    allp=policies(channels,values)
    candidates=[evaluate(p) for p in allp]
    def best(rows,constrained=True,nominal=False):
        rr=[r for r in rows if not constrained or (r["worlds"][0]["productive"]>=floor if nominal else r["feasible"])]
        if not rr:return {"status":"infeasible"}
        r=min(rr,key=lambda x:((x["worlds"][0]["loss"] if nominal else x["worst_loss"]),str(x["policy"])))
        return {"status":"feasible",**r}
    fixed=[evaluate(p) for n in range(len(channels)+1) for o in combinations(channels,n) for p in fixed_policies(o,values)]
    one=[evaluate(p) for o in [()]+[(k,) for k in channels] for p in fixed_policies(o,values)]
    v=[evaluate(p) for p in fixed_policies((channels[-1],),values)]
    out={"id":world["id"],"scale":scale,"floor":floor,"policies":len(allp),
        "robust":best(candidates,False),"constrained":best(candidates),
        "nominal":best(candidates,True,True),"verification_only":best(v),
        "open_loop":best(fixed),"greedy_one_step":best(one),"always_deny":evaluate("deny"),
        "zero_error_feasible":any(r["feasible"] and r["max_false_accept"]==0 for r in candidates)}
    return out

def experiment(worlds):
    return [solve(w,s) for w in worlds for s in (F(1),F(1,2),F(2))]

def gate(rows):
    if len(rows)!=12:return False
    primary={r["id"]:r for r in rows if r["scale"]==1}
    if set(primary)!={"uncertain-screen","conditional-coverage","observational-equivalence","infeasible-floor"}:return False
    for r in rows:
        a=r["constrained"]
        if r["id"]=="infeasible-floor":
            if a["status"]!="infeasible":return False
            continue
        if a["status"]!="feasible" or not a["feasible"] or r["always_deny"]["feasible"]:return False
        for k in ("verification_only","open_loop","greedy_one_step"):
            b=r[k]
            if b["status"]=="feasible" and a["worst_loss"]>b["worst_loss"]:return False
    return not primary["observational-equivalence"]["zero_error_feasible"]

def json_ready(x):
    if isinstance(x,F):return str(x)
    if isinstance(x,(list,tuple)):return [json_ready(v) for v in x]
    if isinstance(x,dict):return {k:json_ready(v) for k,v in x.items()}
    return x
