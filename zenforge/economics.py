"""Exact finite evidence planning. Synthetic distributions, not deployment authority."""
from fractions import Fraction as F
from itertools import permutations
from functools import lru_cache

def terminal(states):
    # state = (identifier, true validity, unnormalised mass)
    total=sum(s[2] for s in states)
    g=sum(s[2] for s in states if s[1])
    b=total-g
    accept=b<g  # ties deny
    return {"loss":F(4)*(b if accept else g)/total,"cost":F(0),
            "false_accept":F(b,total) if accept else F(0),
            "false_denial":F(g,total) if not accept else F(0),
            "productive":F(g,total) if accept else F(0),
            "decision":"accept" if accept else "deny"}

def evaluate(prior,signals):
    if any(len(s)!=3 or not isinstance(s[0],str) or not s[0] or type(s[1]) is not int or type(s[2]) is not int for s in prior):
        raise ValueError("invalid prior state")
    states=tuple(tuple(s) for s in prior)
    if len({s[0] for s in states})!=len(states): raise ValueError("duplicate latent state")
    if not states or any(s[2]<=0 or s[1] not in (0,1) for s in states):
        raise ValueError("invalid prior")
    obs={k:dict(zip((s[0] for s in states),v["values"])) for k,v in signals.items()}
    costs={k:F(v["cost"]) for k,v in signals.items()}
    if any(len(v["values"])!=len(states) or costs[k]<0 for k,v in signals.items()):
        raise ValueError("invalid channel")
    metrics=("loss","cost","false_accept","false_denial","productive")
    def acquire(st,k,continuation):
        groups={}
        for s in st: groups.setdefault(obs[k][s[0]],[]).append(s)
        total=sum(s[2] for s in st)
        result={m:F(0) for m in metrics}
        children={}
        for v,ss in groups.items():
            weight=F(sum(s[2] for s in ss),total)
            q=continuation(tuple(ss))
            for m in metrics: result[m]+=weight*q[m]
            children[v]=q
        result["loss"]+=costs[k]; result["cost"]+=costs[k]
        return {**result,"decision":k,"children":children}
    @lru_cache(None)
    def exact(st,available):
        best=terminal(st)
        for k in available:
            q=acquire(st,k,lambda ss:exact(ss,tuple(x for x in available if x!=k)))
            if q["loss"]<best["loss"]: best=q
        return best
    def greedy(st,available):
        best=terminal(st); selected=None
        for k in available:
            q=acquire(st,k,terminal)
            if q["loss"]<best["loss"]: best=q; selected=k
        if selected is None: return best
        return acquire(st,selected,lambda ss:greedy(ss,tuple(x for x in available if x!=selected)))
    # Independently enumerate open-loop subsets/orders and partitions directly.
    def fixed(order):
        partitions={}
        for s in states:
            key=tuple(obs[k][s[0]] for k in order)
            partitions.setdefault(key,[]).append(s)
        n=sum(s[2] for s in states)
        r={m:F(0) for m in metrics}
        for ss in partitions.values():
            p=F(sum(s[2] for s in ss),n); q=terminal(ss)
            for m in metrics:r[m]+=p*q[m]
        r["cost"]=sum((costs[k] for k in order),F(0));r["loss"]+=r["cost"]
        return {**r,"decision":list(order)}
    keys=tuple(sorted(signals))
    baseline=terminal(states)
    fixed_best=min((fixed(o) for n in range(len(keys)+1) for o in permutations(keys,n)),key=lambda r:r["loss"])
    return {"terminal":baseline,"exact":exact(states,keys),"greedy":greedy(states,keys),
            "open_loop":fixed_best,"verify_all":fixed(keys),
            "marginal":{k:baseline["loss"]-acquire(states,k,terminal)["loss"] for k in keys}}

def sign_of(x):
    return "positive" if x>0 else "negative" if x<0 else "zero"

def experiment(worlds):
    out=[]
    for w in worlds:
        if w["prior"] is None:
            alternatives=[evaluate(p,w["signals"]) for p in w["alternatives"]]
            v=[a["marginal"]["screen"] for a in alternatives]
            out.append({"id":w["id"],"classification":"unidentifiable" if min(v)<0<max(v) else "identified",
                        "range":[min(v),max(v)],"alternatives":alternatives,"decision":"abstain-from-utility-claim"})
        else:
            r=evaluate(w["prior"],w["signals"])
            out.append({"id":w["id"],"classification":sign_of(next(iter(r["marginal"].values()))),**r})
    return out

def gate(rows):
    if [r["id"] for r in rows]!=["positive","negative","zero","unidentifiable","complementary"]:return False
    p,n,z,u,c=rows
    return (p["classification"]=="positive" and p["exact"]["loss"]==F(1,2)
        and n["classification"]=="negative" and n["exact"]["loss"]==2
        and z["classification"]=="zero" and z["exact"]["loss"]==2
        and u["classification"]=="unidentifiable" and u["range"]==[F(-23,50),F(3,2)]
        and c["classification"]=="negative" and c["exact"]["loss"]==F(1,2) and c["greedy"]["loss"]==2
        and all(r["exact"]["loss"]<=r["open_loop"]["loss"] for r in rows if "exact" in r))

def serialise(x):
    if isinstance(x,F):return str(x)
    if isinstance(x,dict):return {k:serialise(v) for k,v in x.items()}
    if isinstance(x,list):return [serialise(v) for v in x]
    return x
