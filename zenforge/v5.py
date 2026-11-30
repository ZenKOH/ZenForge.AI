"""Opt-in governed patch CLI. No remote operations or model calls."""
import argparse
import json
from pathlib import Path
from .coding import GovernedCoding, DockerRunner, runtime_probe, MAX_PATCH
from .engine import GateError


def main():
    p=argparse.ArgumentParser(description="ZenForge v0.5 governed local coding")
    sub=p.add_subparsers(dest="op",required=True)
    sub.add_parser("probe")
    a=sub.add_parser("apply")
    for name in ("task","repo","base","patch","verifier","image","ledger"):
        a.add_argument("--"+name,required=True)
    a.add_argument("--allow",action="append",required=True)
    a.add_argument("--timeout",type=int,default=20)
    args=p.parse_args()
    if args.op=="probe":
        print(json.dumps(runtime_probe(),indent=2)); return
    try:
        with Path(args.patch).open("rb") as f:
            patch=f.read(MAX_PATCH+1)
        result=GovernedCoding(args.ledger).run(args.task,args.repo,args.base,patch,args.allow,
                         args.verifier,DockerRunner(args.image,timeout=args.timeout))
        print(json.dumps(result,indent=2))
        if result["status"]!="accepted":
            raise SystemExit(2)
    except (GateError,OSError) as exc:
        p.exit(2,str(exc)+"\n")


if __name__=="__main__":
    main()
