import argparse
import json
import sqlite3
import sys

from .engine import Engine
from .registry import skills, skill, workflows


def main(argv=None):
    p = argparse.ArgumentParser(prog="zenforge", description="Local evidence-backed workflow coordinator")
    p.add_argument("--db", default=".zenforge/state.sqlite3")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("skills")
    sub.add_parser("workflows")
    sk = sub.add_parser("skill")
    sk.add_argument("name")
    init = sub.add_parser("init")
    init.add_argument("workflow")
    init.add_argument("objective")
    for name in ("status", "prompt", "history"):
        sub.add_parser(name).add_argument("run_id")
    ev = sub.add_parser("evidence")
    ev.add_argument("run_id")
    ev.add_argument("criterion")
    ev.add_argument("file")
    ev.add_argument("--stage", required=True)
    ev.add_argument("--actor", required=True)
    ev.add_argument("--result", choices=("pass", "fail"), required=True)
    ad = sub.add_parser("advance")
    ad.add_argument("run_id")
    ad.add_argument("--stage", required=True)
    ad.add_argument("--actor", required=True)
    ad.add_argument("--approve", action="store_true")
    args = p.parse_args(argv)
    try:
        if args.command == "skills":
            out = skills()
        elif args.command == "workflows":
            out = workflows()
        elif args.command == "skill":
            out = skill(args.name)
        else:
            eng = Engine(args.db)
            if args.command == "init":
                out = eng.start(args.workflow, args.objective)
            elif args.command == "status":
                out = eng.status(args.run_id)
            elif args.command == "history":
                out = eng.history(args.run_id)
            elif args.command == "prompt":
                out = eng.prompt(args.run_id)
            elif args.command == "evidence":
                out = {"evidence_id": eng.record(args.run_id, args.stage, args.criterion,
                                                args.file, args.actor, args.result)}
            else:
                out = eng.advance(args.run_id, args.stage, args.actor, args.approve)
        print(out if isinstance(out, str) else json.dumps(out, indent=2))
        return 0
    except (ValueError, OSError, sqlite3.Error) as exc:
        print("zenforge: " + str(exc), file=sys.stderr)
        return 2
