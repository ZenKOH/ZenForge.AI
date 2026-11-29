"""Explicit v0.2 CLI; legacy python -m zenforge continues to use v0.1."""
import argparse
import json
import sqlite3
import sys
from pathlib import Path

from .integrity import IntegrityEngine, replay, SCHEMA, strict_json
from .engine import GateError


def read(path):
    return strict_json(Path(path).read_text(encoding="utf-8"))


def main(argv=None):
    p = argparse.ArgumentParser(prog="python -m zenforge.v2")
    p.add_argument("--db", default=".zenforge/integrity.sqlite3")
    p.add_argument("--checkpoint", help="independently retained JSON checkpoint to verify")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("init")
    s.add_argument("workflow")
    s.add_argument("objective")
    s.add_argument("--definition", help="custom workflow JSON with explicit dependencies")
    for cmd in ("status", "export", "checkpoint", "prompt"):
        s = sub.add_parser(cmd)
        s.add_argument("run")
        if cmd == "prompt":
            s.add_argument("stage")
    for cmd in ("record", "approve", "reopen", "revoke"):
        s = sub.add_parser(cmd)
        s.add_argument("run")
        s.add_argument("stage")
        s.add_argument("--revision", type=int, required=True)
        s.add_argument("--actor", required=True)
        if cmd == "record":
            s.add_argument("criterion")
            s.add_argument("file")
            s.add_argument("--result", choices=("pass", "fail"), required=True)
        elif cmd == "approve":
            s.add_argument("--approve", action="store_true")
        else:
            s.add_argument("--reason", required=True)
    for cmd in ("import", "verify"):
        s = sub.add_parser(cmd)
        s.add_argument("bundle")
    a = p.parse_args(argv)
    try:
        cp = read(a.checkpoint) if a.checkpoint else None
        if a.cmd == "init" and cp is not None:
            raise GateError("checkpoint not applicable to init")
        if a.cmd == "verify":
            b = read(a.bundle)
            if not isinstance(b, dict) or set(b) != {"schema", "events"} or type(b["schema"]) is not int or b["schema"] != SCHEMA:
                raise GateError("invalid bundle")
            state = replay(b["events"], cp).status()
            out = {"status": state, "checkpoint_coverage": "full" if cp and cp["revision"] == state["revision"] else "prefix" if cp else "none"}
        else:
            e = IntegrityEngine(a.db)
            if a.cmd == "init":
                out = e.start(a.workflow, a.objective, read(a.definition) if a.definition else None)
            elif a.cmd == "import":
                out = e.import_bundle(read(a.bundle), cp)
            elif a.cmd == "status":
                out = e.status(a.run, cp)
            elif a.cmd == "export":
                out = e.export(a.run, cp)
            elif a.cmd == "checkpoint":
                state = e.status(a.run, cp)
                out = {k: state[k] for k in ("run", "revision", "head")}
            elif a.cmd == "prompt":
                out = e.prompt(a.run, a.stage, cp)
            elif a.cmd == "record":
                out = e.record(a.run, a.revision, a.stage, a.criterion, a.file, a.actor, a.result, cp)
            elif a.cmd == "approve":
                out = e.approve(a.run, a.revision, a.stage, a.actor, a.approve, cp)
            else:
                out = getattr(e, a.cmd)(a.run, a.revision, a.stage, a.actor, a.reason, cp)
        print(out if isinstance(out, str) else json.dumps(out, indent=2))
        return 0
    except (ValueError, OSError, sqlite3.Error, TypeError, KeyError) as exc:
        print("zenforge-v2: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
