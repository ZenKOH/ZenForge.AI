"""Experimental authenticated local authority service.

Trust pinned public keys, the service clock and transaction boundary, and a
separately controlled witness. No external execution or protection from theft
of a currently authorised private key. Never commit private keys.
"""
import hashlib
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .engine import GateError, nonempty
from .integrity import canonical, hash_value, strict_json, exact, ZERO

ROLES = ("developer", "reviewer", "executor")


def public(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def hex_value(value, size=32):
    if not isinstance(value, str) or len(value) != size*2 or any(c not in "0123456789abcdef" for c in value):
        raise GateError("invalid hex value")
    return bytes.fromhex(value)


def identifier(value):
    if nonempty(value, "identifier") != value:
        raise GateError("noncanonical identifier")
    return value


def number(value):
    if type(value) is not int or value < 0:
        raise GateError("nonnegative integer required")
    return value


def sign(key, domain, body):
    return key.sign(canonical([domain, body])).hex()


def check(key, domain, body, signature):
    try:
        Ed25519PublicKey.from_public_bytes(hex_value(key)).verify(
            hex_value(signature, 64), canonical([domain, body]))
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise GateError("invalid signature") from exc


def trust(realm, root, service, witness):
    cfg = {"realm": nonempty(realm, "realm"), "root": root, "service": service, "witness": witness}
    for k in ("root", "service", "witness"):
        hex_value(cfg[k])
    if len({root, service, witness}) != 3:
        raise GateError("trust keys must be distinct")
    return cfg


def context(cfg):
    exact(cfg, ["realm", "root", "service", "witness"])
    if trust(cfg["realm"], cfg["root"], cfg["service"], cfg["witness"]) != cfg:
        raise GateError("invalid trust config")
    return hash_value(cfg)


def command(key, cfg, revision, head, operation, args, deadline):
    body = {"context": context(cfg), "revision": revision, "head": head,
            "actor": public(key), "operation": operation, "args": args, "deadline": deadline}
    return {"body": body, "signature": sign(key, "zenforge-command-v3", body)}


def receipt(key, cfg, revision, head):
    body = {"context": context(cfg), "revision": revision, "head": head}
    return {"body": body, "signature": sign(key, "zenforge-witness-v3", body)}


def verify_receipt(cfg, r, revision, head):
    exact(r, ["body", "signature"])
    b = r["body"]
    exact(b, ["context", "revision", "head"])
    number(b["revision"])
    if b != {"context": context(cfg), "revision": revision, "head": head}:
        raise GateError("witness checkpoint mismatch")
    check(cfg["witness"], "zenforge-witness-v3", b, r["signature"])


class Policy:
    """Pure replay of signed operations under pinned trust configuration."""
    def __init__(self, cfg):
        self.cfg = cfg
        self.ctx = context(cfg)
        self.revision = 0
        self.head = ZERO
        self.last_time = 0
        self.grants = {}
        self.revoked = set()
        self.intents = {}
        self.approvals = {}
        self.executed = {}

    def active(self, gid, actor, role, resource, now):
        identifier(gid)
        g = self.grants.get(gid)
        if (g is None or gid in self.revoked or g["subject"] != actor
                or g["role"] != role or g["resource"] != resource or now >= g["until"]):
            raise GateError("inactive or out-of-scope grant")
        return g

    def action(self, cmd, now):
        exact(cmd, ["body", "signature"])
        b = cmd["body"]
        exact(b, ["context", "revision", "head", "actor", "operation", "args", "deadline"])
        number(now)
        if now < self.last_time:
            raise GateError("service clock moved backwards")
        if number(b["revision"]) != self.revision or b["head"] != self.head or b["context"] != self.ctx:
            raise GateError("stale revision, head or context")
        if now >= number(b["deadline"]):
            raise GateError("command expired")
        actor, op, a = b["actor"], b["operation"], b["args"]
        check(actor, "zenforge-command-v3", b, cmd["signature"])
        if op == "grant":
            exact(a, ["id", "subject", "role", "resource", "until"])
            if actor != self.cfg["root"]:
                raise GateError("root required")
            gid = nonempty(a["id"], "grant id")
            hex_value(a["subject"])
            if (gid != a["id"] or gid in self.grants or a["subject"] in
                    (self.cfg["root"], self.cfg["service"], self.cfg["witness"])
                    or a["role"] not in ROLES or number(a["until"]) <= now):
                raise GateError("invalid or reused grant")
            if nonempty(a["resource"], "resource") != a["resource"]:
                raise GateError("invalid resource")
            self.grants[gid] = dict(a)
        elif op == "revoke":
            exact(a, ["grant"])
            identifier(a["grant"])
            if actor != self.cfg["root"] or a["grant"] not in self.grants or a["grant"] in self.revoked:
                raise GateError("invalid revocation")
            self.revoked.add(a["grant"])
        elif op == "submit":
            exact(a, ["grant", "intent", "resource", "digest"])
            iid = nonempty(a["intent"], "intent")
            if iid != a["intent"] or iid in self.intents:
                raise GateError("intent already exists or invalid")
            hex_value(a["digest"])
            self.active(a["grant"], actor, "developer", a["resource"], now)
            self.intents[iid] = {**a, "actor": actor}
        elif op in ("approve", "execute"):
            exact(a, ["grant", "intent", "digest", "until"] if op == "approve" else
                  ["grant", "intent", "digest", "receipt"])
            iid = identifier(a["intent"])
            intent = self.intents.get(iid)
            if intent is None or iid in self.executed or intent["digest"] != a["digest"]:
                raise GateError("missing, consumed or mismatched intent")
            resource = intent["resource"]
            self.active(intent["grant"], intent["actor"], "developer", resource, now)
            if op == "approve":
                g = self.active(a["grant"], actor, "reviewer", resource, now)
                if actor == intent["actor"] or not now < number(a["until"]) <= g["until"]:
                    raise GateError("self-review or invalid approval expiry")
                self.approvals[iid] = {**a, "actor": actor, "revision": self.revision+1}
            else:
                self.active(a["grant"], actor, "executor", resource, now)
                approval = self.approvals.get(iid)
                if approval is None or now >= approval["until"] or approval["digest"] != a["digest"]:
                    raise GateError("missing or expired approval")
                self.active(approval["grant"], approval["actor"], "reviewer", resource, now)
                verify_receipt(self.cfg, a["receipt"], self.revision, self.head)
                self.executed[iid] = {"intent": iid, "digest": a["digest"], "actor": actor,
                                      "approval_revision": approval["revision"], "revision": self.revision+1,
                                      "effect": "local-receipt-only"}
        else:
            raise GateError("unknown operation")

    def apply(self, event):
        exact(event, ["body", "signature"])
        b = event["body"]
        exact(b, ["command", "time", "revision", "previous", "context"])
        if (number(b["revision"]) != self.revision+1 or b["previous"] != self.head
                or b["context"] != self.ctx):
            raise GateError("invalid event sequence")
        check(self.cfg["service"], "zenforge-event-v3", b, event["signature"])
        self.action(b["command"], b["time"])
        self.revision = b["revision"]
        self.head = hash_value(event)
        self.last_time = b["time"]

    def snapshot(self):
        return {"revision": self.revision, "head": self.head, "executed": dict(self.executed),
                "grants": len(self.grants), "revoked": sorted(self.revoked)}


def replay(cfg, events, anchor=None):
    if not isinstance(events, list):
        raise GateError("invalid log")
    p = Policy(cfg)
    for e in events:
        p.apply(e)
    if anchor is not None:
        exact(anchor, ["body", "signature"])
        exact(anchor["body"], ["context", "revision", "head"])
        r = number(anchor["body"]["revision"])
        if r > p.revision:
            raise GateError("log rollback")
        verify_receipt(cfg, anchor, r, hash_value(events[r-1]) if r else ZERO)
    return p


@contextmanager
def transaction(path, write=False, readonly=False):
    db = sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro" if readonly else str(path),
                         timeout=15, uri=readonly)
    try:
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        yield db
        db.commit()
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()


def setup(path, table):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with transaction(path, True) as db:
        db.execute(table)


class WitnessReader:
    """Read-only handle; does not contain a witness signing key."""
    def __init__(self, path, cfg):
        self.path = Path(path)
        self.cfg = dict(cfg)
        self.ctx = context(cfg)

    def latest(self):
        with transaction(self.path, readonly=True) as db:
            row = db.execute("SELECT receipt FROM heads WHERE context=?", (self.ctx,)).fetchone()
            if row is None:
                raise GateError("witness has no checkpoint")
            r = strict_json(row[0])
            exact(r, ["body", "signature"])
            exact(r["body"], ["context", "revision", "head"])
            verify_receipt(self.cfg, r, r["body"]["revision"], r["body"]["head"])
            return r


class Witness(WitnessReader):
    def __init__(self, path, cfg, key):
        super().__init__(path, cfg)
        if public(key) != cfg["witness"]:
            raise GateError("wrong witness key")
        self.key = key
        setup(path, "CREATE TABLE IF NOT EXISTS heads(context TEXT PRIMARY KEY, receipt TEXT NOT NULL)")

    def anchor(self, events):
        with transaction(self.path, True) as db:
            row = db.execute("SELECT receipt FROM heads WHERE context=?", (self.ctx,)).fetchone()
            old = strict_json(row[0]) if row else None
            p = replay(self.cfg, events, old)
            new = receipt(self.key, self.cfg, p.revision, p.head)
            db.execute("INSERT INTO heads VALUES (?,?) ON CONFLICT(context) DO UPDATE SET receipt=excluded.receipt",
                       (self.ctx, canonical(new).decode()))
            return new


class Authority:
    def __init__(self, path, cfg, key, clock=None):
        self.path = Path(path)
        self.cfg = dict(cfg)
        self.ctx = context(cfg)
        if public(key) != cfg["service"]:
            raise GateError("wrong service key")
        self.key = key
        self.clock = clock or (lambda: int(time.time()))
        setup(path, "CREATE TABLE IF NOT EXISTS authority(context TEXT NOT NULL, revision INTEGER NOT NULL, event TEXT NOT NULL, PRIMARY KEY(context,revision))")

    def _read(self, db):
        rows = db.execute("SELECT revision,event FROM authority WHERE context=? ORDER BY revision", (self.ctx,)).fetchall()
        events = [strict_json(row[1]) for row in rows]
        if any(row[0] != i+1 for i,row in enumerate(rows)):
            raise GateError("log index mismatch")
        return events

    def export(self):
        with transaction(self.path) as db:
            events = self._read(db)
            replay(self.cfg, events)
            return events

    def status(self):
        return replay(self.cfg, self.export()).snapshot()

    def apply(self, cmd, witness=None):
        with transaction(self.path, True) as db:
            events = self._read(db)
            p = replay(self.cfg, events)
            exact(cmd, ["body", "signature"])
            exact(cmd["body"], ["context", "revision", "head", "actor", "operation", "args", "deadline"])
            if not isinstance(cmd["body"]["args"], dict):
                raise GateError("invalid command arguments")
            if cmd["body"]["operation"] == "execute":
                if (not isinstance(witness, WitnessReader) or witness.ctx != self.ctx
                        or witness.path.resolve() == self.path.resolve()
                        or (witness.path.exists() and self.path.samefile(witness.path))):
                    raise GateError("separate live witness required")
                latest = witness.latest()
                verify_receipt(self.cfg, latest, p.revision, p.head)
                if cmd["body"]["args"].get("receipt") != latest:
                    raise GateError("not current witness receipt")
            # Read time after potentially blocking witness access, immediately before
            # the signed policy transition. Trusted clock and local transaction only.
            now = self.clock()
            body = {"command": cmd, "time": now, "revision": p.revision+1,
                    "previous": p.head, "context": self.ctx}
            e = {"body": body, "signature": sign(self.key, "zenforge-event-v3", body)}
            p.apply(e)
            db.execute("INSERT INTO authority VALUES (?,?,?)", (self.ctx, p.revision, canonical(e).decode()))
            return p.snapshot()


class ReceiptAdapter:
    """Opt-in coding-agent boundary: no shell, network, file or LLM execution."""
    def __init__(self, service, witness_reader):
        self.service = service
        self.witness = witness_reader

    def execute(self, signed_command):
        exact(signed_command, ["body", "signature"])
        exact(signed_command["body"], ["context", "revision", "head", "actor", "operation", "args", "deadline"])
        if signed_command["body"]["operation"] != "execute":
            raise GateError("execute command required")
        result = self.service.apply(signed_command, self.witness)
        return result["executed"][signed_command["body"]["args"]["intent"]]
