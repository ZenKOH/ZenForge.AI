"""Installed demonstration with ephemeral synthetic credentials and no external effects."""
import argparse
import hashlib
import json
import tempfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .authority import Authority, Witness, WitnessReader, ReceiptAdapter, trust, public, command


def demo():
    root, service, witness, dev, reviewer, executor = [Ed25519PrivateKey.generate() for _ in range(6)]
    cfg = trust("demo", public(root), public(service), public(witness))
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        a = Authority(folder/"service.db", cfg, service, lambda: 100)
        w = Witness(folder/"witness.db", cfg, witness)
        def cmd(k, op, args):
            s = a.status()
            return command(k, cfg, s["revision"], s["head"], op, args, 200)
        for name, k, role in (("d",dev,"developer"),("r",reviewer,"reviewer"),("e",executor,"executor")):
            a.apply(cmd(root,"grant",{"id":name,"subject":public(k),"role":role,"resource":"demo-repo","until":200}))
        d = hashlib.sha256(b"synthetic patch").hexdigest()
        a.apply(cmd(dev,"submit",{"grant":"d","intent":"patch","resource":"demo-repo","digest":d}))
        a.apply(cmd(reviewer,"approve",{"grant":"r","intent":"patch","digest":d,"until":150}))
        anchor = w.anchor(a.export())
        result = ReceiptAdapter(a, WitnessReader(folder/"witness.db",cfg)).execute(
            cmd(executor,"execute",{"grant":"e","intent":"patch","digest":d,"receipt":anchor}))
        w.anchor(a.export())
        return result


def main():
    parser = argparse.ArgumentParser(description="ZenForge v0.3 experimental local receipt demonstration")
    parser.add_argument("operation", choices=["demo"])
    parser.parse_args()
    print(json.dumps(demo(), indent=2))


if __name__ == "__main__":
    main()
