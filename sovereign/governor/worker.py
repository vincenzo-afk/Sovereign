"""Out-of-process Governor worker.

Runs a Governor in its own OS process, speaking JSON lines over stdin/stdout.
This is what makes the Phase 4 exit test literal: the test kills this
process and checks the World stays safe.

    python -m sovereign.governor.worker [--kind rules|groq]
"""
from __future__ import annotations

import argparse
import json
import sys

from .base import GovernorInput


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--kind", default="rules", choices=["rules", "groq"])
    args = ap.parse_args(argv)
    if args.kind == "groq":
        from .groq_gov import GroqGovernor
        gov = GroqGovernor()
    else:
        from .rules import RuleGovernor
        gov = RuleGovernor()
    out = sys.stdout
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
            if msg.get("op") == "ping":
                reply = {"id": msg.get("id"), "ok": True, "pong": True}
            else:
                verdict = gov.decide(GovernorInput(**msg["input"]))
                reply = {"id": msg.get("id"), "ok": True, "verdict": verdict.to_dict()}
        except Exception as exc:  # report, never crash silently
            reply = {"id": None, "ok": False, "error": f"{type(exc).__name__}: {exc}"}
        out.write(json.dumps(reply) + "\n")
        out.flush()


if __name__ == "__main__":
    main()
