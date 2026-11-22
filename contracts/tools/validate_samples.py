#!/usr/bin/env python3
"""Validate every event sample emitted by the service test suites against contracts/events.

Each service's tests write the events they actually produce to contracts/testdata/generated/
(<service>-<name>.json). This script is the cross-language contract gate: it fails if any
sample breaks the envelope or its payload schema, or if an expected sample is missing.
"""
import json
import pathlib
import sys

from jsonschema import Draft202012Validator, FormatChecker

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCHEMAS = {
    "io.mandate.channel.message_received.v1": "channel.message_received.v1.schema.json",
    "io.mandate.approval.decided.v1": "approval.decided.v1.schema.json",
    "io.mandate.payment.status_changed.v1": "payment.status_changed.v1.schema.json",
    "io.mandate.trust.revoked.v1": "trust.revoked.v1.schema.json",
}
EXPECTED = sys.argv[1:] or []

def load(name):
    return json.loads((ROOT / "events" / name).read_text(encoding="utf-8"))

def main() -> int:
    envelope = Draft202012Validator(load("cloudevent.schema.json"), format_checker=FormatChecker())
    payloads = {t: Draft202012Validator(load(f), format_checker=FormatChecker()) for t, f in SCHEMAS.items()}
    failures, seen = 0, set()
    for path in sorted((ROOT / "testdata" / "generated").glob("*.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        if "specversion" not in doc:
            continue  # JWKS and other non-event artefacts
        seen.add(path.stem)
        errs = [f"envelope: {e.message}" for e in envelope.iter_errors(doc)]
        v = payloads.get(doc.get("type"))
        if v is None:
            errs.append(f"unknown event type {doc.get('type')}")
        else:
            errs += [f"data{'/'.join(map(str, e.path)) and '.' + '.'.join(map(str, e.path))}: {e.message}" for e in v.iter_errors(doc["data"])]
        status = "ok" if not errs else "FAIL"
        print(f"{status:4} {path.name} ({doc.get('type')})")
        for e in errs:
            print(f"     {e}")
        failures += bool(errs)
    for name in EXPECTED:
        if name not in seen:
            print(f"FAIL missing sample {name}.json")
            failures += 1
    return 1 if failures else 0

if __name__ == "__main__":
    sys.exit(main())
