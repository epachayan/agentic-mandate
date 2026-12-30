"""Build/check D36's deterministic content-addressed OPA release, without OPA.

The archive is named 'mandate', so `opa run --bundle mandate` reports that exact
bundle name in same-response provenance. No optimization or source rewrite occurs.
"""

from __future__ import annotations

import argparse
import io
import json
import struct
import sys
import tarfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "contracts" / "tools"))
from decision_canonical import canonical, digest, digest_bytes, loads

OPA_VERSION = "1.10.1"
ROOT = Path(__file__).resolve().parents[1]


def stored_gzip(body: bytes) -> bytes:
    """Gzip with uncompressed blocks only (RFC 1951 3.2.4): a compressor's output differs between
    zlib builds, so compressed bytes would depend on the machine that built the release."""
    out = [b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff"]
    if not body:
        out.append(struct.pack("<BHH", 1, 0, 0xFFFF))
    for start in range(0, len(body), 65535):
        block = body[start:start + 65535]
        final = start + 65535 >= len(body)
        out.append(struct.pack("<BHH", final, len(block), len(block) ^ 0xFFFF) + block)
    out.append(struct.pack("<II", zlib.crc32(body), len(body)))
    return b"".join(out)


def check_sources(root: Path) -> None:
    """Refuse a policy or data file that the release would silently leave out."""
    policy = root / "policy"
    found = {path.relative_to(policy).as_posix() for pattern in ("*.rego", "*.json", "*.yaml", "*.yml")
             for path in policy.rglob(pattern)}
    unlisted = {name for name in found if not name.startswith("release/") and not name.endswith("_test.rego")}
    unlisted -= {"payments.rego", "data/mandate_config.json"}
    if unlisted:
        raise ValueError("policy files not in the release: " + ", ".join(sorted(unlisted)))


def release(root: Path = ROOT) -> dict[str, bytes]:
    """Return release bytes derived only from the reviewed Rego and data."""
    check_sources(root)
    files = {
        "payments.rego": (root / "policy/payments.rego").read_bytes(),
        "data.json": (root / "policy/data/mandate_config.json").read_bytes(),
    }
    config = loads(files["data.json"])
    if not isinstance(config, dict) or set(config) != {"mandate_config"}:
        raise ValueError("config must contain exactly mandate_config")
    inventory = [{"path": path, "sha256": digest_bytes(body)} for path, body in sorted(files.items())]
    revision = digest(inventory)
    files[".manifest"] = canonical({"revision": revision, "roots": [""], "rego_version": 1})
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for path, body in sorted(files.items()):
            info = tarfile.TarInfo(path)
            info.size = len(body)
            info.mode = 0o444
            archive.addfile(info, io.BytesIO(body))
    result = {
        "mandate": stored_gzip(raw.getvalue()),
        "inventory.json": canonical(inventory) + b"\n",
        "bank.env": (f"Bank__ExpectedPolicyHash={revision}\nBank__ExpectedOpaVersion={OPA_VERSION}\n").encode("ascii"),
    }
    validate_archive(result["mandate"], inventory, revision)
    return result


def validate_archive(body: bytes, inventory: list[dict[str, str]], revision: str) -> None:
    """Independently reject extra, duplicate, missing or changed archive inputs."""
    expected = {item["path"]: item["sha256"] for item in inventory}
    if len(expected) != len(inventory) or list(expected) != sorted(expected) or digest(inventory) != revision:
        raise ValueError("invalid policy inventory")
    with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as archive:
        members = archive.getmembers()
        names = [member.name for member in members]
        if len(names) != len(set(names)) or set(names) != set(expected) | {".manifest"}:
            raise ValueError("bundle members differ from inventory")
        for member in members:
            if not member.isfile():
                raise ValueError("bundle members must be regular files")
            stream = archive.extractfile(member)
            if stream is None:
                raise ValueError("missing bundle content")
            content = stream.read()
            if member.name == ".manifest":
                if loads(content) != {"revision": revision, "roots": [""], "rego_version": 1}:
                    raise ValueError("manifest does not bind the inventory")
            elif digest_bytes(content) != expected[member.name]:
                raise ValueError("bundle content differs from inventory")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="refuse stale or extra release files")
    args = parser.parse_args()
    target = ROOT / "policy/release"
    expected = release()
    if args.check:
        if not target.is_dir() or {p.name for p in target.iterdir()} != set(expected):
            parser.error("policy release files missing/extra; run python tools/build_policy_bundle.py")
        for name, body in expected.items():
            if (target / name).read_bytes() != body:
                parser.error("stale policy release: " + name)
        print("policy bundle, content inventory and version pins agree")
    else:
        target.mkdir(parents=True, exist_ok=True)
        for name, body in expected.items():
            (target / name).write_bytes(body)
        print("built policy/release: " + json.dumps(sorted(expected)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
