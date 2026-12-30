"""Audit log monitor (ADR D37): detects a rewritten trust authority audit log.

    python tools/audit-monitor/audit_monitor.py init  --url https://trust-authority:8443 ...
    python tools/audit-monitor/audit_monitor.py check --url https://trust-authority:8443 ...

`init` stores the first signed tree head, once, when an operator asks for it. `check` runs on a
schedule: it fetches the current head and accepts it only if the log behind it extends the log behind
the stored head, using the same code as `mandate_verify.py consistency`. The stored head moves only
after a successful check, so a failure repeats until someone investigates.

The keys that sign tree heads are pinned in a local file. They are never fetched from the trust
authority, which could then vouch for itself.

One JSON line on stdout says what happened. Exit 0: consistent. Exit 1: the check failed; treat it as
tampering. Exit 2: nothing could be checked (unreachable, no stored head, bad configuration).
Python standard library plus `cryptography`.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import ssl
import sys
import time
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "mandate-verify"))
import mandate_verify as mv

MAX_BODY = 1 << 20
MAX_EVIDENCE = 20  # failures kept on disk; the first ones matter most
SVID_FILES = ("svid.pem", "svid_key.pem", "bundle.pem")

Fetch = Callable[[str], bytes]


class MonitorError(Exception):
    """Nothing could be checked."""

    exit_code = 2

    def __init__(self, kind: str, detail: str) -> None:
        super().__init__(f"{kind}: {detail}")
        self.kind, self.detail = kind, detail


class TamperError(MonitorError):
    """The trust authority answered, and the answer does not fit what was stored."""

    exit_code = 1


class State:
    """The last accepted head (head.jws), the head at each accepted size (heads.log) and failures/."""

    def __init__(self, directory: Path) -> None:
        self.dir, self.head = directory, directory / "head.jws"

    def load(self) -> str:
        try:
            return self.head.read_text(encoding="ascii").strip()
        except FileNotFoundError:
            raise MonitorError("state_missing", f"{self.head} does not exist: run init once; if it existed before, find out who removed it") from None
        except (OSError, UnicodeDecodeError) as e:
            raise MonitorError("state_unreadable", str(e)) from None

    def anchor(self, keys: dict, iss: str) -> tuple[str, dict]:
        """The head to compare with: head.jws, which must agree with the end of heads.log.

        save() writes heads.log first, so a crash can leave head.jws exactly one entry behind; the newer
        entry is then the anchor. Any other difference means that one of the files was put back or edited.
        """
        stored = self.load()
        try:
            lines = (self.dir / "heads.log").read_text(encoding="ascii").splitlines()
        except FileNotFoundError:
            lines = []
        except (OSError, UnicodeDecodeError) as e:
            raise MonitorError("state_unreadable", str(e)) from None
        if not lines:
            raise MonitorError("state_missing", "heads.log is missing or empty: find out who removed it")
        try:
            head = mv.tree_head(stored, keys, iss)
            logged = [mv.tree_head(line, keys, iss) for line in lines[-2:]]
        except mv.JWSError as e:
            raise TamperError("state_invalid", f"a stored head does not verify: {e}") from None
        # An unchanged log is signed again without a new entry, so compare the trees, not the tokens.
        trees = [(h["tree_size"], h["root_hash"]) for h in logged]
        tree = (head["tree_size"], head["root_hash"])
        if tree == trees[-1]:
            return stored, head
        if tree == trees[0]:
            return lines[-1], logged[-1]
        raise TamperError("state_invalid", f"head.jws has {tree[0]} entries, but heads.log ends with {trees[-1][0]}")

    def initialised(self) -> bool:
        return self.head.exists() or (self.dir / "heads.log").exists()

    def save(self, jws: str, grew: bool) -> None:
        if grew:
            with open(self.dir / "heads.log", "a", encoding="ascii") as f:
                f.write(jws + "\n")
                f.flush()
                os.fsync(f.fileno())
        tmp = self.dir / "head.tmp"
        with open(tmp, "w", encoding="ascii") as f:
            f.write(jws + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.head)

    def keep_evidence(self, kind: str, now: float, files: dict[str, bytes]) -> None:
        root = self.dir / "failures"
        root.mkdir(exist_ok=True)
        if len(list(root.iterdir())) >= MAX_EVIDENCE:
            return
        d = root / f"{int(now)}-{kind}"
        d.mkdir(exist_ok=True)
        for name, body in files.items():
            (d / name).write_bytes(body)


def fetch_head(fetch: Fetch, keys: dict, iss: str, now: float, max_age: int) -> tuple[bytes, dict]:
    """The current signed tree head, checked for signature, issuer and age."""
    raw = fetch("/v1/audit/checkpoint")
    try:
        head = mv.tree_head(raw.decode("ascii").strip(), keys, iss)
    except (mv.JWSError, UnicodeDecodeError) as e:
        raise TamperError("checkpoint_invalid", str(e)) from None
    at = head.get("at")
    if not isinstance(at, int) or isinstance(at, bool) or abs(now - at) > max_age:
        raise TamperError("checkpoint_stale", f"signed at {at!r}, now {int(now)}, allowed difference {max_age} s")
    if head["tree_size"] < 1:
        raise MonitorError("log_empty", "the audit log has no entries yet")
    return raw, head


def init(state: State, fetch: Fetch, keys: dict, iss: str, now: float, max_age: int) -> dict:
    if state.initialised():
        raise MonitorError("already_initialised", f"{state.dir} already holds a head; init never replaces it")
    raw, head = fetch_head(fetch, keys, iss, now, max_age)
    state.save(raw.decode("ascii").strip(), grew=True)
    return {"tree_size": head["tree_size"], "root_hash": head["root_hash"]}


def check(state: State, fetch: Fetch, keys: dict, iss: str, now: float, max_age: int) -> dict:
    stored, old = state.anchor(keys, iss)
    seen: dict[str, bytes] = {"old.jws": stored.encode("ascii")}

    def recording(path: str) -> bytes:
        body = fetch(path)
        seen["proof.json" if "consistency" in path else "new.jws"] = body
        return body

    try:
        raw, new = fetch_head(recording, keys, iss, now, max_age)
        first, second = old["tree_size"], new["tree_size"]
        if second < first:
            raise TamperError("log_shrunk", f"the log had {first} entries and now has {second}")
        body = recording(f"/v1/audit/consistency?first={first}&second={second}")
        try:
            proof = json.loads(body)
        except ValueError as e:
            raise TamperError("consistency_invalid", f"proof is not JSON: {e}") from None
        jws = raw.decode("ascii").strip()
        report = mv.consistency(stored, jws, proof, keys, iss)
        if report.failures:
            raise TamperError(*report.failures[0])
    except TamperError as e:
        state.keep_evidence(e.kind, now, seen)
        raise
    state.save(jws, grew=second > first)
    return {"previous_size": first, "tree_size": second, "root_hash": new["root_hash"]}


class TrustClient:
    """GET over SPIFFE mTLS. The server's SPIFFE ID is checked before the request is sent."""

    def __init__(self, url: str, svid_dir: Path, server_id: str, timeout: float) -> None:
        u = urlsplit(url)
        if u.scheme != "https" or not u.hostname or u.path.strip("/") or u.query:
            raise MonitorError("config_invalid", f"--url must be https://host:port, got {url!r}")
        self.host, self.port, self.server_id, self.timeout = u.hostname, u.port or 443, server_id, timeout
        cert, key, bundle = (str(svid_dir / f) for f in SVID_FILES)
        try:
            self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            self.ctx.check_hostname = False  # SPIFFE identities are URIs; see _check_server
            self.ctx.load_verify_locations(cafile=bundle)
            self.ctx.load_cert_chain(cert, key)
        except OSError as e:
            raise MonitorError("svid_invalid", str(e)) from None

    def __call__(self, path: str) -> bytes:
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=self.ctx)
        try:
            conn.connect()
            self._check_server(conn.sock.getpeercert(binary_form=True))
            conn.request("GET", path)
            resp = conn.getresponse()
            body = resp.read(MAX_BODY + 1)
        except (OSError, http.client.HTTPException) as e:
            raise MonitorError("unreachable", f"{path}: {e}") from None
        finally:
            conn.close()
        if resp.status != 200:
            raise MonitorError("refused", f"{path}: HTTP {resp.status} {body[:300].decode('utf-8', 'replace')}")
        if len(body) > MAX_BODY:
            raise MonitorError("refused", f"{path}: more than {MAX_BODY} bytes")
        return body

    def _check_server(self, der: bytes | None) -> None:
        ids: list[str] = []
        if der:
            try:
                san = x509.load_der_x509_certificate(der).extensions.get_extension_for_class(x509.SubjectAlternativeName)
                ids = san.value.get_values_for_type(x509.UniformResourceIdentifier)
            except (x509.ExtensionNotFound, ValueError):
                ids = []
        if ids != [self.server_id]:
            raise MonitorError("wrong_server", f"expected {self.server_id}, got {ids}")


def wait_for_svid(directory: Path, seconds: float) -> None:
    """The spiffe-helper sidecar writes the files shortly after the pod starts."""
    deadline = time.monotonic() + seconds
    while not all((directory / f).exists() for f in SVID_FILES):
        if time.monotonic() >= deadline:
            raise MonitorError("svid_missing", f"no SVID in {directory} after {seconds:g} s")
        time.sleep(0.5)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="audit_monitor.py", description="check that the trust authority's audit log was not rewritten")
    ap.add_argument("command", choices=("init", "check"))
    ap.add_argument("--url", required=True, help="trust authority, https://host:port")
    ap.add_argument("--state-dir", required=True, type=Path)
    ap.add_argument("--trust-jwks", required=True, help="pinned keys that sign tree heads")
    ap.add_argument("--svid-dir", required=True, type=Path, help="svid.pem, svid_key.pem and bundle.pem")
    ap.add_argument("--server-id", required=True, help="SPIFFE ID of the trust authority")
    ap.add_argument("--trust-iss", default=mv.TRUST_ISS)
    ap.add_argument("--max-age", type=int, default=300, help="largest difference in seconds between now and the head's signing time")
    ap.add_argument("--timeout", type=float, default=20)
    ap.add_argument("--wait-svid", type=float, default=60)
    a = ap.parse_args(argv)
    line: dict = {"event": "audit_monitor", "command": a.command}
    try:
        try:
            keys = mv.load_jwks(a.trust_jwks)
        except (OSError, ValueError, KeyError, TypeError) as e:
            raise MonitorError("config_invalid", f"--trust-jwks: {e}") from None
        wait_for_svid(a.svid_dir, a.wait_svid)
        client = TrustClient(a.url, a.svid_dir, a.server_id, a.timeout)
        try:
            line |= {"result": "ok", **(init if a.command == "init" else check)(State(a.state_dir), client, keys, a.trust_iss, time.time(), a.max_age)}
        except OSError as e:
            raise MonitorError("state_unwritable", str(e)) from None
        code = 0
    except MonitorError as e:
        line |= {"result": "tampering_suspected" if e.exit_code == 1 else "not_checked", "kind": e.kind, "detail": e.detail}
        code = e.exit_code
    print(json.dumps(line), flush=True)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
