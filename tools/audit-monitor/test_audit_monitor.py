"""Tests for the audit log monitor: honest growth, one test per way of tampering, and SPIFFE mTLS.

    python -m unittest discover -s tools/audit-monitor -v
"""

from __future__ import annotations

import contextlib
import datetime as dt
import http.server
import io
import json
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "contracts" / "tools"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "mandate-verify"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_mandate_verify import Signer, b64

import audit_monitor as am
import gen_merkle_vectors as naive
import mandate_verify as mv

NOW = 1_800_000_000
TRUST_ID = "spiffe://mandate.internal/ns/mandate/sa/trust-authority"


class FakeLog:
    """A trust authority with a log of n entries; tests rewrite it."""

    def __init__(self, n: int) -> None:
        self.signer = Signer("ta1")
        self.entries = [mv.hashlib.sha256(f"entry/{i}".encode()).digest() for i in range(n)]
        self.at = NOW
        self.over: dict = {}
        self.requests: list[str] = []

    def grow(self, n: int) -> None:
        self.entries += [mv.hashlib.sha256(f"more/{len(self.entries) + i}".encode()).digest() for i in range(n)]

    def head(self) -> str:
        d = self.entries
        return self.signer.sign("mandate-checkpoint+jwt", {"iss": mv.TRUST_ISS, "head_hash": b64(d[-1]) if d else "", "count": len(d),
                                                           "tree_size": len(d), "root_hash": b64(naive.mth(d)), "at": self.at, **self.over})

    def __call__(self, path: str) -> bytes:
        self.requests.append(path)
        if path == "/v1/audit/checkpoint":
            return self.head().encode()
        q = dict(kv.split("=") for kv in path.split("?")[1].split("&"))
        first, second = int(q["first"]), int(q["second"])
        return json.dumps({"first": first, "second": second, "proof": [b64(p) for p in naive.subproof(first, self.entries[:second], True)]}).encode()


class MonitorTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = am.State(Path(tmp.name))
        self.log = FakeLog(21)
        self.keys = self.log.signer.keys()

    def init(self) -> dict:
        return am.init(self.state, self.log, self.keys, mv.TRUST_ISS, NOW, 300)

    def check(self) -> dict:
        return am.check(self.state, self.log, self.keys, mv.TRUST_ISS, NOW, 300)

    def refused(self, kind: str, code: int) -> None:
        before = self.state.head.read_bytes() if self.state.head.exists() else None
        with self.assertRaises(am.MonitorError) as cm:
            self.check()
        self.assertEqual((cm.exception.kind, cm.exception.exit_code), (kind, code), cm.exception.detail)
        self.assertEqual(self.state.head.read_bytes() if self.state.head.exists() else None, before, "the stored head must not move")

    def test_an_honest_log_is_followed(self):
        self.init()
        self.assertEqual(self.check()["tree_size"], 21, "unchanged log")
        self.log.grow(19)
        self.assertEqual(self.check(), {"previous_size": 21, "tree_size": 40, "root_hash": b64(naive.mth(self.log.entries))})
        self.log.grow(1)
        self.assertEqual(self.check()["previous_size"], 40, "the accepted head became the stored one")
        self.assertEqual(len((self.state.dir / "heads.log").read_text().splitlines()), 3, "each size once")

    def test_a_rewritten_entry_is_detected_and_stays_detected(self):
        self.init()
        self.log.entries[3] = bytes(32)
        self.refused("consistency_invalid", 1)
        self.log.grow(10)
        self.refused("consistency_invalid", 1)
        kept = sorted((self.state.dir / "failures").iterdir())[0]
        self.assertEqual({p.name for p in kept.iterdir()}, {"old.jws", "new.jws", "proof.json"})

    def test_a_shorter_log_is_detected(self):
        self.init()
        del self.log.entries[15:]
        self.refused("log_shrunk", 1)

    def test_a_head_signed_by_another_key_is_refused(self):
        self.init()
        self.log.signer = Signer("ta1")
        self.refused("checkpoint_invalid", 1)

    def test_an_old_or_undated_head_is_refused(self):
        self.init()
        for at in (NOW - 301, NOW + 301, None, True, "now"):
            self.log.at = at
            self.refused("checkpoint_stale", 1)
        self.log.at = NOW - 300
        self.check()

    def test_a_missing_stored_head_is_not_replaced(self):
        self.init()
        self.state.head.unlink()
        self.refused("state_missing", 2)
        with self.assertRaises(am.MonitorError) as cm:
            self.init()
        self.assertEqual(cm.exception.kind, "already_initialised", "heads.log still shows that there was one")

    def test_an_altered_stored_head_is_refused(self):
        self.init()
        self.state.head.write_text(Signer("ta1").sign("mandate-checkpoint+jwt", {"iss": mv.TRUST_ISS, "count": 1, "tree_size": 1, "root_hash": "AA", "at": NOW}))
        self.refused("state_invalid", 1)

    def grown_twice(self) -> list[str]:
        """Accepts heads of 21, 40 and 41 entries and returns heads.log."""
        self.init()
        for n in (19, 1):
            self.log.grow(n)
            self.check()
        return (self.state.dir / "heads.log").read_text().splitlines()

    def test_putting_back_an_older_head_cannot_hide_a_rewrite(self):
        for older in (0, 1):  # two entries behind, then one (which a crash can also cause)
            with self.subTest(older=older), tempfile.TemporaryDirectory() as d:
                self.state, self.log = am.State(Path(d)), FakeLog(21)
                self.keys = self.log.signer.keys()
                heads = self.grown_twice()
                self.state.head.write_text(heads[older])
                self.log.entries[40] = bytes(32)  # after the older heads, before the newest
                self.refused("consistency_invalid" if older else "state_invalid", 1)

    def test_a_crash_between_the_two_state_files_is_recovered(self):
        heads = self.grown_twice()
        self.state.head.write_text(heads[1])
        self.assertEqual(self.check()["previous_size"], 41, "compared with the newer head")
        self.assertEqual(self.check()["previous_size"], 41)

    def test_a_shortened_or_missing_heads_log_is_refused(self):
        heads = self.grown_twice()
        path = self.state.dir / "heads.log"
        path.write_text("\n".join(heads[:2]) + "\n")
        self.refused("state_invalid", 1)
        path.write_text(heads[0] + "\n" + heads[1] + "\n" + heads[2][:50])
        self.refused("state_invalid", 1)
        path.write_text("")
        self.refused("state_missing", 2)
        path.unlink()
        self.refused("state_missing", 2)

    def test_init_happens_once_and_needs_a_valid_head(self):
        self.log.over = {"iss": "https://elsewhere"}
        with self.assertRaises(am.MonitorError) as cm:
            self.init()
        self.assertEqual(cm.exception.kind, "checkpoint_invalid")
        self.assertFalse(self.state.initialised())
        self.log.over = {}
        self.init()
        with self.assertRaises(am.MonitorError) as cm:
            self.init()
        self.assertEqual(cm.exception.kind, "already_initialised")

    def test_an_unreachable_authority_is_reported_not_ignored(self):
        self.init()

        def down(_path: str) -> bytes:
            raise am.MonitorError("unreachable", "connection refused")
        with self.assertRaises(am.MonitorError) as cm:
            am.check(self.state, down, self.keys, mv.TRUST_ISS, NOW, 300)
        self.assertEqual(cm.exception.exit_code, 2)

    def test_evidence_is_bounded(self):
        self.init()
        self.log.entries[3] = bytes(32)
        for i in range(am.MAX_EVIDENCE + 5):
            with contextlib.suppress(am.TamperError):
                am.check(self.state, self.log, self.keys, mv.TRUST_ISS, NOW + i, 300)
        self.assertEqual(len(list((self.state.dir / "failures").iterdir())), am.MAX_EVIDENCE)


class ImageTest(unittest.TestCase):
    def test_the_image_holds_every_module_the_monitor_imports(self):
        root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as directory:
            for line in (root / "tools/audit-monitor/Dockerfile").read_text(encoding="ascii").splitlines():
                if line.startswith("COPY "):
                    *sources, target = line.split()[1:]
                    (Path(directory) / target).mkdir(parents=True, exist_ok=True)
                    for source in sources:
                        shutil.copy(root / source, Path(directory) / target)
            # -E and the empty folder: only the copied files can satisfy an import.
            run = subprocess.run([sys.executable, "-E", "tools/audit-monitor/audit_monitor.py", "--help"],
                                 cwd=directory, capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(run.returncode, 0, run.stderr)


class Pki:
    """One CA and an SVID per name, in spiffe-helper's file layout."""

    def __init__(self, root: Path) -> None:
        self.root, self.key = root, ec.generate_private_key(ec.SECP256R1())
        self.name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "test CA")])
        self.ca = self._cert(self.key.public_key(), "spiffe://mandate.internal", ca=True)

    def _cert(self, public: ec.EllipticCurvePublicKey, uri: str, ca: bool) -> x509.Certificate:
        now = dt.datetime.now(dt.UTC)
        return (x509.CertificateBuilder().subject_name(self.name if ca else x509.Name([])).issuer_name(self.name).public_key(public)
                .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(hours=1))
                .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
                .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri)]), critical=not ca)
                .sign(self.key, hashes.SHA256()))

    def svid(self, name: str) -> Path:
        d, key, pem = self.root / name, ec.generate_private_key(ec.SECP256R1()), serialization.Encoding.PEM
        d.mkdir()
        (d / "svid.pem").write_bytes(self._cert(key.public_key(), f"spiffe://mandate.internal/ns/mandate/sa/{name}", ca=False).public_bytes(pem))
        (d / "svid_key.pem").write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        (d / "bundle.pem").write_bytes(self.ca.public_bytes(pem))
        return d


class TransportTest(unittest.TestCase):
    """The command line over real mTLS."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.pki = Pki(self.dir)
        self.svid = self.pki.svid("audit-monitor")
        self.log = FakeLog(5)
        self.log.at = int(time.time())
        self.status = 200
        (self.dir / "state").mkdir()
        (self.dir / "jwks.json").write_text(json.dumps(self.log.signer.jwks()))

    def serve(self, name: str) -> str:
        test, d = self, self.pki.svid(name)

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(test.status)
                self.end_headers()
                self.wfile.write(test.log(self.path))

            def log_message(self, *_args: object) -> None:
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(d / "svid.pem", d / "svid_key.pem")
        ctx.load_verify_locations(d / "bundle.pem")
        ctx.verify_mode = ssl.CERT_REQUIRED
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return f"https://127.0.0.1:{srv.server_port}"

    def run_cli(self, command: str, url: str, **over: str) -> tuple[int, dict]:
        args = {"url": url, "state-dir": str(self.dir / "state"), "trust-jwks": str(self.dir / "jwks.json"), "svid-dir": str(self.svid),
                "server-id": TRUST_ID, "timeout": "5", "wait-svid": "0", **{k.replace("_", "-"): v for k, v in over.items()}}
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = am.main([command, *(x for k, v in args.items() for x in (f"--{k}", v))])
        return code, json.loads(out.getvalue())

    def test_init_then_check_then_tampering(self):
        url = self.serve("trust-authority")
        self.assertEqual(self.run_cli("check", url)[1]["kind"], "state_missing")
        self.assertEqual(self.run_cli("init", url)[0], 0)
        self.log.grow(4)
        code, line = self.run_cli("check", url)
        self.assertEqual((code, line["result"], line["previous_size"], line["tree_size"]), (0, "ok", 5, 9))
        self.log.entries[0] = bytes(32)
        code, line = self.run_cli("check", url)
        self.assertEqual((code, line["result"], line["kind"]), (1, "tampering_suspected", "consistency_invalid"))

    def test_another_workload_is_not_asked(self):
        url = self.serve("gateway")  # a valid certificate from the same CA
        code, line = self.run_cli("init", url)
        self.assertEqual((code, line["kind"]), (2, "wrong_server"))
        self.assertEqual(self.log.requests, [], "the request is not sent")

    def test_configuration_and_refusals_are_not_success(self):
        url = self.serve("trust-authority")
        self.assertEqual(self.run_cli("init", "http://127.0.0.1:1")[1]["kind"], "config_invalid")
        self.assertEqual(self.run_cli("init", url, trust_jwks=str(self.dir / "none.json"))[1]["kind"], "config_invalid")
        self.assertEqual(self.run_cli("init", url, svid_dir=str(self.dir / "none"))[1]["kind"], "svid_missing")
        self.assertEqual(self.run_cli("init", "https://127.0.0.1:1")[1]["kind"], "unreachable")
        self.status = 403
        code, line = self.run_cli("init", url)
        self.assertEqual((code, line["result"], line["kind"]), (2, "not_checked", "refused"))


if __name__ == "__main__":
    unittest.main()
