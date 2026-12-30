"""Certificates like SPIRE's, and a TLS server that holds one."""

from __future__ import annotations

import asyncio
import contextlib
import datetime as dt
import json
import pathlib
import ssl
from collections.abc import AsyncIterator
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

Ca = tuple[x509.Certificate, ec.EllipticCurvePrivateKey]


def _name(text: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, text)])


def _builder(subject: str, issuer: str, key: ec.EllipticCurvePrivateKey, uri: str) -> x509.CertificateBuilder:
    now = dt.datetime.now(dt.UTC)
    return (x509.CertificateBuilder().subject_name(_name(subject)).issuer_name(_name(issuer)).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri)]), critical=False))


def _ca() -> Ca:
    key = ec.generate_private_key(ec.SECP256R1())
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    cert = (_builder("CA", "CA", key, "spiffe://mandate.internal").add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(ski, critical=False)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True).sign(key, hashes.SHA256()))
    return cert, key


def write_svid(folder: pathlib.Path, sa: str = "mcp-server", ca: Ca | None = None) -> Ca:
    """svid.pem, svid_key.pem and bundle.pem, as spiffe-helper writes them. Returns the CA."""
    ca = ca or _ca()
    folder.mkdir(exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (_builder("SPIRE", "CA", key, f"spiffe://mandate.internal/ns/mandate/sa/{sa}")
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca[1].public_key()), critical=False).sign(ca[1], hashes.SHA256()))
    pem = serialization.Encoding.PEM
    (folder / "svid.pem").write_bytes(cert.public_bytes(pem))
    (folder / "svid_key.pem").write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (folder / "bundle.pem").write_bytes(ca[0].public_bytes(pem))
    return ca


@contextlib.asynccontextmanager
async def serve_bank(folder: pathlib.Path, ca: Ca, sa: str, answer: dict[str, Any]) -> AsyncIterator[int]:
    """An mTLS server with the identity sa that answers every request with answer."""
    write_svid(folder, sa, ca)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(folder / "svid.pem", folder / "svid_key.pem")
    ctx.load_verify_locations(folder / "bundle.pem")
    ctx.verify_mode = ssl.CERT_REQUIRED
    body = json.dumps(answer).encode()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(ConnectionError, asyncio.IncompleteReadError):
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: "
                         + str(len(body)).encode() + b"\r\n\r\n" + body)
            await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=ctx)
    try:
        yield server.sockets[0].getsockname()[1]
    finally:
        server.close()
