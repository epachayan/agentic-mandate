"""The orchestrator keeps its mTLS calls working past the hour an SVID lives."""

from __future__ import annotations

import asyncio
import datetime as dt
import pathlib
import ssl

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from mandate_orchestrator.clients.base import ServiceClient, SvidFiles

BANK = "spiffe://mandate.internal/ns/mandate/sa/bank-agent"
PEM = serialization.Encoding.PEM


class Spire:
    """A CA that writes SVID files as spiffe-helper does."""

    def __init__(self) -> None:
        self._key = ec.generate_private_key(ec.SECP256R1())
        self._cert = (self._base("CA", self._key, "spiffe://mandate.internal")
                      .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                      .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
                      .add_extension(x509.SubjectKeyIdentifier.from_public_key(self._key.public_key()), critical=False)
                      .sign(self._key, hashes.SHA256()))

    @staticmethod
    def _base(subject: str, key: ec.EllipticCurvePrivateKey, uri: str) -> x509.CertificateBuilder:
        now = dt.datetime.now(dt.UTC)
        return (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, subject)]))
                .issuer_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CA")])).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
                .not_valid_after(now + dt.timedelta(hours=1))
                .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri)]), critical=False))

    def write(self, folder: pathlib.Path, uri: str) -> tuple[str, str, str]:
        folder.mkdir(exist_ok=True)
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (self._base("SPIRE", key, uri).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self._key.public_key()), critical=False)
                .sign(self._key, hashes.SHA256()))
        content = {"svid.pem": cert.public_bytes(PEM), "bundle.pem": self._cert.public_bytes(PEM),
                   "svid_key.pem": key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())}
        for name, data in content.items():
            (folder / name).write_bytes(data)
        return str(folder / "svid.pem"), str(folder / "svid_key.pem"), str(folder / "bundle.pem")


async def test_a_replaced_svid_is_presented_without_a_restart(tmp_path: pathlib.Path) -> None:
    spire, seen = Spire(), []
    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    cert, key, bundle = spire.write(tmp_path / "bank", BANK)
    server_tls.load_cert_chain(cert, key)
    server_tls.load_verify_locations(bundle)
    server_tls.verify_mode = ssl.CERT_REQUIRED

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        try:
            while await reader.readuntil(b"\r\n\r\n"):  # keep-alive: an old pool would go on using its connection
                seen.append(x509.load_der_x509_certificate(der).serial_number)
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            writer.close()

    def on_disk() -> int:
        return x509.load_pem_x509_certificate((tmp_path / "me" / "svid.pem").read_bytes()).serial_number

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=server_tls)
    mine = "spiffe://mandate.internal/ns/mandate/sa/orchestrator"
    files = spire.write(tmp_path / "me", mine)
    client = ServiceClient(f"https://127.0.0.1:{server.sockets[0].getsockname()[1]}", verify=SvidFiles(*files), expected_id=BANK)
    try:
        first = on_disk()
        await client.request("GET", "/", token="t")
        pool = client.http
        await client.request("GET", "/", token="t")
        assert client.http is pool, "an unchanged SVID keeps its connections"
        spire.write(tmp_path / "me", mine)
        second = on_disk()
        await client.request("GET", "/", token="t")
        await pool.aclose()
        assert seen == [first, first, second]
        (tmp_path / "me" / "svid.pem").write_text("half written")
        await client.request("GET", "/", token="t")
        assert seen[-1] == second, "a half-written file does not stop calls"
    finally:
        await client.aclose()
        server.close()


def test_missing_files_stop_start_up(tmp_path: pathlib.Path) -> None:
    with pytest.raises(OSError):
        SvidFiles(str(tmp_path / "a"), str(tmp_path / "b"), str(tmp_path / "c"))
