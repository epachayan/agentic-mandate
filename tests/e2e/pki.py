"""Test PKI: one CA for trust domain mandate.internal and an X.509-SVID per workload,
written in spiffe-helper's file layout (svid.pem, svid_key.pem, bundle.pem), plus the Agent Trust
Layer's own hierarchy in delegation/: a root (its key is never written), the trust authority
intermediate (pathLen 0) with its key, the trust bundle, and the JWS key for revocation lists.
Everything is generated per run and lives only in the run directory."""
import datetime as dt
import pathlib
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

out = pathlib.Path(sys.argv[1])
now = dt.datetime.now(dt.UTC)
ca_key = ec.generate_private_key(ec.SECP256R1())
ca = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "e2e SPIRE CA")]))
      .issuer_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "e2e SPIRE CA")]))
      .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
      .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=1))
      .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
      .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
      .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier("spiffe://mandate.internal")]), critical=False)
      .sign(ca_key, hashes.SHA256()))
bundle = ca.public_bytes(serialization.Encoding.PEM)
for name in ("gateway", "orchestrator", "bank-agent", "trust-authority", "trust-operator", "audit-monitor", "mcp-server"):
    d = out / name
    d.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SPIRE")]))
            .issuer_name(ca.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(hours=6))
            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(f"spiffe://mandate.internal/ns/mandate/sa/{name}")]), critical=False)
            .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(ca_key, hashes.SHA256()))
    (d / "svid.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / "svid_key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (d / "bundle.pem").write_bytes(bundle)

# Agent Trust Layer hierarchy (contracts/delegation.md section 1).
d = out / "delegation"
d.mkdir(parents=True, exist_ok=True)
root_key = ec.generate_private_key(ec.SECP256R1())
root_name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Mandate"), x509.NameAttribute(NameOID.COMMON_NAME, "e2e Agent Root")])
root = (x509.CertificateBuilder().subject_name(root_name).issuer_name(root_name).public_key(root_key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), critical=False)
        .sign(root_key, hashes.SHA256()))
inter_key = ec.generate_private_key(ec.SECP256R1())
inter_name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Mandate"), x509.NameAttribute(NameOID.COMMON_NAME, "e2e Trust Authority")])
inter = (x509.CertificateBuilder().subject_name(inter_name).issuer_name(root_name).public_key(inter_key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=1))
         .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
         .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(inter_key.public_key()), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False)
         .sign(root_key, hashes.SHA256()))
del root_key  # offline in production; here simply never written
pem = serialization.Encoding.PEM
(d / "intermediate.pem").write_bytes(inter.public_bytes(pem))
(d / "intermediate_key.pem").write_bytes(inter_key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
(d / "bundle.pem").write_bytes(root.public_bytes(pem) + inter.public_bytes(pem))
signing = ec.generate_private_key(ec.SECP256R1())
(d / "signing_key.pem").write_bytes(signing.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
print(f"SVIDs and the delegation hierarchy written to {out}")
