"""Minimal DER (X.690) reader and writer for the delegation vectors and reference verifier.

Only what the tools need: walk tag-length-value items, rebuild them, and list the extension OIDs of
a certificate without trusting an X.509 library (some libraries refuse to parse a certificate with
duplicate extensions, which is exactly what rule R1 must detect).
"""

from __future__ import annotations

from dataclasses import dataclass

SEQUENCE = 0x30
OID = 0x06
BOOLEAN = 0x01
OCTET_STRING = 0x04
BIT_STRING = 0x03
CTX3 = 0xA3  # [3] EXPLICIT, extensions in TBSCertificate


class DerError(ValueError):
    pass


@dataclass(frozen=True)
class TLV:
    tag: int
    value: bytes

    def encode(self) -> bytes:
        return encode(self.tag, self.value)


def _length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def encode(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _length(len(value)) + value


def read(data: bytes, pos: int = 0) -> tuple[TLV, int]:
    """Read one item at pos; return it and the position after it. Strict DER lengths."""
    if pos + 2 > len(data):
        raise DerError("truncated header")
    tag = data[pos]
    if tag & 0x1F == 0x1F:
        raise DerError("high tag numbers are not used here")
    first = data[pos + 1]
    pos += 2
    if first < 0x80:
        n = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise DerError("bad length")
        n = int.from_bytes(data[pos:pos + count], "big")
        if n < 0x80 or data[pos] == 0:
            raise DerError("non-minimal length")
        pos += count
    if pos + n > len(data):
        raise DerError("truncated value")
    return TLV(tag, data[pos:pos + n]), pos + n


def children(value: bytes) -> list[TLV]:
    out, pos = [], 0
    while pos < len(value):
        item, pos = read(value, pos)
        out.append(item)
    return out


def read_exactly_one(data: bytes) -> TLV:
    item, end = read(data)
    if end != len(data):
        raise DerError("trailing data")
    return item


def decode_oid(value: bytes) -> str:
    if not value:
        raise DerError("empty OID")
    arcs, acc = [], 0
    for i, b in enumerate(value):
        if b == 0x80 and (i == 0 or not value[i - 1] & 0x80):
            raise DerError("non-minimal OID arc")  # DER: no leading 0x80 in an arc
        acc = (acc << 7) | (b & 0x7F)
        if not b & 0x80:
            arcs.append(acc)
            acc = 0
    if value[-1] & 0x80:
        raise DerError("truncated OID")
    first = arcs[0]
    head = [0, first] if first < 40 else ([1, first - 40] if first < 80 else [2, first - 80])
    return ".".join(str(a) for a in head + arcs[1:])


def encode_oid(dotted: str) -> bytes:
    arcs = [int(a) for a in dotted.split(".")]
    out = bytearray()
    for a in [arcs[0] * 40 + arcs[1], *arcs[2:]]:
        chunk = [a & 0x7F]
        a >>= 7
        while a:
            chunk.append(0x80 | (a & 0x7F))
            a >>= 7
        out.extend(reversed(chunk))
    return encode(OID, bytes(out))


def split_certificate(der: bytes) -> tuple[TLV, TLV, TLV]:
    """Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }."""
    cert = read_exactly_one(der)
    if cert.tag != SEQUENCE:
        raise DerError("certificate is not a SEQUENCE")
    parts = children(cert.value)
    if len(parts) != 3 or parts[0].tag != SEQUENCE or parts[1].tag != SEQUENCE or parts[2].tag != BIT_STRING:
        raise DerError("certificate shape")
    return parts[0], parts[1], parts[2]


def tbs_fields(tbs: TLV) -> list[TLV]:
    return children(tbs.value)


def extensions(der: bytes) -> list[tuple[str, bool, bytes]]:
    """(oid, critical, value) for every extension, in order, duplicates kept."""
    tbs, _, _ = split_certificate(der)
    out = []
    for field in tbs_fields(tbs):
        if field.tag != CTX3:
            continue
        seq = read_exactly_one(field.value)
        for ext in children(seq.value):
            parts = children(ext.value)
            if len(parts) not in (2, 3) or parts[0].tag != OID:
                raise DerError("extension shape")
            critical = len(parts) == 3 and parts[1].tag == BOOLEAN and parts[1].value == b"\xff"
            out.append((decode_oid(parts[0].value), critical, parts[-1].value))
    return out


def rebuild_certificate(tbs: bytes, sig_alg: bytes, signature: bytes) -> bytes:
    """Assemble a certificate from an encoded TBS, an encoded AlgorithmIdentifier and raw signature bytes."""
    return encode(SEQUENCE, tbs + sig_alg + encode(BIT_STRING, b"\x00" + signature))
