"""AES-256-GCM sealing for refresh tokens at rest.

Same format as the gateway's keyring ("v1.<kid>.<base64url(nonce||ciphertext)>"), with the
owner's subject as additional data so a ciphertext copied onto another user's row will not open.
"""

from __future__ import annotations

import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class VaultError(Exception):
    pass


class Keyring:
    def __init__(self, keys: dict[str, bytes], active: str) -> None:
        if active not in keys:
            raise VaultError(f"active key {active!r} missing")
        for kid, key in keys.items():
            if not kid or "." in kid:
                raise VaultError(f"invalid key id {kid!r}")
            if len(key) != 32:
                raise VaultError(f"key {kid!r} must be 32 bytes")
        self._aeads = {kid: AESGCM(k) for kid, k in keys.items()}
        self.active = active

    def seal(self, plaintext: str, owner: str) -> str:
        nonce = os.urandom(12)
        ct = self._aeads[self.active].encrypt(nonce, plaintext.encode(), owner.encode())
        return f"v1.{self.active}." + base64.urlsafe_b64encode(nonce + ct).rstrip(b"=").decode()

    def open(self, sealed: str, owner: str) -> str:
        try:
            version, kid, body = sealed.split(".", 2)
        except ValueError as e:
            raise VaultError("malformed ciphertext") from e
        if version != "v1" or kid not in self._aeads:
            raise VaultError(f"unknown key {kid!r}")
        raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
        try:
            return self._aeads[kid].decrypt(raw[:12], raw[12:], owner.encode()).decode()
        except Exception as e:  # InvalidTag
            raise VaultError("decryption failed") from e
