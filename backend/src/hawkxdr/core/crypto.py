"""Encryption at rest: AES-256-GCM under a versioned master key."""

import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_NONCE_BYTES = 12


class DecryptionError(Exception):
    """A stored secret could not be decrypted with the configured master key."""


class SecretBox:
    """Encrypt and decrypt small secrets.

    ``context`` is authenticated but not stored: a ciphertext copied to another
    row, or relabelled with another key version, does not decrypt.
    """

    def __init__(self, master_key: bytes, version: int) -> None:
        """Use the 32-byte ``master_key``, recorded as ``version``."""
        if len(master_key) != 32:
            raise ValueError("master key must be 32 bytes")
        self._aead = AESGCM(master_key)
        self.version = version

    def encrypt(self, plaintext: bytes, context: str) -> bytes:
        """Return ``nonce || ciphertext || tag``."""
        nonce = secrets.token_bytes(_NONCE_BYTES)
        return nonce + self._aead.encrypt(nonce, plaintext, self._aad(context, self.version))

    def decrypt(self, blob: bytes, context: str, version: int) -> bytes:
        """Reverse :meth:`encrypt`, or raise :class:`DecryptionError`."""
        if version != self.version:
            raise DecryptionError(f"no master key for version {version}")
        try:
            return self._aead.decrypt(
                blob[:_NONCE_BYTES], blob[_NONCE_BYTES:], self._aad(context, version)
            )
        except (InvalidTag, ValueError) as error:
            raise DecryptionError("ciphertext did not authenticate") from error

    @staticmethod
    def _aad(context: str, version: int) -> bytes:
        return f"{context}:v{version}".encode()
