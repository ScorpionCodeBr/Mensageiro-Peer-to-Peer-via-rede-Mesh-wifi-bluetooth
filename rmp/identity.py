"""Identity of an RMP node (see docs/SPEC.md, section 3).

A node is identified by its public key: the `node_id` is the SHA-256 of
the Ed25519 public key. There is no central registry or server: anyone
generates their own identity offline, and the network trusts it because
all messages are signed (whoever lacks the private key cannot
impersonate the node).

The identity holds TWO keys, with separate roles:
* Ed25519 — sign packets and prove who you are (identity).
* X25519  — receive end-to-end encrypted messages (privacy).

Keys are saved to a file (PEM format, the industry standard) with
restricted permissions (only the owner can read it). Whoever loses
their private key loses the identity — there is no "forgot password"
in a decentralized protocol.
"""

from __future__ import annotations

import os
from pathlib import Path

from rmp import crypto


class Identity:
    """A node's keys: signing (Ed25519) + encryption (X25519)."""

    def __init__(self, signing_key, encryption_key, name: str = ""):
        self.signing_key = signing_key
        self.encryption_key = encryption_key
        self.name = name  # readable nickname, display only (not identity)

    # -- creation ---------------------------------------------------------

    @classmethod
    def generate(cls, name: str = "") -> "Identity":
        """Create a new identity, with random keys."""
        return cls(
            crypto.generate_signing_key(),
            crypto.generate_encryption_key(),
            name=name,
        )

    # -- identifiers -------------------------------------------------

    @property
    def public_key_bytes(self) -> bytes:
        """Raw Ed25519 public key (32 bytes)."""
        return crypto.public_key_bytes(self.signing_key)

    @property
    def node_id(self) -> str:
        """Node address: SHA-256 of the public key, in hexadecimal."""
        return crypto.node_id_from_public_key(self.public_key_bytes)

    @property
    def encryption_public_key_bytes(self) -> bytes:
        """Raw X25519 public key (32 bytes), for receiving encrypted messages."""
        return crypto.encryption_public_key_bytes(self.encryption_key)

    @property
    def short_id(self) -> str:
        """The first 8 characters of the node_id, for display."""
        return self.node_id[:8]

    # -- operations -------------------------------------------------------

    def sign(self, data: bytes) -> bytes:
        """Sign bytes with this node's Ed25519 key."""
        return crypto.sign(self.signing_key, data)

    # -- persistence ----------------------------------------------------

    def save(self, path: str | Path) -> Path:
        """Save the private keys to a PEM file (permission 0600: only the owner reads).

        The file contains both private keys. Guard it as you would a
        password: whoever holds this file can impersonate you on the network.
        """
        from cryptography.hazmat.primitives import serialization

        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        blob = b""
        for key in (self.signing_key, self.encryption_key):
            blob += key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        # OSError if it cannot write; restricted permissions set before writing.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, blob)
        finally:
            os.close(fd)
        return path

    @classmethod
    def load(cls, path: str | Path, name: str = "") -> "Identity":
        """Load an identity saved by `save()`."""
        from cryptography.hazmat.primitives import serialization

        data = Path(path).read_bytes()
        keys = []
        # The file has two PEM blocks concatenated; split and load one by one.
        for block in data.split(b"-----END PRIVATE KEY-----"):
            block = block.strip()
            if not block:
                continue
            block += b"\n-----END PRIVATE KEY-----\n"
            keys.append(
                serialization.load_pem_private_key(block, password=None)
            )
        if len(keys) != 2:
            raise ValueError(f"invalid identity file: {path}")
        return cls(keys[0], keys[1], name=name)

    def __repr__(self) -> str:  # pragma: no cover - debugging
        label = f" {self.name!r}" if self.name else ""
        return f"Identity({self.short_id}...{label})"
