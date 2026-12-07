"""RMP v0.1 cryptography (see docs/SPEC.md, section 5).

What this module does — and why:

* Ed25519 signing: proves WHO sent a message and that its content was
  not altered. Every RMP message is signed. Ed25519 was chosen because
  it is fast, has small keys (32 bytes) and is the modern standard for
  signing.
* X25519 key exchange + HKDF + ChaCha20-Poly1305: encrypts messages
  end to end (E2EE) so only the recipient can read them. The sender
  generates a fresh ephemeral key for each message (partial forward
  secrecy: even if a key leaks, earlier messages stay protected).

Dependency: everything here uses the `cryptography` library (Python).
It is required to run the RMP — there is no "no cryptography" version,
because an emergency protocol without signing would let anyone forge
an SOS or an official announcement. If the library is not installed,
this module raises a clear error explaining how to install it.
"""

from __future__ import annotations

import hashlib
import os

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    HAS_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover - environment without the dependency
    HAS_CRYPTOGRAPHY = False

INSTALL_HINT = (
    "The 'cryptography' library is not installed. "
    "Install it with: pip install cryptography  (or pip install -r requirements.txt)"
)


def require_cryptography() -> None:
    """Raise an explanatory error if the cryptography library is missing."""
    if not HAS_CRYPTOGRAPHY:
        raise RuntimeError(INSTALL_HINT)


# ---------------------------------------------------------------------------
# Signing (Ed25519)
# ---------------------------------------------------------------------------

def generate_signing_key() -> "ed25519.Ed25519PrivateKey":
    """Generate a new Ed25519 private key (random, secure)."""
    require_cryptography()
    return ed25519.Ed25519PrivateKey.generate()


def public_key_bytes(private_key: "ed25519.Ed25519PrivateKey") -> bytes:
    """Extract the raw public key (32 bytes) from a private key."""
    require_cryptography()
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def load_public_key(raw: bytes) -> "ed25519.Ed25519PublicKey":
    """Rebuild an Ed25519 public key from its 32 raw bytes."""
    require_cryptography()
    return ed25519.Ed25519PublicKey.from_public_bytes(raw)


def sign(private_key: "ed25519.Ed25519PrivateKey", data: bytes) -> bytes:
    """Sign `data` and return the signature (64 bytes)."""
    require_cryptography()
    return private_key.sign(data)


def verify_signature(public_key_raw: bytes, signature: bytes, data: bytes) -> None:
    """Verify an Ed25519 signature.

    Returns nothing if it is valid; raises InvalidSignature if it is
    fake or if the data was altered.
    """
    require_cryptography()
    public_key = load_public_key(public_key_raw)
    public_key.verify(signature, data)  # raises InvalidSignature if invalid


def node_id_from_public_key(public_key_raw: bytes) -> str:
    """A node's address: SHA-256 of its Ed25519 public key, in hex.

    That is why the address is the identity itself: anyone who knows the
    public key can compute the node_id, and nobody can impersonate
    another node without holding the corresponding private key — the
    signature proves it.
    """
    return hashlib.sha256(public_key_raw).hexdigest()


# ---------------------------------------------------------------------------
# End-to-end encryption (X25519 + HKDF + ChaCha20-Poly1305)
# ---------------------------------------------------------------------------

def generate_encryption_key() -> "x25519.X25519PrivateKey":
    """Generate a new X25519 private key (for encrypting messages)."""
    require_cryptography()
    return x25519.X25519PrivateKey.generate()


def encryption_public_key_bytes(private_key: "x25519.X25519PrivateKey") -> bytes:
    """Extract the raw X25519 public key (32 bytes)."""
    require_cryptography()
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def load_encryption_public_key(raw: bytes) -> "x25519.X25519PublicKey":
    """Rebuild an X25519 public key from its 32 raw bytes."""
    require_cryptography()
    return x25519.X25519PublicKey.from_public_bytes(raw)


def encrypt_for(recipient_pubkey_raw: bytes, plaintext: bytes) -> dict[str, bytes]:
    """Encrypt `plaintext` for the owner of `recipient_pubkey_raw`.

    Returns an envelope with three parts:
    * `ephemeral_pubkey`: an ephemeral public key generated just for
      this message — the recipient combines it with their own private
      key to arrive at the same secret.
    * `nonce`: a unique random number required by ChaCha20-Poly1305.
    * `ciphertext`: the encrypted text (it already includes the
      authentication tag: any alteration is detected on decryption).

    The encryption key is derived from the shared secret with
    HKDF-SHA256, using the label "rmp-v1-e2ee" so this key is never
    confused with another protocol's.
    """
    require_cryptography()
    ephemeral_private = x25519.X25519PrivateKey.generate()
    recipient_public = load_encryption_public_key(recipient_pubkey_raw)
    shared_secret = ephemeral_private.exchange(recipient_public)
    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"rmp-v1-e2ee",
    ).derive(shared_secret)
    nonce = os.urandom(12)  # ChaCha20-Poly1305 uses a 12-byte nonce
    ciphertext = ChaCha20Poly1305(key).encrypt(nonce, plaintext, None)
    return {
        "ephemeral_pubkey": encryption_public_key_bytes(ephemeral_private),
        "nonce": nonce,
        "ciphertext": ciphertext,
    }


def decrypt_with(private_key: "x25519.X25519PrivateKey", envelope: dict[str, bytes]) -> bytes:
    """Decrypt an envelope created by `encrypt_for`.

    Raises an exception if the envelope was altered or if the private
    key is not the recipient's — in those cases, nothing is returned.
    """
    require_cryptography()
    ephemeral_public = load_encryption_public_key(envelope["ephemeral_pubkey"])
    shared_secret = private_key.exchange(ephemeral_public)
    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"rmp-v1-e2ee",
    ).derive(shared_secret)
    return ChaCha20Poly1305(key).decrypt(
        envelope["nonce"], envelope["ciphertext"], None
    )


__all__ = [
    "HAS_CRYPTOGRAPHY",
    "INSTALL_HINT",
    "InvalidSignature",
    "decrypt_with",
    "encrypt_for",
    "encryption_public_key_bytes",
    "generate_encryption_key",
    "generate_signing_key",
    "load_encryption_public_key",
    "load_public_key",
    "node_id_from_public_key",
    "public_key_bytes",
    "require_cryptography",
    "sign",
    "verify_signature",
]
