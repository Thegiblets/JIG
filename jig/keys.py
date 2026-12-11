"""Ed25519 keys. Public keys are written "ed25519:<64 hex>".

Ed25519 signatures are deterministic: the same key and data always give the
same signature, which is what lets replay compare signatures byte for byte.
"""

import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .errors import JigError

_PUBLIC = re.compile(r"^ed25519:[0-9a-f]{64}$")
_SIG = re.compile(r"^[0-9a-f]{128}$")


def generate():
    """A new private key."""
    return Ed25519PrivateKey.generate()


def from_seed(seed):
    """A private key from 32 bytes. For tests and demo keys only."""
    return Ed25519PrivateKey.from_private_bytes(seed)


def public_name(private_key):
    raw = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return "ed25519:" + raw.hex()


def check_public(name, where="$"):
    if not isinstance(name, str) or not _PUBLIC.match(name):
        raise JigError("E_KEY_FORMAT", "public key must be ed25519: and 64 lowercase hex digits", where)


def sign(private_key, text):
    """Hex signature over the UTF-8 bytes of text."""
    return private_key.sign(text.encode("utf-8")).hex()


def verify(public, text, signature, where="$"):
    """Raise E_SIG_FORMAT or E_SIG_INVALID unless signature is public's signature over text."""
    check_public(public, where)
    if not isinstance(signature, str) or not _SIG.match(signature):
        raise JigError("E_SIG_FORMAT", "signature must be 128 lowercase hex digits", where)
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public[len("ed25519:"):]))
    try:
        key.verify(bytes.fromhex(signature), text.encode("utf-8"))
    except InvalidSignature:
        raise JigError("E_SIG_INVALID", "signature doesn't verify", where) from None
