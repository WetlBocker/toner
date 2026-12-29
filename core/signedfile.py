"""Small JSON files signed with Ed25519: {"payload": text, "signatures": {key id: signature}}. The text is what was signed, byte for byte, so
nothing in it is believed (or even parsed) before a signature by one of the caller's own keys fits. The CVE database's manifest
(core/cvedb.py) and a release's signature (core/updates.py) are both this."""
import base64
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


class Unreadable(ValueError):
    """Not a signed file at all."""


class NotSigned(ValueError):
    """No key of ours signed exactly this text."""


def key_id(key):
    """The short name of a public key (base64) in a file's signatures."""
    return hashlib.sha256(base64.b64decode(key)).hexdigest()[:16]


def opened(raw, keys):
    """What the payload says, once one of `keys` (base64 public keys) has signed it. Raises Unreadable or NotSigned."""
    try:
        box = json.loads(raw)
        text, signatures = box["payload"], box["signatures"]
    except (ValueError, KeyError, TypeError):
        raise Unreadable("not a signed file") from None
    if isinstance(text, str) and isinstance(signatures, dict):
        for key in keys:
            try:
                Ed25519PublicKey.from_public_bytes(base64.b64decode(key)).verify(base64.b64decode(signatures[key_id(key)]), text.encode())
                return json.loads(text)
            except (KeyError, ValueError, TypeError, InvalidSignature):
                continue
    raise NotSigned("not signed with a known key")
