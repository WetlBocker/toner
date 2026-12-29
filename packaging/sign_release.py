"""The key that signs Toner's releases, and signing one (core/updates.py checks it before anything is installed).

    python packaging/sign_release.py new <file>          makes a key: the private half into <file>, the public half on screen
    python packaging/sign_release.py public <file>       the public half again
    python packaging/sign_release.py sign <asset> ...    writes <asset>.sig beside each, with the key in TONER_UPDATE_KEY

Setting it up, once: make a key somewhere outside the repository, put the file's text into the secret TONER_UPDATE_KEY of the `release`
environment on GitHub (Settings > Environments, with yourself as a required reviewer, so nobody can sign without you), keep the file
offline, and add the public half to KEYS in core/updates.py. From the release that carries it on, Toner installs signed releases only.
To change the key, ship the new public half beside the old one first.

`sign` does nothing while neither the secret nor KEYS is there, and fails when Toner would refuse what it makes."""
import base64
import json
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from core import signedfile, updates


def public_of(private):
    return base64.b64encode(private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


def load(text):
    return Ed25519PrivateKey.from_private_bytes(base64.b64decode(text.strip(), validate=True))


def new(path):
    key = Ed25519PrivateKey.generate()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)          # never over a key that is there
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(base64.b64encode(key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())).decode() + "\n")
    return public_of(key)


def signature(path, version, key, at=None):
    """The text of <asset>.sig: which file of which version, its size and SHA-256, signed."""
    payload = json.dumps({"product": updates.PRODUCT, "version": version, "file": os.path.basename(path), "size": os.path.getsize(path), "sha256": updates.file_hash(path),
                          "signed_at": at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}, sort_keys=True)
    return json.dumps({"payload": payload, "signatures": {signedfile.key_id(public_of(key)): base64.b64encode(key.sign(payload.encode())).decode()}}, indent=1)


def sign(paths, version, secret, keys):
    """The .sig files written. SystemExit when Toner would not accept them."""
    if not secret:
        if keys:
            raise SystemExit("TONER_UPDATE_KEY is not set, but this Toner knows an update key: every copy would refuse this release.")
        print("No TONER_UPDATE_KEY and no key in core/updates.py: the release is not signed.")
        return []
    try:
        key = load(secret)
    except ValueError:
        raise SystemExit("TONER_UPDATE_KEY is not a key made by this script.") from None
    if keys and public_of(key) not in keys:
        raise SystemExit("TONER_UPDATE_KEY is not one of the keys in core/updates.py: every copy would refuse this release.")
    out = []
    for path in paths:
        with open(path + ".sig", "w", encoding="utf-8") as f:
            f.write(signature(path, version, key))
        out.append(path + ".sig")
        print(f"Signed {os.path.basename(path)} with key {signedfile.key_id(public_of(key))}")
    return out


def main(args):
    if len(args) == 2 and args[0] == "new":
        try:
            pub = new(args[1])
        except FileExistsError:
            raise SystemExit(f"{args[1]} is there already: it was left as it is.") from None
        print(f"The private key is in {args[1]}: keep it out of the repository.\nThe public key, for KEYS in core/updates.py:\n{pub}")
    elif len(args) == 2 and args[0] == "public":
        with open(args[1], encoding="ascii") as f:
            print(public_of(load(f.read())))
    elif len(args) >= 2 and args[0] == "sign":
        from core.version import VERSION
        sign(args[1:], VERSION, os.environ.get("TONER_UPDATE_KEY", ""), updates.KEYS)
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
