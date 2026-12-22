"""The CVE database Scanning looks versions up in: built every two hours by github.com/WetlBocker/toner-cve-data from NIST's NVD, the CVE
List and CISA's exploited list, published there as a release, and kept here (about 7 MB to download, 120 MB unpacked).

A release is a signed manifest (manifest.json) and the database it names. Toner checks the manifest's Ed25519 signature with the keys below
before reading it, refuses one older than the last it accepted, and keeps the database only when its size and SHA-256 are the manifest's.
So a copy that is here was made by whoever holds the signing key, wherever it was downloaded from. Both are kept, side by side, named by the
manifest's number; the newest pair is the one in use, and a file is never changed once it is in place (the service may be reading it).

It is fetched when it is used: refresh() before a scan, as often as Settings > Scanning says. When that fails the copy here keeps working,
and without one Scanning asks the sources online as it did before (core/advisories.py). Nothing about the devices is sent anywhere for it."""
import base64
import functools
import hashlib
import json
import logging
import lzma
import os
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import NamedTuple
from urllib.parse import quote

import requests
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from core import db, updates
from core.sqldb import sqlite3
from core.tonercve import lookup as reader
from core.tonercve.versions import SCHEMES, parse

log = logging.getLogger("toner")
MANIFEST_URL = "https://github.com/WetlBocker/toner-cve-data/releases/latest/download/manifest.json"
HOSTS = updates.ALLOWED_HOSTS
# The public keys a release may be signed with (toner-cve-data's keys/). To change the key, ship the new one beside the old one first.
KEYS = ("0FvGENyy40V3qJnyEDlWcCiiUkGyjdnyK6Z/7gE42ac=",)                      # toner-cve-2026, b5eb9d56d2e08aca
MANIFEST_MAX = 1024 * 1024
EVERY = {"scan": 0, "daily": 1, "weekly": 7, "manual": None}                  # Settings > Scanning: days between looks for a newer one
FMT = "%Y-%m-%d %H:%M:%S"                                                      # cve_checked, in UTC
LICENCE = ("Vulnerability data: NIST's NVD, the CVE List and CISA's Known Exploited Vulnerabilities catalog. This product uses the NVD API but is not "
           "endorsed or certified by the NVD. CVE is a trademark of The MITRE Corporation, whose "
           "<a href='https://www.cve.org/Legal/TermsOfUse'>terms of use</a> apply to the CVE List; the database here carries them in full.")
_FILE = re.compile(r"toner-cve-(\d+)\.(?:db|json)")
_lock = threading.Lock()                                                       # one update at a time


class Unreadable(Exception):
    """The copy here could not be read: the message is shown as the row's reason."""


class Found(NamedTuple):
    state: str            # 'affected', 'clean' or 'unconfirmed'
    hits: list            # the CVEs that affect the version, newest first: {cve, cvss, title, summary, fixed, conditions, kev}
    maybe: list           # the same, for CVEs that may affect it: what is published doesn't settle it
    unread: list          # CVEs of the product that give no version to compare with
    readable: bool        # False: the version is written in a way the database can't compare


def now():
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------- the signed manifest
def key_id(key):
    return hashlib.sha256(base64.b64decode(key)).hexdigest()[:16]


def _opened(raw):
    """The manifest in a signed file's bytes. UpdateError unless a key of ours signed exactly this text."""
    try:
        box = json.loads(raw)
        text, signatures = box["payload"], box["signatures"]
    except (ValueError, KeyError, TypeError):
        raise updates.UpdateError("The CVE database's manifest could not be read. Try again later.") from None
    if isinstance(text, str) and isinstance(signatures, dict):
        for key in KEYS:
            try:
                Ed25519PublicKey.from_public_bytes(base64.b64decode(key)).verify(base64.b64decode(signatures[key_id(key)]), text.encode())
                return json.loads(text)
            except (KeyError, ValueError, TypeError, InvalidSignature):
                continue
    raise updates.UpdateError("The CVE database is not signed with a key this Toner knows, so it was not used.")


# ---------------------------------------------------------------- the copy on this computer
def folder():
    return db.base_path().parent / "cvedata"


def _path(sequence, kind="db"):
    return folder() / f"toner-cve-{sequence}.{kind}"


def _current():
    """(number, manifest) of the newest copy here whose manifest is signed, or (None, None)."""
    try:
        numbers = {int(m.group(1)) for m in map(_FILE.fullmatch, os.listdir(folder())) if m}
    except OSError:
        return None, None
    for n in sorted(numbers, reverse=True):
        try:
            m = _opened(_path(n, "json").read_bytes())
            if m["sequence"] == n and _path(n).is_file():
                return n, m
        except (OSError, updates.UpdateError, KeyError):
            continue
    return None, None


def installed():
    """The number of the copy in use (when it was built, in Unix seconds), or None."""
    return _current()[0]


def manifest():
    return _current()[1]


def _when(text):
    try:
        return datetime.fromisoformat(text)
    except (ValueError, TypeError):
        return None


def date():
    """The day the copy here was built ('2026-12-22'), or ''."""
    return str((manifest() or {}).get("built_at") or "")[:10]


def stale():
    """True when the copy here, or a source it was built from, is older than it should be by now. One missed build is not: the limit is
    three days, or ten when Settings > Scanning only fetches it weekly or by hand."""
    m = manifest()
    if not m:
        return False
    limit = now() - timedelta(days=3 if EVERY.get(db.get_setting("cve_update"), 1) in (0, 1) else 10)
    times = [_when(m.get("built_at"))] + [_when(s.get("read_at")) for s in (m.get("sources") or {}).values()]
    return any(t < limit for t in times if t)


# ---------------------------------------------------------------- fetching it
def update(progress=None, cancel=None):
    """Fetch the newest release when it is newer than the copy here: True when there is a new copy, False when there was nothing newer.
    Raises updates.UpdateError, leaving the copy that was here in place."""
    with _lock:
        try:
            new = _update(progress, cancel)
        except updates.UpdateError as e:
            db.set_setting("cve_error", "" if str(e) == "cancelled" else str(e))
            raise
        db.set_setting("cve_checked", now().strftime(FMT))
        db.set_setting("cve_error", "")
        return new


def _update(progress, cancel):
    raw = _fetch_manifest()
    m = _opened(raw)
    if m.get("schema") != reader.FORMAT:
        raise updates.UpdateError("The CVE database is now in a format that needs a newer version of Toner.")
    here, n = installed(), m["sequence"]
    if n == here:
        return False
    if n < max(here or 0, int(db.get_setting("cve_sequence") or 0)):
        raise updates.UpdateError("The CVE database offered is older than the one Toner already had, so it was not used.")
    mine = f"{os.getpid()}.part"                                    # the window and the service may both be fetching it
    packed, unpacked, signed = (folder() / f"toner-cve-{n}.{kind}.{mine}" for kind in ("xz", "db", "json"))
    try:
        folder().mkdir(parents=True, exist_ok=True)
        updates.fetch(m["url"], str(packed), m["sha256"], m["size"], HOSTS, progress, cancel)
        _unpack(packed, unpacked, m["unpacked_size"], cancel)
        with _reading(unpacked) as c:
            reader.check_format(c)
            c.execute("SELECT id FROM products LIMIT 1").fetchone()
        signed.write_bytes(raw)
        if installed() != n:                                       # (the other one was not first)
            os.replace(unpacked, _path(n))
            os.replace(signed, _path(n, "json"))                   # last: a copy counts once its manifest is there
    except (lzma.LZMAError, sqlite3.Error, ValueError) as e:
        raise updates.UpdateError(f"The CVE database could not be read, so it was discarded: {e}") from None
    except OSError as e:
        raise updates.UpdateError(f"The CVE database could not be saved in {folder()}: {e.strerror or e}") from None
    finally:
        _remove(packed, unpacked, signed)
    db.set_setting("cve_sequence", n)
    _tidy(n)
    return True


def _fetch_manifest():
    updates._check_url(MANIFEST_URL, HOSTS)
    try:
        with requests.get(MANIFEST_URL, stream=True, timeout=15, headers={"User-Agent": "Toner"}, **updates._proxies(MANIFEST_URL)) as r:
            r.raise_for_status()
            updates._check_url(r.url, HOSTS)
            raw = b""
            for block in r.iter_content(updates.CHUNK):
                raw += block
                if len(raw) > MANIFEST_MAX:
                    raise updates.UpdateError("The CVE database's manifest could not be read: it is far larger than it should be.")
            return raw
    except requests.exceptions.SSLError as e:
        raise updates.UpdateError(f"The download from GitHub failed its security check: {updates._ssl_reason(e)}. {updates.trust.SSL_HINT}") from None
    except requests.RequestException as e:
        raise updates.UpdateError(f"The CVE database could not be downloaded: {type(e).__name__}: {str(e)[:100]}") from None


def _unpack(packed, target, size, cancel):
    """Unpack the .xz, stopping as soon as there is more of it than the manifest says."""
    unxz, got = lzma.LZMADecompressor(format=lzma.FORMAT_XZ), 0
    with open(packed, "rb") as f, open(target, "wb") as out:
        while not unxz.eof:
            if cancel is not None and cancel.is_set():
                raise updates.UpdateError("cancelled")
            block = f.read(updates.CHUNK) if unxz.needs_input else b""
            if unxz.needs_input and not block:
                break
            data = unxz.decompress(block, 4 * 1024 * 1024)
            got += len(data)
            if got > size:
                raise updates.UpdateError("The CVE database is larger than its manifest says. It was discarded.")
            out.write(data)
    if not unxz.eof or got != size:
        raise updates.UpdateError("The CVE database was cut short. It was discarded.")


def _remove(*paths):
    for p in paths:
        try:
            os.remove(p)
        except OSError:                                            # not there, or being read at this moment: a later update takes it
            pass


def _tidy(keep):
    """Remove the copies before this one, and what an update that was killed left behind."""
    for p in folder().iterdir():
        m = _FILE.fullmatch(p.name)
        try:
            if int(m.group(1)) < keep if m else p.name.endswith(".part") and time.time() - p.stat().st_mtime > 86400:
                _remove(p)
        except OSError:
            pass


def refresh(always=False):
    """Before the database is used: fetch a newer one when Settings > Scanning says it is time (`always`: whenever it isn't left to the
    person). A failure is logged and shown in Settings; the scan goes on with the copy here, or without one."""
    days = EVERY.get(db.get_setting("cve_update"), 1)
    if days is None:
        return
    try:
        checked = datetime.strptime(db.get_setting("cve_checked") or "", FMT).replace(tzinfo=timezone.utc)
    except ValueError:
        checked = None
    if not always and checked and installed() is not None and timedelta(0) <= now() - checked < timedelta(days=days):
        return
    try:
        update()
    except updates.UpdateError as e:
        log.info("CVE database: not updated: %s", e)


# ---------------------------------------------------------------- reading it
class _reading:
    """`with _reading(path) as connection`: the file opened to read only, never locked or written beside."""

    def __init__(self, path):
        p = path.as_posix()
        self.uri = "file://" + quote(p if p.startswith("/") else "/" + p) + "?mode=ro&immutable=1"

    def __enter__(self):
        self.c = sqlite3.connect(self.uri, uri=True)
        return self.c

    def __exit__(self, *_):
        self.c.close()


def _ask(question):
    """question(connection) on the copy here, or None without one. Raises Unreadable; a damaged copy is let go, so the next update
    fetches it again."""
    for last in (False, True):
        n = installed()
        if n is None:
            return None
        try:
            with _reading(_path(n)) as c:
                reader.check_format(c)
                return question(c)
        except (sqlite3.OperationalError, OSError) as e:
            if last or installed() == n:                           # else: replaced by a newer one at this moment, so read that
                raise Unreadable(f"The CVE database could not be read: {e}") from None
        except (sqlite3.DatabaseError, ValueError) as e:
            log.warning("CVE database %s is damaged: %s", n, e)
            _remove(_path(n, "json"), _path(n))
            raise Unreadable("The CVE database on this computer is damaged. It is downloaded again at the next scan.") from None


def lookup(product, version):
    """Found for NVD's product name ('fortinet:fortios') at a version as the device writes it. None without a copy here, or when it doesn't
    hold the product or this Toner can't compare its versions. Raises Unreadable. The last few answers are kept: many devices run the same
    version, and Check CVEs asks per CVE."""
    n = installed()
    return None if n is None else _lookup(n, product, version)


@functools.lru_cache(maxsize=16)
def _lookup(_number, product, version):
    def question(c):
        row = c.execute("SELECT scheme FROM products WHERE name = ?", (product,)).fetchone()
        if not row or row[0] not in SCHEMES:                       # (a product added later, with versions this Toner can't compare)
            return None
        a = reader.lookup(c, product, version)
        about = {}
        names = [h.cve for h in a.hits]
        for i in range(0, len(names), 500):
            batch = names[i:i + 500]
            for cve, *rest in c.execute(f"SELECT cve, cvss, title, summary, kev_added FROM cves WHERE cve IN ({','.join('?' * len(batch))})", batch):
                about[cve] = rest

        def entry(h):
            cvss, title, summary, kev = about[h.cve]
            return {"cve": h.cve, "cvss": cvss, "title": title or "", "summary": "" if title else summary or "", "fixed": list(h.fixed or h.fixed_elsewhere),
                    "conditions": list(h.conditions), "kev": bool(kev)}
        return Found(a.state, [entry(h) for h in a.hits if h.confirmed], [entry(h) for h in a.hits if not h.confirmed], list(a.uncheckable),
                     parse(row[0], version) is not None)
    return _ask(question)


def exploited(cves):
    """Those of these CVEs that are on CISA's known exploited list. None without a copy here."""
    def question(c):
        out, cves_ = set(), list(cves)
        for i in range(0, len(cves_), 500):
            batch = cves_[i:i + 500]
            out |= {r[0] for r in c.execute(f"SELECT cve FROM cves WHERE kev_added IS NOT NULL AND cve IN ({','.join('?' * len(batch))})", batch)}
        return out
    return _ask(question)


def record(cve, product):
    """What the database knows of one CVE and a product: 'listed', 'not listed', 'not analysed' (NVD has not said which products it is in),
    'rejected' (withdrawn), or '' for a CVE it does not have. None without a copy here."""
    def question(c):
        row = c.execute("SELECT id, nvd_status, nvd_analysed FROM cves WHERE cve = ?", (cve,)).fetchone()
        if not row:
            return ""
        if row[1] == "Rejected":
            return "rejected"
        if c.execute("SELECT 1 FROM cve_products JOIN products p ON p.id = product_id WHERE cve_id = ? AND p.name = ?", (row[0], product)).fetchone():
            return "listed"
        return "not listed" if row[2] else "not analysed"
    return _ask(question)
