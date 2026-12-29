"""The hardening rules Scanning checks configurations against: written and tested in github.com/WetlBocker/toner-rule-pack, published there
as a release, and read here. Toner brings a copy (core/data/rules.json), so there are always rules; a newer one that was downloaded is used
in its place.

A release is one file, toner-rules.json: the pack as text, signed (core/signedfile.py). Toner believes nothing in it before a signature by
one of the keys below fits, refuses one older than the last it accepted, and refuses one that needs functions this Toner doesn't have.
While there is no key here, nothing is downloaded and the copy Toner brought is the one in use. The rules' scripts can only answer: see
core/rulerun.py. Nothing about the devices is sent anywhere for any of it."""
import json
import logging
import os
import re
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import NamedTuple

import requests

from core import cvedb, db, ruleformats, rulerun, signedfile, updates

log = logging.getLogger("toner")
URL = "https://github.com/WetlBocker/toner-rule-pack/releases/latest/download/toner-rules.json"
HOSTS = updates.ALLOWED_HOSTS
# The public keys a release may be signed with (toner-rule-pack's docs/publishing.md). To change the key, ship the new one beside the old one first.
KEYS = ("xDlnQ5NCZz3/lSSlc5enAgiRvB6a6xDBEsXuFba4wS0=",)
SCHEMA = 1
MAX = 8 * 1024 * 1024
EVERY, FMT = cvedb.EVERY, cvedb.FMT                                            # how often to look, and how rules_checked is written
BUNDLED = Path(__file__).resolve().parent / "data" / "rules.json"
NEW_DAYS = 60                                                                  # how long a rule that was added counts as new
_FILE = re.compile(r"toner-rules-(\d+)\.json")
_VERSION = re.compile(r"(\d{4})\.(\d\d)\.(\d\d)(?:\.(\d{1,2}))?")
_ID = re.compile(r"[a-z0-9][a-z0-9 -]*")
_lock = threading.Lock()                                                       # one update at a time
_reading = threading.Lock()
_kept = {}                                                                     # {(path, its time and size): Pack}, the last one read


class NeedsNewer(ValueError):
    """A pack that needs functions this Toner doesn't have."""


class Pack(NamedTuple):
    version: str                             # '2026.12.29', or '2026.12.29.2' for the third of a day
    sequence: int
    common: object                           # the script every vendor shares
    vendors: tuple                           # of rulerun.Vendor, in the order they are shown


def number(version):
    """A version as a number that grows: '2026.12.29.2' is 2026122902."""
    m = _VERSION.fullmatch(version or "")
    if not m:
        raise ValueError(f"{version!r} is not a version such as 2026.12.29")
    y, mo, d, n = m.groups()
    datetime(int(y), int(mo), int(d))
    return int(y + mo + d) * 100 + int(n or 0)


def _need(ok, what):
    if not ok:
        raise ValueError(what)


def _rule(r):
    text = lambda k, most=2000: isinstance(r.get(k), str) and 0 < len(r[k]) <= most
    _need(isinstance(r, dict) and text("id", 60) and _ID.fullmatch(r["id"]), f"a rule without an id: {str(r)[:80]}")
    _need(text("name", 120) and text("why") and text("fix"), f"rule {r['id']!r}: name, why and fix are texts")
    _need(r.get("severity") in rulerun.SEVERITY, f"rule {r['id']!r}: severity is FAIL or WARN")
    _need(bool(text("script", 80)) != isinstance(r.get("check"), dict), f"rule {r['id']!r}: either a script or a check")
    links = r.get("links") or []
    _need(all(len(l) == 2 and all(isinstance(x, str) for x in l) and l[1].startswith("https://") for l in links), f"rule {r['id']!r}: links are [title, https address]")
    plain = r.get("plain") or []
    _need(len(plain) in (0, 2) and all(isinstance(x, str) for x in plain), f"rule {r['id']!r}: plain is [problem, meaning]")
    if r.get("added"):
        number(r["added"])
    return rulerun.Rule(r["id"], r["name"], r["severity"], tuple(r.get("platforms") or ()), r["why"], r["fix"], tuple(map(tuple, links)), tuple(plain),
                        r.get("added") or "", r.get("script") or "", r.get("check") or {})


def parse(data):
    """The Pack in what a release says. Raises NeedsNewer, or ValueError saying what is wrong with it."""
    _need(isinstance(data, dict), "not a rule pack")
    if data.get("schema") != SCHEMA or not isinstance(data.get("level"), int) or data["level"] > rulerun.LEVEL:
        raise NeedsNewer("The newest rules need a newer version of Toner.")
    try:
        version = data["version"]
        common, vendors, ids = rulerun.compiled("common.star", data["common"]), [], set()
        for v in data["vendors"]:
            if v["format"] not in ruleformats.FORMATS:
                raise ValueError(f"vendor {v['id']!r}: no such format as {v['format']!r}")
            rules = tuple(map(_rule, v["rules"]))
            _need(rules and v["id"] and v["name"] and v["config"], f"vendor {v['id']!r}: an id, a name, a config and rules")
            twice = [r.id for i, r in enumerate(rules) if r.id in ids or r.id in {x.id for x in rules[:i]}]
            _need(not twice, f"used twice: {twice}")
            ids |= {r.id for r in rules}
            vendors.append(rulerun.Vendor(v["id"], v["name"], v["config"], v["format"], rules, rulerun.compiled(v["id"] + ".star", v["script"])))
        _need(vendors and len({v.id for v in vendors}) == len(vendors), "no vendors, or one twice")
        return Pack(version, number(version), common, tuple(vendors))
    except (KeyError, TypeError, AttributeError) as e:
        raise ValueError(f"not a rule pack: {type(e).__name__}: {e}") from None


# ---------------------------------------------------------------- the copy in use
def folder():
    return db.base_path().parent / "rules"


def _downloaded():
    """[(sequence, path)] of the downloaded packs, newest first."""
    try:
        return sorted(((int(m.group(1)), folder() / m.group(0)) for m in map(_FILE.fullmatch, os.listdir(folder())) if m), reverse=True)
    except OSError:
        return []


def _read(path):
    if path == BUNDLED:
        return parse(json.loads(path.read_text("utf-8")))
    return parse(signedfile.opened(path.read_bytes(), KEYS))


def current():
    """The Pack in use: the newest downloaded one that is signed and that this Toner can run, unless the one it brought is as new."""
    mine = _cached(BUNDLED)
    for sequence, path in _downloaded():
        if sequence <= mine.sequence:
            break
        try:
            pack = _cached(path)
            if pack.sequence == sequence:
                return pack
        except (OSError, ValueError) as e:
            log.info("hardening rules: %s was not used: %s", path.name, e)
    return mine


def downloaded():
    """Whether the rules in use were downloaded, not the ones Toner brought."""
    return current().sequence != _cached(BUNDLED).sequence


def _cached(path):
    s = path.stat()
    key = (str(path), s.st_mtime_ns, s.st_size, KEYS)
    with _reading:
        if key not in _kept:
            pack = _read(path)
            for old in [k for k in _kept if k[0] == key[0] or k[0] != str(BUNDLED) and path != BUNDLED]:
                del _kept[old]
            _kept[key] = pack
        return _kept[key]


def is_new(rule):
    """Whether a rule was added in the last NEW_DAYS days."""
    return bool(rule.added) and cvedb.now() - datetime(*map(int, rule.added.split(".")[:3]), tzinfo=timezone.utc) < timedelta(days=NEW_DAYS)


# ---------------------------------------------------------------- fetching a newer one
def update(progress=None, cancel=None):
    """Fetch the newest release when it is newer than the copy in use: True when there is a new one. Raises updates.UpdateError, leaving
    the copy that was in use in place."""
    with _lock:
        try:
            new = _update()
        except updates.UpdateError as e:
            db.set_setting("rules_error", str(e))
            raise
        db.set_setting("rules_checked", cvedb.now().strftime(FMT))
        db.set_setting("rules_error", "")
        return new


def _update():
    if not KEYS:
        raise updates.UpdateError("This version of Toner has no key to check downloaded rules with.")
    raw = _download()
    try:
        pack = parse(signedfile.opened(raw, KEYS))
    except signedfile.Unreadable:
        raise updates.UpdateError("The rules could not be read. Try again later.") from None
    except signedfile.NotSigned:
        raise updates.UpdateError("The rules are not signed with a key this Toner knows, so they were not used.") from None
    except NeedsNewer as e:
        raise updates.UpdateError(str(e)) from None
    except ValueError as e:
        raise updates.UpdateError(f"The rules could not be read, so they were discarded: {e}") from None
    if pack.sequence < int(db.get_setting("rules_sequence") or 0):
        raise updates.UpdateError("The rules offered are older than the ones Toner already had, so they were not used.")
    if pack.sequence <= current().sequence:                                   # (or this Toner brought newer ones than the last release)
        return False
    path = folder() / f"toner-rules-{pack.sequence}.json"
    part = path.with_name(f"{path.name}.{os.getpid()}.part")                  # the window and the service may both be fetching it
    try:
        folder().mkdir(parents=True, exist_ok=True)
        part.write_bytes(raw)
        os.replace(part, path)
    except OSError as e:
        raise updates.UpdateError(f"The rules could not be saved in {folder()}: {e.strerror or e}") from None
    finally:
        part.unlink(missing_ok=True)
    db.set_setting("rules_sequence", pack.sequence)
    for sequence, old in _downloaded():
        if sequence < pack.sequence:
            try:
                old.unlink()
            except OSError:                                                   # being read at this moment: a later update takes it
                pass
    return True


def _download():
    updates._check_url(URL, HOSTS)
    try:
        with requests.get(URL, stream=True, timeout=15, headers={"User-Agent": "Toner"}, **updates._proxies(URL)) as r:
            r.raise_for_status()
            updates._check_url(r.url, HOSTS)
            raw = b""
            for block in r.iter_content(updates.CHUNK):
                raw += block
                if len(raw) > MAX:
                    raise updates.UpdateError("The rules could not be read: the file is far larger than it should be.")
            return raw
    except requests.exceptions.SSLError as e:
        raise updates.UpdateError(f"The download from GitHub failed its security check: {updates._ssl_reason(e)}. {updates.trust.SSL_HINT}") from None
    except requests.RequestException as e:
        raise updates.UpdateError(f"The rules could not be downloaded: {type(e).__name__}: {str(e)[:100]}") from None


def refresh(always=False):
    """Before a scan: fetch newer rules when Settings > Scanning says it is time (`always`: whenever it isn't left to the person). A
    failure is logged and shown in Settings; the scan goes on with the rules that are here."""
    days = EVERY.get(db.get_setting("rules_update"), 1)
    if days is None or not KEYS:
        return
    try:
        checked = datetime.strptime(db.get_setting("rules_checked") or "", FMT).replace(tzinfo=timezone.utc)
    except ValueError:
        checked = None
    if not always and checked and timedelta(0) <= cvedb.now() - checked < timedelta(days=days):
        return
    try:
        update()
    except updates.UpdateError as e:
        log.info("hardening rules: not updated: %s", e)
