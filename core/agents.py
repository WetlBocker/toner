"""Agents: the receiver inside Toner, the certificate and tokens that protect it, the agent script, and the agent binary.

A computer runs an agent that collects the same data Toner can collect over WinRM (core/winmon.py) and POSTs it to Toner
over HTTPS. There are two agents, with one protocol and one agent.json: the PowerShell script on a scheduled task
(Windows only, the original) and `toner-agent`, one binary built from the `agent/` folder that runs as a service on
Windows, Linux and macOS (docs/agent-design.md). Both only ever send: they open no port and take no commands. Two things
keep a stranger out of Toner:
  * a certificate Toner made for itself. The script is given its SHA-256 fingerprint and refuses any server that
    does not match, so there is nothing to trust-on-first-use and no certificate authority to set up.
  * a long random token per device. Only a hash of it is kept in Toner's database; the token itself is in
    Toner's vault (and in that device's script).
A token starts with the number of its device's organization ("12.k3J..."; Global is 0). A report opens that organization's
file and looks for the token there, and nowhere else: nothing about tokens is shared between organizations. A token from
before that has no number and is looked for in every file, until the agent's next report brings it one that has. A device
that moves to another organization leaves a note in the file it left (agent_moved), so its agent is let in and given a
token with the new number.
"""
import errno
import hashlib
import hmac
import http.server
import ipaddress
import json
import re
import secrets
import socket
from core.sqldb import sqlite3
import ssl
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone

from core import audit, db, paths, platforms, sealedfile, sqldb, tlsverify, winmon
from core.version import VERSION
from core import quiet

MAX_BODY = 1_000_000
DEFAULT_PORT = 8750
AGENT_VERSION = VERSION                 # the agent is always the same version as Toner; an agent on an older one updates itself
TOKEN_GRACE_DAYS = 7                    # an old token still works this long after the new one was first used
UNTAKEN = "9999"                        # prev_until while the new token has not been used yet (later than every date)
RENEWAL_GAP = 0.1                       # seconds between two tokens replaced in answers: each one writes the vault (see _renewal)


# ---------------------------------------------------------------- certificate
def cert_dir():
    d = paths.data_dir() / "agent"
    d.mkdir(parents=True, exist_ok=True)
    return d


def key_password():
    """The receiver key's PEM password, derived from the data key; None while no data key is open (the key is then plain)."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    key = sqldb.current_key()
    return None if key is None else HKDF(hashes.SHA256(), 32, None, b"toner-agent-key").derive(key)


def _key_pem(key):
    from cryptography.hazmat.primitives import serialization
    pw = key_password()
    if pw is None and sealedfile.keyed():
        raise sealedfile.Locked("Sign in first.")            # sign-in is set up: never write the key plain
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.BestAvailableEncryption(pw) if pw else serialization.NoEncryption())


def key_is_encrypted(key_file):
    with open(key_file, "rb") as f:
        return b"-----BEGIN ENCRYPTED PRIVATE KEY-----" in f.read()


def encrypt_key(key_file):
    """Re-write a plain receiver key encrypted. The same key, so the certificate, and every agent that pins it, stay valid."""
    from cryptography.hazmat.primitives import serialization
    with open(key_file, "rb") as f:
        key = serialization.load_pem_private_key(f.read(), None)
    sealedfile.replace_bytes(key_file, _key_pem(key))


def ensure_cert(renew=False):
    """(certificate path, key path). Made once; renew=True replaces it (every agent script must then be re-created)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    cert_file, key_file = cert_dir() / "toner-agent.crt", cert_dir() / "toner-agent.key"
    if renew or not (cert_file.exists() and key_file.exists()):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Toner agent receiver")])
        now = datetime.now(timezone.utc)
        names = [x509.DNSName("localhost")]
        try:
            names.append(x509.DNSName(socket.gethostname()))
        except Exception:
            quiet.ignored()
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
                .not_valid_after(now + timedelta(days=3650)).add_extension(x509.SubjectAlternativeName(names), False)
                .sign(key, hashes.SHA256()))
        sealedfile.replace_bytes(key_file, _key_pem(key))
        cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(cert_file), str(key_file)


def fingerprint():
    """SHA-256 of the receiver's certificate, as the agent script pins it (lower-case hex)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    cert_file, _ = ensure_cert()
    with open(cert_file, "rb") as f:
        return x509.load_pem_x509_certificate(f.read()).fingerprint(hashes.SHA256()).hex()


def renew_cert():
    ensure_cert(renew=True)
    stop()
    apply()
    return fingerprint()


# ---------------------------------------------------------------- tokens and stored reports
def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _new_token():
    """A token for a device of the organization being written to."""
    return f"{db.target()}.{secrets.token_urlsafe(32)}"


def org_in(token):
    """The organization a token (or sign-up key) names, or None for one from before they named any (those hold no dot)."""
    m = re.match(r"(\d{1,9})\.", token or "")
    return int(m.group(1)) if m else None


def token_for(device, rotate=False):
    """The device's token. One is made if there is none (or rotate=True, which stops the old agent working). When the vault holds
    another one than the table (a restored profile, a crash between the two), the table's keeps working too."""
    name = db.secret_name(device, "agent")
    import keyring
    with db.connect() as c:
        row = c.execute("SELECT token_hash FROM agent_reports WHERE device=?", (device,)).fetchone()
    revoked = row is not None and not row["token_hash"]        # never the token it had, should the vault still hold it
    token = None if rotate or revoked else keyring.get_password(db.SERVICE, name)
    if not token:
        token = _new_token()
        db.set_secret(name, token)
        with db.connect() as c:
            c.execute("INSERT INTO agent_reports(device, token_hash, token_org, issued_at) VALUES(?,?,?,?) "
                      "ON CONFLICT(device) DO UPDATE SET token_hash=excluded.token_hash, token_org=excluded.token_org, "
                      "issued_at=excluded.issued_at, prev_hash='', prev_until=''", (device, _hash(token), org_in(token), _now()))
    elif not row or row["token_hash"] != _hash(token):
        with db.connect() as c:
            c.execute("INSERT INTO agent_reports(device, token_hash, token_org, issued_at) VALUES(?,?,?,?) "
                      "ON CONFLICT(device) DO UPDATE SET prev_hash=token_hash, prev_until=?, token_hash=excluded.token_hash, "
                      "token_org=excluded.token_org, issued_at=CASE WHEN issued_at='' THEN excluded.issued_at ELSE issued_at END",
                      (device, _hash(token), org_in(token), _now(), UNTAKEN))
    return token


def replace_token(device, used):
    """A new token for the device whose agent has the token with the hash `used`. That one keeps working until TOKEN_GRACE_DAYS after
    the new one is first used (token_used), so an agent that never got the new one is not locked out. None, and nothing changes, when
    the device does not have that token any more (it was revoked, deleted, renamed or moved a moment ago) or is being moved."""
    token = _new_token()
    with db.connect() as c:                                     # the table first: were the vault first, a crash here would leave it alone with the new one
        done = c.execute("UPDATE agent_reports SET token_hash=?, token_org=?, issued_at=?, prev_hash=?, prev_until=? "
                         "WHERE device=? AND (token_hash=? OR (prev_hash=? AND prev_until>?)) "
                         "AND NOT EXISTS (SELECT 1 FROM agent_moved m WHERE m.token_hash IN (agent_reports.token_hash, agent_reports.prev_hash))",
                         (_hash(token), org_in(token), _now(), used, UNTAKEN, device, used, used, _now())).rowcount
    if not done:
        return None
    db.set_secret(db.secret_name(device, "agent"), token)
    return token


def token_used(device, token):
    """The agent reported with this token. If it is the current one, the one before it works for TOKEN_GRACE_DAYS from now."""
    with db.connect() as c:
        if c.execute("SELECT 1 FROM agent_reports WHERE device=? AND token_hash=? AND prev_until=?", (device, _hash(token), UNTAKEN)).fetchone():
            until = (datetime.now(timezone.utc) + timedelta(days=TOKEN_GRACE_DAYS)).isoformat(timespec="seconds")
            c.execute("UPDATE agent_reports SET prev_until=? WHERE device=? AND token_hash=?", (until, device, _hash(token)))


_renewing = threading.Lock()
_last_renewal = [0.0]


def _renewal(device, org, token, old):
    """The token to give a package agent in the answer to its report, or None: the current one again when it reported with the one
    before it (`old`: the answer that carried it was lost), and a new one when its token names no organization or another one, or is
    due. Making one writes the whole vault, which holds up everything else that reads a password, so they are made one at a time and
    RENEWAL_GAP apart (after an update every agent wants one); the others are asked again at their next report."""
    import keyring
    if not old and org_in(token) == org and not token_due(device):
        return None
    if not _renewing.acquire(old, 1 if old else -1):                # (one that only needs the current token again waits for its turn)
        return None
    try:
        used = _hash(token)
        with db.connect() as c:
            row = c.execute("SELECT token_hash FROM agent_reports WHERE device=?", (device,)).fetchone()
        if row and row["token_hash"] != used:                       # (replaced since it was looked up, when two reports came at once)
            current = keyring.get_password(db.SERVICE, db.secret_name(device, "agent"))
            if current and row["token_hash"] == _hash(current) and org_in(current) == org:
                return current
        if time.monotonic() - _last_renewal[0] < RENEWAL_GAP:
            return None
        _last_renewal[0] = time.monotonic()
        return replace_token(device, used)
    finally:
        _renewing.release()


def token_due(device):
    """True when tokens are set to be replaced (Settings > Agents) and this one is old enough."""
    days = int(db.get_setting("agent_token_days") or 0)
    if days <= 0:
        return False
    with db.connect() as c:
        row = c.execute("SELECT issued_at FROM agent_reports WHERE device=?", (device,)).fetchone()
    try:
        return bool(row and row["issued_at"]) and datetime.now(timezone.utc) - datetime.fromisoformat(row["issued_at"]) > timedelta(days=days)
    except ValueError:
        return False


def revoke(device):
    """Stop a computer's agent being accepted (the device stays in the inventory). Make a new script or package to start again.
    `device` can be a key from Global's lists."""
    device, org = db.split_key(device)
    with db.within(org):
        db.delete_secret(db.secret_name(device, "agent"))
        with db.connect() as c:
            c.execute("UPDATE agent_reports SET token_hash='', token_org=NULL, prev_hash='', prev_until='' WHERE device=?", (device,))


def rename(old, new):
    """A renamed device keeps its token (the secret itself moves with db.move_device_secrets) and its last report."""
    with db.connect() as c:
        for table in ("agent_reports", "agent_seen"):
            c.execute(f"DELETE FROM {table} WHERE device=?", (new,))
            c.execute(f"UPDATE {table} SET device=? WHERE device=?", (new, old))
        c.execute("UPDATE agent_metrics SET device=? WHERE device=?", (new, old))


def forget(name):
    """A deleted device's token (the secret itself goes with db.delete_device_secrets) and last report."""
    name, org = db.split_key(name)
    with db.within(org), db.connect() as c:
        for table in ("agent_reports", "agent_seen", "agent_metrics"):
            c.execute(f"DELETE FROM {table} WHERE device=?", (name,))


# ---------------------------------------------------------------- signing computers up (the package)
ENROLL_SECRET = "service:agent-enroll"
_failures = {}                                       # source address -> times of wrong keys, to slow down guessing


def enroll_key(rotate=False):
    """The sign-up key that goes in the package of the organization being written to (each has its own, so a package signs computers
    up to the organization it came from). Made once; rotate=True replaces it (old packages stop signing computers up)."""
    import keyring
    key = None if rotate else keyring.get_password(db.SERVICE, db.qualify(ENROLL_SECRET))
    if not key:
        key = f"{db.target()}.{secrets.token_urlsafe(24)}"
        db.set_secret(db.qualify(ENROLL_SECRET), key)
    return key


def key_owner(key):
    """The organization whose sign-up key this is (Global, or one that is not archived), or None. Keys are never made here. A key
    names its organization, and only that one's is compared; one from before that is compared with every organization's."""
    import keyring
    if not key:
        return None
    found, named = None, org_in(key)
    for org in [db.GLOBAL] + [r["id"] for r in db.org_rows() if not r["archived"]]:
        if named not in (None, org):
            continue
        with db.within(org):
            stored = keyring.get_password(db.SERVICE, db.qualify(ENROLL_SECRET))
        if stored and hmac.compare_digest(key.encode(), stored.encode()) and found is None:
            found = org                               # (every key is compared, so the time taken says nothing about which matched)
    return found


def safe_name(text):
    return re.sub(r"[^A-Za-z0-9_.\-]+", "-", text or "").strip("-.")[:60]


def enroll(computer, key, source=""):
    """A computer asks to be added. Returns (HTTP status, answer). Needs the right key, and sign-up turned on in the organization the
    key belongs to: the computer is added to that organization (a package downloaded in Acme signs computers up to Acme)."""
    now = time.time()
    recent = [t for t in _failures.get(source, []) if now - t < 300]
    if len(recent) >= 10:
        return 429, {"ok": False, "error": "too many wrong keys; try again later"}
    org = key_owner(key)
    if org is None:
        _failures[source] = recent + [now]
        return 401, {"ok": False, "error": "the sign-up key is wrong (the package is out of date?)"}
    with db.within(org):
        return _enroll(computer, source, org)


def _enroll(computer, source, org):
    if not db.get_setting("agent_enroll"):
        return 403, {"ok": False, "error": "Toner is not accepting new computers (Settings > Agents)."}
    name = safe_name(computer)
    if not name:
        return 400, {"ok": False, "error": "no computer name"}
    existing = next((d for d in db.list_devices() if d["name"].lower() == name.lower()), None)
    if existing:
        with db.connect() as c:
            row = c.execute("SELECT token_hash FROM agent_reports WHERE device=?", (existing["name"],)).fetchone()
        # (a row with no token is a revoked computer, not one waiting for its first agent)
        if not (existing["vendor"] == "windows" and existing["platform"] == "agent" and row is None):
            return 409, {"ok": False, "error": f"Toner already has a device named {existing['name']}. Delete it in Toner, or use its own agent script."}
        name = existing["name"]                       # a device someone added by hand, waiting for its agent
    else:
        try:
            db.save_device({"name": name, "vendor": "windows", "host": name, "port": 0, "platform": "agent", "username": "",
                            "site": "default", "verify_ssl": tlsverify.default_for_new(), "ha_expected": 0, "enabled": 1, "location": "",
                            "details": "Signed up with the agent package " + datetime.now().strftime("%Y-%m-%d"),
                            "folder_id": None, "tags": "", "fields": "", "profile_id": None})
        except sqlite3.IntegrityError:
            return 409, {"ok": False, "error": f"Toner already has a device named {name}."}
    token = token_for(name)
    audit.log("agent signed up", f"{name} from {source}")
    if not existing:                                         # a new computer appeared: say so (in the background: it is a network call)
        threading.Thread(target=_announce_new, args=(name, source, org), daemon=True).start()
    return 200, {"ok": True, "token": token, "name": name}


def _announce_new(name, source, org=None):
    try:
        from core import notify
        with db.within(org):                                  # through the organization's own alerts
            notify.announce(name, "agent sign-up", "new computer", f"signed itself up from {source}. If you did not install the agent "
                            "there, turn off sign-up or renew the key in Settings > Agents.")
    except Exception:
        quiet.ignored()


def device_for_token(token):
    """Inventory name for a token, or ''."""
    return token_owner(token)[0]


def token_owner(token):
    """(inventory name, organization) for a token; ('', None) when it is unknown. Each agent reports into its own device's
    organization, whichever one Toner is showing."""
    return _find(token)[:2]


NOBODY = ("", None, False)


def _find(token):
    """(inventory name, organization, True when it is the token before the current one) for a token, or NOBODY. Only the file of the
    organization the token names is opened, or the one the device moved to from there; a token from before they named one is looked
    for in every file."""
    if not token:
        return NOBODY
    org = org_in(token)
    return _in_every_file(_hash(token)) if org is None else _follow(_hash(token), org)


def _find_again(token, org):
    """_find for a token that was in that organization's file a moment ago."""
    with db.within(org), db.connect() as c:
        found = _here(c, _hash(token))
    return (found[0], org, found[1]) if found else _find(token)


def _orgs():
    return [db.GLOBAL] + [r["id"] for r in db.org_rows()]


def _here(c, want):
    """(device, True when it is the token before the current one) for a token's hash in the file `c` is open on, or None."""
    r = c.execute("SELECT device FROM agent_reports WHERE token_hash=?", (want,)).fetchone()
    if r:
        return r["device"], False
    r = c.execute("SELECT device FROM agent_reports WHERE prev_hash=? AND prev_until>?", (want, _now())).fetchone()
    return (r["device"], True) if r else None


def _follow(want, org, known=None):
    """Look in that organization's file, then where its notes say the device moved to (each organization once)."""
    known, seen = known or _orgs(), set()
    while org not in seen:
        if org not in known:                          # removed, maybe after its devices moved: no file is left to say where to
            return _in_every_file(want, known)
        seen.add(org)
        with db.within(org), db.connect() as c:
            found = _here(c, want)
            note = None if found else c.execute("SELECT org FROM agent_moved WHERE token_hash=?", (want,)).fetchone()
        if found:
            return found[0], org, found[1]
        if not note:
            break
        org = note["org"]
    return NOBODY


def _in_every_file(want, known=None):
    for org in known or _orgs():
        with db.within(org), db.connect() as c:
            found = _here(c, want)
        if found:
            return found[0], org, found[1]
    return NOBODY


# ---------------------------------------------------------------- devices that move to another organization (core/orgs.py)
def moving(device, dst):
    """A device of the organization being written to is about to move: leave a note where it goes, before anything else. While its
    row is still here the row is what counts, so a move that stops half-way locks nobody out, and the note keeps the row's token from
    being replaced (replace_token) once it was copied."""
    with db.connect() as c:
        for col in ("token_hash", "prev_hash"):
            c.execute(f"INSERT OR REPLACE INTO agent_moved(token_hash, org) SELECT {col}, ? FROM agent_reports WHERE device=? AND {col}<>''", (dst, device))


def moved_in(c, rows):
    """The devices of these agent_reports rows are in this file from now on (`c` is open on it): a note from the last time they left
    it would be wrong."""
    c.executemany("DELETE FROM agent_moved WHERE token_hash=?", [(h,) for r in rows for h in (r["token_hash"], r["prev_hash"]) if h])


def drop_notes():
    """Forget the notes of the organization being written to that lead to no device any more: its agent has a token with the new
    number, or it was revoked or deleted there."""
    known = _orgs()
    if db.target() not in known or len(known) < 2:              # the list of organizations could not be read: nothing can be said
        return
    with db.connect() as c:                                     # (one whose row is still here belongs to a move that is not done)
        notes = c.execute("SELECT token_hash, org FROM agent_moved m WHERE NOT EXISTS "
                          "(SELECT 1 FROM agent_reports r WHERE m.token_hash IN (r.token_hash, r.prev_hash))").fetchall()
    dead = [(n["token_hash"], n["org"]) for n in notes if _follow(n["token_hash"], n["org"], known) == NOBODY]
    if dead:
        with db.connect() as c:
            c.executemany("DELETE FROM agent_moved WHERE token_hash=? AND org=?", dead)


_last_sweep = {}                                     # organization -> when its notes were last looked through


def _sweep(org):
    """Look through an organization's notes once an hour, when one of its agents reports."""
    if time.monotonic() - _last_sweep.get(org, -3600) >= 3600:
        _last_sweep[org] = time.monotonic()
        with db.within(org):
            drop_notes()


_last_purge = [0.0]


def _numbers(text):
    return tuple(int(x) for x in str(text).split("."))


def agent_kind(text):
    """What an agent's version header says: ('none', ...) it did not say (a script from before updates, or something else),
    ('legacy', n) the plain whole numbers early package agents sent (they update), or ('current', version) a Toner version like 1.3.4."""
    text = str(text or "").strip()
    if re.fullmatch(r"\d+", text):
        return ("legacy", int(text)) if int(text) >= 2 else ("none", 0)
    if re.fullmatch(r"\d+(\.\d+){1,3}", text):
        return "current", text
    return "none", 0


def agent_outdated(text):
    """True if an agent on this version should be updated: it is older than this Toner (or from before versions matched Toner's)."""
    kind, value = agent_kind(text)
    if kind == "legacy":
        return True
    if kind != "current":
        return False
    a, b = _numbers(AGENT_VERSION), _numbers(value)
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)) > b + (0,) * (n - len(b))


def store(device, report, source="", version=0):
    """Keep the newest report, and a row of numbers for the charts."""
    with db.connect() as c:
        c.execute("UPDATE agent_reports SET received_at=?, source=?, report=?, version=? WHERE device=?",
                  (_now(), source, json.dumps(report, separators=(",", ":")), str(version or ""), device))
        mem = None
        if report.get("mem_total_mb"):
            mem = (report["mem_total_mb"] - (report.get("mem_free_mb") or 0)) / report["mem_total_mb"] * 100
        worst = max(((1 - d["free"] / d["size"]) * 100 for d in report.get("disks") or [] if d.get("size")), default=None)
        c.execute("INSERT INTO agent_metrics(device, at, cpu, memory, disk, uptime_h) VALUES(?,?,?,?,?,?)",
                  (device, metric_time(report), report.get("cpu"), mem, worst, report.get("uptime_h")))
        c.execute("INSERT INTO agent_seen(device, first_seen, last_ip) VALUES(?,?,?) "
                  "ON CONFLICT(device) DO UPDATE SET last_ip=excluded.last_ip", (device, _now(), source))
        if time.time() - _last_purge[0] > 3600:                # once an hour: keep as long as run history is kept
            _last_purge[0] = time.time()
            cutoff = (datetime.now() - timedelta(days=int(db.get_setting("retention_days")))).strftime("%Y-%m-%d %H:%M:%S")
            c.execute("DELETE FROM agent_metrics WHERE at < ?", (cutoff,))


def metric_time(report):
    """When a report's numbers were read, for the charts: the report's own `at` when it is recent (the binary agent keeps
    reports it could not send and sends them later, so a laptop's day away still fills History), else now."""
    now = datetime.now()
    try:
        at = datetime.fromisoformat(str(report.get("at") or "").replace("Z", "+00:00"))
        if at.tzinfo is not None:
            at = at.astimezone().replace(tzinfo=None)
        if timedelta(0) <= now - at <= timedelta(days=int(db.get_setting("retention_days") or 90)):
            return at.strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, TypeError):
        pass
    return now.strftime("%Y-%m-%d %H:%M:%S")


def agent_kind_of(report):
    """'binary 1.14.0 (linux/amd64)' for a report from toner-agent, 'PowerShell' for one from the script."""
    a = report.get("agent") if isinstance(report, dict) else None
    if isinstance(a, dict) and a.get("name"):
        return f"{a.get('name')} {a.get('version', '')} ({a.get('os', '?')}/{a.get('arch', '?')})".replace("  ", " ")
    return "PowerShell"


def facts(device):
    """What was installed, who was an administrator and which ports listened, as of the last check (None the first time)."""
    with db.connect() as c:
        row = c.execute("SELECT facts FROM agent_seen WHERE device=?", (device,)).fetchone()
    try:
        return json.loads(row["facts"]) if row and row["facts"] else None
    except ValueError:
        return None


def set_facts(device, data):
    with db.connect() as c:
        c.execute("INSERT INTO agent_seen(device, first_seen, facts) VALUES(?,?,?) "
                  "ON CONFLICT(device) DO UPDATE SET facts=excluded.facts", (device, _now(), json.dumps(data, separators=(",", ":"))))


def latest(device):
    """(report dict, age in minutes) of the newest report for a device, or (None, None)."""
    with db.connect() as c:
        row = c.execute("SELECT received_at, report FROM agent_reports WHERE device=?", (device,)).fetchone()
    if not row or not row["report"]:
        return None, None
    try:
        report = json.loads(row["report"])
        at = datetime.fromisoformat(row["received_at"])
    except ValueError:
        return None, None
    return report, max(0.0, (datetime.now(timezone.utc) - at).total_seconds() / 60)


def overview():
    """[{device, received_at, source, age (minutes) or None, has_token, old_script, org}] for the Settings page; in Global, every
    organization's (device is then a key, see db.dkey). old_script: see _old_script."""
    out = []

    def here():
        with db.connect() as c:
            return [dict(r) for r in c.execute("SELECT device, token_hash, received_at, source, version, issued_at, report, token_org, prev_until FROM agent_reports "
                                               "ORDER BY device COLLATE NOCASE")]
    rows = []
    for org, only in db._each_file():
        with db.within(org):
            part = here()
        rows += [{**r, "device": db.dkey(r["device"], org), "org": org} for r in part if only is None or r["device"] in only]
    now = datetime.now(timezone.utc)
    for r in rows:
        try:
            age = max(0.0, (now - datetime.fromisoformat(r["received_at"])).total_seconds() / 60) if r["received_at"] else None
        except ValueError:
            age = None
        try:
            rep = json.loads(r["report"]) if r["report"] else {}
        except ValueError:
            rep = {}
        out.append({"device": r["device"], "org": r["org"], "received_at": r["received_at"], "source": r["source"], "age": age,
                    "has_token": bool(r["token_hash"]),
                    "old_script": _old_script(r, r["org"]), "version": r["version"], "issued_at": r["issued_at"],
                    "computer": str(rep.get("computer") or ""), "os": str(rep.get("os") or ""),      # text, whatever was stored
                    "domain": str(rep.get("domain") or "") if rep.get("joined") else "",
                    "pending_reboot": bool(rep.get("reboot")), "uptime_h": rep.get("uptime_h"), "kind": agent_kind_of(rep) if rep else ""})
    return out


def tally():
    """{'agents', 'silent', 'old_scripts'} of the organization being written to, without reading the reports themselves."""
    silent_after, now = float(db.get_thresholds()["agent_silent"]["fail"]), datetime.now(timezone.utc)
    me, out = db.target(), {"agents": 0, "silent": 0, "old_scripts": 0}
    with db.connect() as c:
        rows = c.execute("SELECT token_hash, received_at, version, token_org, prev_until FROM agent_reports").fetchall()
    for r in rows:
        out["agents"] += 1
        try:
            age = (now - datetime.fromisoformat(r["received_at"])).total_seconds() / 60 if r["received_at"] else None
        except ValueError:
            age = None
        out["silent"] += bool(r["token_hash"]) and age is not None and age > silent_after
        out["old_scripts"] += _old_script(r, me)
    return out


def _old_script(r, org):
    """It is a script that cannot take a new token by itself, and the one it reports with names no organization, or the one its device
    was in before (see _find)."""
    return bool(r["token_hash"] and r["received_at"] and not r["version"] and (r["token_org"] != org or r["prev_until"] == UNTAKEN))


def cert_days_left():
    """Days until the receiver's certificate expires (agents pin it, so a new one means new scripts and packages)."""
    from cryptography import x509
    cert_file, _ = ensure_cert()
    with open(cert_file, "rb") as f:
        return (x509.load_pem_x509_certificate(f.read()).not_valid_after_utc - datetime.now(timezone.utc)).days


def check_cert(warn_days=90):
    """Warn (log, and notification channels once) when the certificate is close to the end. Returns the days left."""
    left = cert_days_left()
    if left < warn_days:
        import logging
        logging.getLogger("toner").warning("The agent certificate expires in %d days: renew it in Settings > Agents and redeploy the agents", left)
        if db.get_setting("agent_cert_warned") != datetime.now().strftime("%Y-%m"):
            db.set_setting("agent_cert_warned", datetime.now().strftime("%Y-%m"))
            threading.Thread(target=notify_cert, args=(left,), daemon=True).start()
    return left


def notify_cert(left):
    try:
        from core import notify
        notify.announce("Toner", "agent certificate", f"{left} days left",
                        "Renew it in Settings > Agents, then give each agent a new package or script.", "FAIL" if left < 30 else "WARN")
    except Exception:
        quiet.ignored()


# ---------------------------------------------------------------- the agent binary
PLATFORMS = ("windows-amd64", "windows-arm64", "linux-amd64", "linux-arm64", "darwin-arm64")
# The file for each platform. The request's text is only ever a key into this table, never part of a path.
AGENT_FILES = {p: "toner-agent-" + p + (".exe" if p.startswith("windows") else "") for p in PLATFORMS}


def agent_binary(platform):
    """Path of the toner-agent binary for 'windows-amd64' and the like, or None when this copy of Toner does not carry it. The
    installer build copies them into an `agent` folder beside the program (agent/dist when run from source)."""
    name = AGENT_FILES.get(str(platform))
    if name is None:
        return None
    import os
    base = paths.app_dir()
    for folder in (os.path.join(base, "agent"), os.path.join(base, "_internal", "agent"), os.path.join(base, "agent", "dist")):
        p = os.path.join(folder, name)
        if os.path.isfile(p):
            return p
    return None


def agent_binaries():
    """{platform: path} for the binaries this copy carries."""
    return {p: agent_binary(p) for p in PLATFORMS if agent_binary(p)}


def _file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------- the receiver
REQUEST_SECONDS = 30                    # one request's total time: the 20 s socket timeout starts again with every byte
# shortcut: one cap for everyone, so one address can still take every slot for REQUEST_SECONDS at a time; count per address if seen
_slots = threading.BoundedSemaphore(64)


def _cut(connection):
    try:
        connection.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


class _Handler(http.server.BaseHTTPRequestHandler):
    server_version = "Toner"
    protocol_version = "HTTP/1.1"

    def handle_one_request(self):
        # the timer is given the socket, never this handler: the connection is closed when the handler is let go, and a handler
        # its own timer still pointed at would stay (and an agent's next report would wait on a connection nobody reads)
        self._deadline = threading.Timer(REQUEST_SECONDS, _cut, [self.connection])
        self._deadline.daemon = True
        self._deadline.start()
        try:
            super().handle_one_request()
        finally:
            self._deadline.cancel()

    def setup(self):
        # the TLS handshake happens here, in the connection's own thread, so a client that never finishes it cannot
        # hold up the others
        self.request.settimeout(20)
        self.request = self.server.tls.wrap_socket(self.request, server_side=True)
        super().setup()

    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", ctype="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/ping":
            return self._send(200, b"Toner agent receiver\n", "text/plain")
        if self.path == "/agent.ps1":                      # an agent fetching its own update: only for a known token
            auth = self.headers.get("Authorization", "")
            if auth.lower().startswith("bearer ") and device_for_token(auth[7:].strip()):
                return self._send(200, ("\ufeff" + package_script()).encode("utf-8"), "text/plain; charset=utf-8")
            self.close_connection = True
            return self._send(401, b'{"ok":false}')
        if self.path.startswith("/agent/"):                 # toner-agent fetching a newer binary for its platform: only for a known token
            auth = self.headers.get("Authorization", "")
            if not (auth.lower().startswith("bearer ") and device_for_token(auth[7:].strip())):
                self.close_connection = True
                return self._send(401, b'{"ok":false}')
            wanted = self.path[len("/agent/"):].strip("/")
            platform = next((p for p in PLATFORMS if p == wanted), None)     # one of the five names, or nothing
            path = agent_binary(platform) if platform else None
            if not path:
                return self._send(404, b'{"ok":false,"error":"no agent binary for this platform"}')
            with open(path, "rb") as f:
                data = f.read()
            self._deadline.cancel()                         # a known agent on a slow link may take longer to download
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Toner-Agent-Sha256", hashlib.sha256(data).hexdigest())
            self.send_header("X-Toner-Agent", str(AGENT_VERSION))
            self.end_headers()
            self.wfile.write(data)
            return
        self._send(404)

    def _drain(self):
        """Read and drop a request body we are not going to use, so the answer is not lost to a connection reset."""
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if 0 < n <= MAX_BODY:
                self.rfile.read(n)
        except (ValueError, OSError):
            pass

    def _enroll(self):
        owner = self.server.owner
        try:
            n = int(self.headers.get("Content-Length") or 0)
            data = json.loads(self.rfile.read(n).decode("utf-8-sig", "replace")) if 0 < n <= 10_000 else None
        except (ValueError, OSError):
            data = None
        if not isinstance(data, dict):
            owner.rejected += 1
            return self._send(400, b'{"ok":false,"error":"bad request"}')
        code, answer = enroll(str(data.get("computer") or ""), str(data.get("key") or ""), self.client_address[0])
        if code == 200:
            owner.accepted += 1
        else:
            owner.rejected += 1
            self.close_connection = True
        self._send(code, json.dumps(answer).encode())

    def do_POST(self):
        owner = self.server.owner
        if self.path == "/enroll":
            return self._enroll()
        if self.path != "/report":
            self._drain()
            return self._send(404)
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        auth = self.headers.get("Authorization", "")
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        device, org, _ = _find(token)
        if not device:
            owner.rejected += 1
            self._drain()
            self.close_connection = True
            return self._send(401, b'{"ok":false,"error":"unknown token"}')
        if n <= 0 or n > MAX_BODY:
            owner.rejected += 1
            self.close_connection = True
            return self._send(413 if n > MAX_BODY else 400, b'{"ok":false,"error":"bad size"}')
        try:
            report = winmon.parse_report(self.rfile.read(n).decode("utf-8-sig", "replace"))
        except (ValueError, OSError):
            owner.rejected += 1
            return self._send(400, b'{"ok":false,"error":"not a report"}')
        self._deadline.cancel()                             # read in full: a busy database must not cut a known agent's answer
        device, org, old = _find_again(token, org)          # it may have been revoked, renamed or moved while the report came in
        if not device:
            owner.rejected += 1
            self.close_connection = True
            return self._send(401, b'{"ok":false,"error":"unknown token"}')
        version = (self.headers.get("X-Toner-Agent") or "").strip()[:20]
        kind, _ = agent_kind(version)
        with db.within(org):                                # into the device's own organization's file
            store(device, report, self.client_address[0], version if kind != "none" else "")
            token_used(device, token)
        owner.accepted += 1
        answer = {"ok": True}
        if kind != "none":                                  # only the package agent knows how to take these
            if agent_outdated(version):
                answer["update"] = True
            with db.within(org):
                try:
                    given = _renewal(device, org, token, old)
                    if given:
                        answer["token"] = given
                except Exception:                           # (the vault is locked, the disk is full) the report is in: say so, and try at the next one
                    quiet.ignored()
                if db.get_setting("agent_push_minutes"):      # the interval chosen in the organization's Settings > Agents; the agent changes itself only if it differs
                    answer["minutes"] = max(1, min(60, int(db.get_setting("agent_minutes") or 5)))
        self._send(200, json.dumps(answer).encode())
        try:
            _sweep(org)
        except Exception:                                   # (it is tried again in an hour)
            quiet.ignored()


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def process_request(self, request, client_address):
        if not _slots.acquire(blocking=False):
            return self.shutdown_request(request)           # full: turned away instead of given a thread
        try:
            if client_address[0] not in ("127.0.0.1", "::1", request.getsockname()[0]):       # (this computer's own agent passes no firewall)
                self.owner.reached = time.monotonic()
        except OSError:
            quiet.ignored()
        try:
            super().process_request(request, client_address)
        except Exception:
            _slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            _slots.release()

    def handle_error(self, request, client_address):
        pass                                      # a client that drops the connection or fails the handshake is not news


class Receiver:
    def __init__(self, port, bind="0.0.0.0"):
        self.port, self.bind = int(port), bind
        self.accepted = self.rejected = 0
        self.reached = None                       # when another computer last connected: proof that the firewall lets them in
        self.error, self.reserved = "", False
        self.httpd = None
        self.thread = None

    def start(self):
        cert, key = ensure_cert()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key, password=key_password())
        try:
            ipaddress.ip_address(self.bind)
        except ValueError:
            raise OSError(f"'{self.bind}' is not an IP address to listen on") from None
        httpd = _Server((self.bind, self.port), _Handler)
        httpd.owner, httpd.tls = self, ctx
        self.httpd = httpd
        self.port = httpd.server_address[1]
        self.thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.3}, daemon=True)
        self.thread.start()

    def stop(self):
        if self.httpd:
            try:
                self.httpd.shutdown()
                self.httpd.server_close()
            except Exception:
                quiet.ignored()
            self.httpd = None
        if self.thread:
            self.thread.join(3)
            self.thread = None


_receiver = None


def running():
    return _receiver is not None and _receiver.httpd is not None


def _configured_port():
    """The port set in Settings > Agents. 0 means any free port (what the tests use); only a missing value falls back to the default."""
    value = db.get_setting("agent_port")
    return DEFAULT_PORT if value in (None, "") else int(value)


def reserved_range(port):
    """(first, last) of the block of ports Windows keeps for itself that `port` is in, else None. Hyper-V, WSL and Docker have it reserve
    blocks of 100, which can move at each restart. One an administrator made (marked *) stops no program, so it does not count."""
    if not platforms.WINDOWS:
        return None
    try:
        out = subprocess.run(["netsh", "interface", "ipv4", "show", "excludedportrange", "protocol=tcp"], capture_output=True, timeout=5,
                             creationflags=platforms.NO_WINDOW).stdout.decode("ascii", "replace")     # (its headings are translated, its numbers are not)
    except (OSError, subprocess.SubprocessError):
        return None
    for first, last in re.findall(r"^[ \t]*(\d+)[ \t]+(\d+)[ \t]*\r?$", out, re.M):
        if int(first) <= port <= int(last):
            return int(first), int(last)
    return None


def keep_port_commands(port):
    """What makes Windows let go of the port and never reserve it again (PowerShell, as an administrator)."""
    return ("net stop winnat\n"
            f"netsh interface ipv4 add excludedportrange protocol=tcp startport={port} numberofports=1 store=persistent\n"
            "net start winnat\n")


def _why_not(e, port):
    """(what to say, whether Windows has reserved the port) when the receiver could not start."""
    code = getattr(e, "winerror", None) or getattr(e, "errno", None)
    if code == 10013:                                       # Windows says "forbidden by its access permissions", which is about neither accounts nor rights
        block = reserved_range(port)
        if block:
            return f"Windows has reserved ports {block[0]} to {block[1]} for itself (Hyper-V, WSL or Docker), so no program can use port {port}.", True
        return f"Windows does not let Toner use port {port}. Another program is probably using it, or security software blocks it.", False
    if code in (10048, errno.EADDRINUSE):
        return f"Another program is already using port {port}.", False
    return f"{type(e).__name__}: {e}", False


def status():
    """{'running', 'port', 'error', 'reserved', 'accepted', 'rejected'}. reserved: Windows keeps the port for itself."""
    r = _receiver
    return {"running": running(), "port": r.port if running() else _configured_port(),
            "error": r.error if r else "", "reserved": bool(r and r.reserved), "accepted": r.accepted if r else 0, "rejected": r.rejected if r else 0}


def reached(minutes):
    """Whether another computer has connected in the last minutes."""
    r = _receiver
    return bool(r and r.reached is not None and time.monotonic() - r.reached < minutes * 60)


def local_only():
    """Whether the receiver listens for this computer alone, so no firewall matters."""
    r = _receiver
    return bool(r and ipaddress.ip_address(r.bind).is_loopback)


def stop():
    global _receiver
    if _receiver:
        _receiver.stop()
        _receiver = None


def apply():
    """Start, stop or restart the receiver to match Settings. Returns an error text ('' when fine)."""
    global _receiver
    want = bool(db.get_setting("agent_enabled"))
    port = _configured_port()
    bind = db.get_setting("agent_bind") or "0.0.0.0"
    if _receiver and want and running() and _receiver.port == port and _receiver.bind == bind:
        return ""
    stop()
    if not want:
        return ""
    r = Receiver(port, bind)
    try:
        r.start()
    except Exception as e:
        r.error, r.reserved = _why_not(e, port)
        _receiver = r
        return r.error
    _receiver = r
    return ""


# ---------------------------------------------------------------- the script
def address():
    """What agents should call this computer: the setting, else its DNS name."""
    return (db.get_setting("agent_address") or "").strip() or socket.getfqdn() or socket.gethostname()


def url_for(host=None, port=None):
    port = int(port or db.get_setting("agent_port") or DEFAULT_PORT)
    return f"https://{host or address()}:{port}/report"


# The server must have exactly the pinned certificate: no certificate authority, no trust on first use.
PIN_TYPE = r"""Add-Type -TypeDefinition @'
using System;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
public static class TonerPin {
    public static string Pin = "";
    public static bool Check(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
        if (cert == null) return false;
        using (SHA256 sha = SHA256.Create()) {
            return BitConverter.ToString(sha.ComputeHash(cert.GetRawCertData())).Replace("-", "").ToLowerInvariant() == Pin;
        }
    }
    public static RemoteCertificateValidationCallback Callback { get { return new RemoteCertificateValidationCallback(Check); } }
}
'@"""

SCRIPT = r"""<#
Toner agent for @@DEVICE@@  -  made @@MADE@@

Sends one report about this computer to Toner over HTTPS. It only sends: it opens no port and accepts no commands.
Toner is identified by its certificate fingerprint (pinned below), and this computer by the token below, so keep
this file private. Run it from an elevated PowerShell:

    powershell -ExecutionPolicy Bypass -File .\toner-agent.ps1 -Install      sets it up to report every @@MINUTES@@ minutes
    powershell -ExecutionPolicy Bypass -File .\toner-agent.ps1               sends one report now (what the task does)
    powershell -ExecutionPolicy Bypass -File .\toner-agent.ps1 -Uninstall    removes it
#>
param([switch]$Install, [switch]$Uninstall)
$Server  = '@@SERVER@@'
$Pin     = '@@PIN@@'
$Token   = '@@TOKEN@@'
$Minutes = @@MINUTES@@
$Dir     = Join-Path $env:ProgramData 'Toner Agent'
$Task    = 'Toner Agent'
$ErrorActionPreference = 'Stop'

function Test-Admin { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }

if ($Uninstall) {
    if (-not (Test-Admin)) { throw 'Run this from an elevated (Administrator) PowerShell.' }
    Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $Dir -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host 'Toner agent removed.'
    return
}
if ($Install) {
    if (-not (Test-Admin)) { throw 'Run this from an elevated (Administrator) PowerShell.' }
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    $dest = Join-Path $Dir 'toner-agent.ps1'
    Copy-Item -LiteralPath $PSCommandPath -Destination $dest -Force
    & icacls.exe $Dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null     # SYSTEM and Administrators only: the token is in the file
    $action  = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $dest + '"')
    $start   = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes $Minutes)
    $boot    = New-ScheduledTaskTrigger -AtStartup
    $set     = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $Task -Action $action -Trigger @($start, $boot) -Settings $set -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    Write-Host "Toner agent installed. It reports every $Minutes minutes. Sending the first report now..."
}

# ---- collect
function Get-TonerReport {
@@COLLECTOR@@
}

# ---- send (the server must have exactly the pinned certificate)
@@PINTYPE@@
[TonerPin]::Pin = $Pin.ToLowerInvariant()
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
[Net.ServicePointManager]::ServerCertificateValidationCallback = [TonerPin]::Callback
$json = Get-TonerReport
$bytes = [Text.Encoding]::UTF8.GetBytes($json)
try {
    $r = Invoke-WebRequest -Uri $Server -Method Post -Body $bytes -ContentType 'application/json' -Headers @{ Authorization = "Bearer $Token" } -UseBasicParsing -TimeoutSec 30
    Write-Host ('Toner answered: ' + $r.StatusCode)
} catch {
    Write-Error ('Could not send the report to Toner: ' + $_.Exception.Message)
    exit 1
}
"""


def script_for(device, minutes=5, host=None, port=None, rotate=False):
    """The agent script for a device (creates its token if it has none). When its token names no organization, or another one, the
    script gets a new token, and the agent that is installed now works until a week after the new one first reports."""
    minutes = max(1, min(60, int(minutes or 5)))
    with db.connect() as c:
        row = c.execute("SELECT token_hash, token_org, prev_until FROM agent_reports WHERE device=? AND token_hash<>''", (device,)).fetchone()
    token = None
    if row and not rotate and row["token_org"] != db.target() and row["prev_until"] != UNTAKEN:      # (one nobody has used yet will do)
        with _renewing:
            token = replace_token(device, row["token_hash"])
    token = token or token_for(device, rotate=rotate)
    out = (SCRIPT.replace("@@COLLECTOR@@", winmon.COLLECTOR.strip("\n"))
           .replace("@@DEVICE@@", re.sub(r"[^\w .\-]", "", device))
           .replace("@@MADE@@", datetime.now().strftime("%Y-%m-%d %H:%M"))
           .replace("@@SERVER@@", url_for(host, port))
           .replace("@@PIN@@", fingerprint())
           .replace("@@TOKEN@@", token)
           .replace("@@MINUTES@@", str(minutes))
           .replace("@@PINTYPE@@", PIN_TYPE))
    return out


# ---------------------------------------------------------------- the package (one download for every computer)
PACKAGE_SCRIPT = r"""<#
Toner agent  -  made @@MADE@@

Sends one report about this computer to Toner over HTTPS. It only sends: it opens no port and accepts no commands.
It trusts only the Toner whose certificate fingerprint is in agent.json, and the first time it runs it signs this computer
up with Toner (using the key in agent.json) and keeps the token Toner gives it.

    Install-TonerAgent.cmd       installs it (asks for administrator permission), reporting every @@MINUTES@@ minutes
    Uninstall-TonerAgent.cmd     removes it
Or from PowerShell:  toner-agent.ps1 -Install | -Uninstall | (no switch: send one report now)
#>
param([switch]$Install, [switch]$Uninstall, [switch]$Pause)
$ErrorActionPreference = 'Stop'
$AgentVersion = '@@VERSION@@'
$Dir  = Join-Path $env:ProgramData 'Toner Agent'
$Task = 'Toner Agent'
$Here = Split-Path -Parent $PSCommandPath
$ConfigPath = Join-Path $Here 'agent.json'

function Test-Admin { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
function Finish([string]$text, [int]$code = 0) { Write-Host $text; if ($Pause) { Read-Host 'Press Enter to close' | Out-Null }; exit $code }

if (($Install -or $Uninstall) -and -not (Test-Admin)) {
    $what = if ($Install) { '-Install' } else { '-Uninstall' }
    Start-Process powershell.exe -Verb RunAs -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"'), $what, '-Pause')
    exit 0
}
if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $Dir -Recurse -Force -ErrorAction SilentlyContinue
    Finish 'Toner agent removed. (The computer stays listed in Toner until you delete it there.)'
}

$Cfg = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
$Minutes = [int]$Cfg.minutes

if ($Install) {
    try {
        New-Item -ItemType Directory -Force -Path $Dir | Out-Null
        $dest = Join-Path $Dir 'toner-agent.ps1'
        if ((Resolve-Path -LiteralPath $Here).Path -ne (Resolve-Path -LiteralPath $Dir).Path) {
            Copy-Item -LiteralPath $PSCommandPath -Destination $dest -Force
            Copy-Item -LiteralPath $ConfigPath -Destination (Join-Path $Dir 'agent.json') -Force
        }
        & icacls.exe $Dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null     # SYSTEM and Administrators only: the token is kept here
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $dest + '"')
        $start  = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes $Minutes)
        $boot   = New-ScheduledTaskTrigger -AtStartup
        $set    = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -MultipleInstances IgnoreNew
        Register-ScheduledTask -TaskName $Task -Action $action -Trigger @($start, $boot) -Settings $set -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    } catch { Finish ('Could not install the agent: ' + $_.Exception.Message) 1 }
    Write-Host "Toner agent installed. It reports every $Minutes minutes. Signing up with Toner and sending the first report..."
    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $dest
    Finish $(if ($LASTEXITCODE -eq 0) { 'Done. This computer will appear in Toner.' } else { 'The agent is installed but could not reach Toner yet. It will keep trying every few minutes.' }) 0
}

# ---- collect
function Get-TonerReport {
@@COLLECTOR@@
}

# ---- talk to Toner
@@PINTYPE@@
[TonerPin]::Pin = ([string]$Cfg.pin).ToLowerInvariant()
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
[Net.ServicePointManager]::ServerCertificateValidationCallback = [TonerPin]::Callback

if (-not $Cfg.token) {
    if (-not $Cfg.key) { Write-Error 'This agent has no token and no sign-up key.'; exit 1 }
    try {
        $body = [Text.Encoding]::UTF8.GetBytes((@{ key = [string]$Cfg.key; computer = $env:COMPUTERNAME } | ConvertTo-Json -Compress))
        $r = Invoke-WebRequest -Uri $Cfg.enroll -Method Post -Body $body -ContentType 'application/json' -UseBasicParsing -TimeoutSec 30
        $answer = $r.Content | ConvertFrom-Json
    } catch {
        $detail = $_.Exception.Message
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $detail = $_.ErrorDetails.Message }
        else { try { $detail = (New-Object IO.StreamReader($_.Exception.Response.GetResponseStream())).ReadToEnd() } catch {} }
        try { $detail = [string](($detail | ConvertFrom-Json).error) } catch {}
        Write-Error ('Could not sign up with Toner: ' + $detail)
        exit 1
    }
    $Cfg.token = [string]$answer.token
    $Cfg.key = ''
    [IO.File]::WriteAllText($ConfigPath, ($Cfg | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false)))      # the sign-up key is not kept
    Write-Host ('Signed up with Toner as ' + $answer.name)
}

$json = Get-TonerReport
$bytes = [Text.Encoding]::UTF8.GetBytes($json)
try {
    $r = Invoke-WebRequest -Uri $Cfg.server -Method Post -Body $bytes -ContentType 'application/json' -Headers @{ Authorization = ('Bearer ' + $Cfg.token); 'X-Toner-Agent' = "$AgentVersion" } -UseBasicParsing -TimeoutSec 30
    Write-Host ('Toner answered: ' + $r.StatusCode)
} catch {
    Write-Error ('Could not send the report to Toner: ' + $_.Exception.Message)
    exit 1
}

# ---- what Toner asked for in its answer: a replacement token, or a newer copy of this script
try {
    $answer = $r.Content | ConvertFrom-Json
    if ($answer.token) {
        $Cfg.token = [string]$answer.token
        [IO.File]::WriteAllText($ConfigPath, ($Cfg | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false)))
        Write-Host 'Toner gave this computer a new token.'
    }
    if ($answer.minutes) {                                                 # a new reporting interval, chosen in Toner
        $m = [int]$answer.minutes
        if ($m -ge 1 -and $m -le 60 -and $m -ne [int]$Cfg.minutes) {
            $mine = Get-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue      # only the task that runs this very script
            if ($mine) { $mine = @($mine.Actions | Where-Object { ([string]$_.Arguments).IndexOf($PSCommandPath, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count -gt 0 }
            if ((Test-Admin) -and $mine) {
                $start = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes $m)
                $boot  = New-ScheduledTaskTrigger -AtStartup
                Set-ScheduledTask -TaskName $Task -Trigger @($start, $boot) | Out-Null
                $Cfg.minutes = $m
                [IO.File]::WriteAllText($ConfigPath, ($Cfg | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false)))
                Write-Host "Toner changed this agent to report every $m minutes."
            } else { Write-Host "Toner asked for a report every $m minutes, but this copy is not the installed agent, so it was left alone." }
        }
    }
    if ($answer.update) {
        $new = (Invoke-WebRequest -Uri (([string]$Cfg.server) -replace '/report$', '/agent.ps1') -Headers @{ Authorization = ('Bearer ' + $Cfg.token) } -UseBasicParsing -TimeoutSec 30).Content
        $new = $new.TrimStart([char]0xFEFF)
        $errors = $null
        [void][System.Management.Automation.Language.Parser]::ParseInput($new, [ref]$null, [ref]$errors)
        if ($errors.Count -eq 0 -and $new -match 'Toner agent') {         # only a script that parses, and says what it is
            [IO.File]::WriteAllText($PSCommandPath + '.new', $new, (New-Object Text.UTF8Encoding($true)))
            Move-Item -LiteralPath ($PSCommandPath + '.new') -Destination $PSCommandPath -Force
            Write-Host 'The agent updated itself.'
        } else { Write-Host 'The update from Toner did not look right, so it was not applied.' }
    }
} catch { Write-Host ('Note: ' + $_.Exception.Message) }
"""

INSTALL_CMD = """@echo off
rem Installs the Toner agent on this computer. Windows will ask for administrator permission.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0toner-agent.ps1" -Install
"""
UNINSTALL_CMD = """@echo off
rem Removes the Toner agent from this computer. Windows will ask for administrator permission.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0toner-agent.ps1" -Uninstall
"""
# With the binary in the package, the .cmd files run it (as a service, no PowerShell); the script stays as the fallback.
INSTALL_CMD_BINARY = """@echo off
rem Installs the Toner agent on this computer as a service. Windows will ask for administrator permission.
net session >nul 2>&1
if %errorlevel% neq 0 (
  powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
"%~dp0toner-agent.exe" install "%~dp0agent.json"
pause
"""
UNINSTALL_CMD_BINARY = """@echo off
rem Removes the Toner agent service from this computer. Windows will ask for administrator permission.
net session >nul 2>&1
if %errorlevel% neq 0 (
  powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
"%~dp0toner-agent.exe" uninstall
pause
"""
INSTALL_SH = """#!/bin/sh
# Installs the Toner agent on this computer as a service (systemd, or launchd on a Mac). Run with sudo.
set -e
here="$(cd "$(dirname "$0")" && pwd)"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) bin="toner-agent-linux-amd64" ;;
  Linux-aarch64) bin="toner-agent-linux-arm64" ;;
  Darwin-arm64) bin="toner-agent-darwin-arm64" ;;
  *) echo "No Toner agent for $(uname -s) $(uname -m) in this package."; exit 1 ;;
esac
chmod +x "$here/$bin"
exec "$here/$bin" install "$here/agent.json"
"""
PACKAGE_README = """Toner agent

What it is
  A small PowerShell script that sends a report about this computer (CPU, memory, disks, services, event errors, updates,
  certificates) to Toner over HTTPS every @@MINUTES@@ minutes. It only sends: it opens no port and accepts no commands.

Install
  1. Copy this whole folder to the Windows computer (unzip it first).
  2. Double-click Install-TonerAgent.cmd and allow the administrator prompt.
  The computer then appears in Toner (Inventory) under its own name. Windows may warn about a file from the internet: right-click
  the zip > Properties > Unblock before unzipping, or choose "Run anyway".

Without a prompt (Intune, Group Policy, a script), run as administrator:
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File toner-agent.ps1 -Install

Where it lives
  C:\\ProgramData\\Toner Agent  (only SYSTEM and Administrators can read it), and a scheduled task called "Toner Agent" running as SYSTEM.

Trust
  agent.json holds Toner's address, the fingerprint of Toner's certificate (the agent talks only to a Toner that has it), and a
  sign-up key. The key is used once, to get this computer's own token, and is then removed from the installed copy. Anyone holding
  this package can sign computers up while Toner allows it, so keep it private and turn sign-up off in Toner when you are done.

Remove
  Double-click Uninstall-TonerAgent.cmd. Delete the computer in Toner too.
"""


def package_script(minutes=None):
    """The agent script in the package (the same text for every computer: its settings are in agent.json)."""
    return (PACKAGE_SCRIPT.replace("@@COLLECTOR@@", winmon.COLLECTOR.strip("\n"))
            .replace("@@MADE@@", datetime.now().strftime("%Y-%m-%d")).replace("@@MINUTES@@", str(minutes) if minutes else "few")
            .replace("@@PINTYPE@@", PIN_TYPE).replace("@@VERSION@@", str(AGENT_VERSION)))


def package_bytes(minutes=5, host=None, port=None):
    """The agent package (a .zip): the same files and sign-up key for every computer. Each one gets its own token on first run."""
    import io
    import zipfile
    minutes = max(1, min(60, int(minutes or 5)))
    url = url_for(host, port)
    cfg = {"server": url, "enroll": url.rsplit("/", 1)[0] + "/enroll", "pin": fingerprint(), "key": enroll_key(),
           "minutes": minutes, "token": ""}
    script = package_script(minutes)
    binaries = agent_binaries()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("toner-agent/toner-agent.ps1", "\ufeff" + script.replace("\n", "\r\n"))     # a BOM, so Windows PowerShell reads UTF-8
        z.writestr("toner-agent/agent.json", json.dumps(cfg, indent=2))
        if "windows-amd64" in binaries:                                                    # the binary agent: a service, no PowerShell
            z.write(binaries["windows-amd64"], "toner-agent/toner-agent.exe")
            z.writestr("toner-agent/Install-TonerAgent.cmd", INSTALL_CMD_BINARY.replace("\n", "\r\n"))
            z.writestr("toner-agent/Uninstall-TonerAgent.cmd", UNINSTALL_CMD_BINARY.replace("\n", "\r\n"))
            z.writestr("toner-agent/Install-TonerAgent-PowerShell.cmd", INSTALL_CMD.replace("\n", "\r\n"))
        else:
            z.writestr("toner-agent/Install-TonerAgent.cmd", INSTALL_CMD.replace("\n", "\r\n"))
            z.writestr("toner-agent/Uninstall-TonerAgent.cmd", UNINSTALL_CMD.replace("\n", "\r\n"))
        unix = [p for p in binaries if not p.startswith("windows")]
        for p in unix:
            info = zipfile.ZipInfo("toner-agent/toner-agent-" + p)
            info.external_attr = 0o755 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(binaries[p], "rb") as f:
                z.writestr(info, f.read())
        if unix:
            info = zipfile.ZipInfo("toner-agent/install.sh")
            info.external_attr = 0o755 << 16
            z.writestr(info, INSTALL_SH)
        readme = PACKAGE_README.replace("@@MINUTES@@", str(minutes))
        if binaries:
            readme = readme.replace("What it is\n", "What it is\n  toner-agent.exe is the agent as a Windows service (Install-TonerAgent.cmd uses it; no PowerShell"
                                    " is run). Install-TonerAgent-PowerShell.cmd is the older script agent, for a computer where the service"
                                    " cannot be used." + ("\n  install.sh installs the agent on Linux (systemd) or a Mac (launchd): sudo ./install.sh" if unix else "") + "\n\n")
        z.writestr("toner-agent/README.txt", readme.replace("\n", "\r\n"))
    return buf.getvalue()
