"""Sends every audit entry to a syslog server as it is written (Settings > Audit log > Send to syslog...), so there is a copy, seals and all,
that whoever can change Toner's database can't change.

Each organization's file remembers how far it got (audit_chain.sent), so nothing is skipped while the server is away or Toner is closed:
the rest goes when it can. An entry can arrive twice (the window and the background service both running); its seal is the same then.

An entry is one RFC 5424 line, facility "log audit", its text JSON: organization, id, at, actor, action, detail, seal and `before`, the seal
before it. TCP and TLS count the octets (RFC 6587, RFC 5425). TLS checks the server's certificate, always. UDP is what most servers take and
says nothing about what arrived."""
import json
import logging
import os
import socket
import ssl
import threading
from datetime import datetime

from core import db, quiet

SETTING = "audit_syslog"
KINDS = (("udp", "UDP"), ("tcp", "TCP"), ("tls", "TLS (encrypted)"))
PORTS = {"udp": 514, "tcp": 514, "tls": 6514}
PRIORITY = 13 * 8 + 6                # log audit, informational
TIMEOUT, RETRY, SETTLE = 10, 60, 1   # seconds: to connect or send, before trying again, and for the entry's transaction to end
LOOK = 600                           # and between looks at every file, for what another program wrote (the command line ends at once)
BATCH = 500

log = logging.getLogger("toner")
_lock = threading.Lock()
_wake = threading.Event()
_thread = None
_waiting = set()                     # the organizations with entries to send
_all = True                          # nothing was looked at yet since Toner started: what is waiting in every file goes too
problem = ""                         # why the last try failed ('' once one works)


def settings():
    raw = db.get_setting(SETTING)
    raw = raw if isinstance(raw, dict) else {}
    kind = raw.get("kind") if raw.get("kind") in PORTS else "udp"
    return {"on": bool(raw.get("on") and raw.get("host")), "host": str(raw.get("host") or ""), "port": int(raw.get("port") or PORTS[kind]), "kind": kind}


def save(cfg):
    """Change where the entries go. The old server is told too, so switching it off leaves a line there. Switched on, it starts with the
    next entry: what was written before stays here."""
    from core import audit
    was = settings()
    cfg = {"on": bool(cfg.get("on")), "host": str(cfg.get("host") or "").strip(), "port": int(cfg.get("port") or 0), "kind": cfg.get("kind")}
    if cfg == was:
        return
    if cfg["on"] and not was["on"]:
        for org in _orgs():
            with db.within(org), db.connect() as c:
                c.execute("UPDATE audit_chain SET sent = COALESCE((SELECT MAX(id) FROM audit), 0) WHERE id = 1")
    text = f"{cfg['kind'].upper()} to {cfg['host']}:{cfg['port']}" if cfg["on"] else "off"
    if was["on"]:
        threading.Thread(target=_farewell, args=(was, text, audit.actor()), daemon=True).start()
    db.set_setting(SETTING, cfg)
    with db.within(db.GLOBAL):
        audit.log("audit log forwarding changed", text)


def _farewell(cfg, text, who):
    try:
        send(cfg, [line({"at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "actor": who, "action": "audit log forwarding changed", "detail": text})])
    except OSError:
        quiet.ignored()


# ---------------------------------------------------------------- one line, and sending some
def line(entry):
    try:
        when = datetime.strptime(entry.get("at") or "", "%Y-%m-%d %H:%M:%S")
    except ValueError:
        when = datetime.now()
    try:
        at = when.astimezone().isoformat()
    except (OSError, OverflowError, ValueError):
        at = "-"
    host = "".join(ch for ch in socket.gethostname() if 33 <= ord(ch) <= 126)[:255] or "-"
    return f"<{PRIORITY}>1 {at} {host} Toner {os.getpid()} audit - {json.dumps(entry, ensure_ascii=True)}".encode("ascii")


def send(cfg, lines, context=None):
    """Send these lines. Raises OSError (ssl's and the resolver's errors are ones too) when they could not be."""
    if cfg["kind"] == "udp":
        family, _type, _proto, _name, to = socket.getaddrinfo(cfg["host"], cfg["port"], type=socket.SOCK_DGRAM)[0]
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.settimeout(TIMEOUT)
            for data in lines:
                s.sendto(data, to)
        return
    with socket.create_connection((cfg["host"], cfg["port"]), timeout=TIMEOUT) as raw:
        s = raw
        if cfg["kind"] == "tls":
            ctx = context or ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            s = ctx.wrap_socket(raw, server_hostname=cfg["host"])
        with s:
            s.sendall(b"".join(b"%d %s" % (len(data), data) for data in lines))
            if cfg["kind"] == "tls":
                try:
                    s.unwrap()                               # (the server's goodbye: what was sent before it did arrive)
                except OSError:
                    pass


def test(cfg):
    """'' when a test line went out, else why it didn't."""
    try:
        send(cfg, [line({"at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "action": "test", "detail": "A test line from Toner's audit log"})])
        return ""
    except (OSError, UnicodeError) as e:
        return reason(e)


def reason(e):
    if isinstance(e, ssl.SSLCertVerificationError):
        return f"The server's certificate was not trusted: {e.verify_message}."
    if isinstance(e, socket.gaierror):
        return "No server was found under that name."
    if isinstance(e, TimeoutError):
        return "The server did not answer."
    return f"{getattr(e, 'strerror', None) or e}."


# ---------------------------------------------------------------- what is waiting
def _orgs():
    return [db.GLOBAL] + [r["id"] for r in db.org_rows()]


def kick():
    """An entry was written in the organization this runs in: send it soon. Costs a settings lookup while forwarding is off."""
    global _thread
    if not settings()["on"]:
        return
    with _lock:
        _waiting.add(db.target())
        if _thread is None or not _thread.is_alive():
            _thread = threading.Thread(target=_run, name="audit-syslog", daemon=True)
            _thread.start()
    _wake.set()


def start():
    """Toner has opened: send what was still waiting when it closed."""
    with db.within(db.GLOBAL):
        kick()


def _run():
    global problem, _all
    while True:
        waiting = bool(_waiting or _all)
        if not _wake.wait(RETRY if waiting else LOOK) and not waiting:
            _all = True
        _wake.clear()
        threading.Event().wait(SETTLE)
        try:
            flush()
            problem = ""
        except Exception as e:                               # noqa: BLE001  (the server is away, or Toner was signed out: tried again)
            why = reason(e) if isinstance(e, OSError) else f"{type(e).__name__}: {e}"
            if why != problem:
                log.warning("Audit entries could not be sent to the syslog server: %s", why)
            problem = why


def flush():
    """Send what is waiting. Raises when that fails: it stays waiting."""
    global _all
    cfg = settings()
    with _lock:
        todo = set(_waiting) | (set(_orgs()) if _all else set())
        _waiting.clear()
    if not cfg["on"]:
        return
    try:
        have = set(_orgs())
        for org in sorted(todo & have):
            with db.within(org):
                while _send_some(cfg, org):
                    pass
            todo.discard(org)
        _all = False
    except Exception:
        with _lock:
            _waiting.update(todo)
        raise


def _send_some(cfg, org):
    """One batch of the organization's entries; True when there may be more."""
    with db.connect() as c:
        sent = c.execute("SELECT sent FROM audit_chain WHERE id = 1").fetchone()[0]
        rows = [dict(r) for r in c.execute("SELECT id, at, actor, action, detail, seal FROM audit WHERE id > ? ORDER BY id LIMIT ?", (sent, BATCH))]
        before = c.execute("SELECT seal FROM audit WHERE id <= ? AND seal != '' ORDER BY id DESC LIMIT 1", (sent,)).fetchone()
        before = before[0] if before else c.execute("SELECT start FROM audit_chain WHERE id = 1").fetchone()[0]
    if not rows:
        return False
    lines = []
    for r in rows:
        lines.append(line({"organization": db.org_name(org), **r, "before": before}))
        before = r["seal"] or before
    send(cfg, lines)
    with db.connect() as c:
        c.execute("UPDATE audit_chain SET sent = MAX(sent, ?) WHERE id = 1 AND (SELECT COALESCE(MAX(id), 0) FROM audit) >= ?", (rows[-1]["id"], rows[-1]["id"]))
    return len(rows) == BATCH
