"""A record of what was changed and by whom, kept in the database. Each organization keeps its own; Global's list shows every
organization's, and an organization sees only its own.

Every entry is sealed: its seal is the SHA-256 of its own words and the seal of the entry before it, so changing or removing one
breaks every seal after it, and `verify` says where. The `audit_chain` row keeps the ends: `head` (the newest seal, so the newest
entries can't quietly go either), and `start` (the seal before the oldest entry kept, moved on as old entries expire).

What this can't do alone: whoever can write the database and knows how this works could seal a changed list afresh. A copy of the
seals somewhere else settles that, which is what sending the entries to a syslog server is for (core/auditsend.py)."""
import getpass
import hashlib
import json
import logging
import threading
from datetime import datetime, timedelta
from typing import NamedTuple

from core import db
from core import quiet

log_ = logging.getLogger("toner")
_lost_lock = threading.Lock()
_lost = {}                           # organization -> how many of its entries could not be written, said in its next one that can


def actor():
    from core import session          # session imports this module
    try:
        return session.user() or getpass.getuser()
    except Exception:
        return "unknown"


# ---------------------------------------------------------------- sealing
def seal(before, at, actor_, action, detail):
    """An entry's seal, from the seal before it and its own words."""
    return hashlib.sha256(json.dumps([before or "", at or "", actor_ or "", action or "", detail or ""], ensure_ascii=False).encode("utf-8", "surrogatepass")).hexdigest()


def write(c, at, who, action, detail):
    """Add one sealed entry on this connection, in its transaction. The seal is worked out inside the INSERT, which holds SQLite's one
    write lock by then: two programs adding an entry at the same moment can't both take the same seal before them. Returns its id."""
    c.create_function("toner_seal", 5, seal)
    row = c.execute("INSERT INTO audit(at, actor, action, detail, seal) SELECT ?1, ?2, ?3, ?4, toner_seal((SELECT head FROM audit_chain WHERE id = 1), ?1, ?2, ?3, ?4)",
                    (at, who, action, detail)).lastrowid
    # (sent: an id can come back after the newest entry was removed by hand; the new one still has to be sent)
    c.execute("UPDATE audit_chain SET head = (SELECT seal FROM audit WHERE id = ?1), sent = MIN(sent, ?1 - 1) WHERE id = 1", (row,))
    return row


def log(action, detail="", who=None):
    """Record one event; True once written. Never raises: an audit failure must not stop the thing being audited. An entry that could
    not be written is in Toner's own log, and the next one that can be says how many are missing."""
    org = None
    try:
        org = db.target()
        with db.connect() as c:
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            with _lost_lock:
                missing = _lost.get(org, 0)
            if missing:
                write(c, now, "Toner", "audit entries missing", f"{missing} could not be written before this one (toner.log says why)")
            write(c, now, who or actor(), action, str(detail)[:2000])
    except Exception as e:
        quiet.ignored()
        if _counts(e):
            with _lost_lock:
                _lost[org] = _lost.get(org, 0) + 1
            log_.warning("An audit entry could not be written (%s): %s", type(e).__name__, action)
        return False
    if missing:
        with _lost_lock:
            _lost[org] = max(0, _lost.get(org, 0) - missing)
    try:
        from core import auditsend
        auditsend.kick()
    except Exception:
        quiet.ignored()
    return True


def _counts(e):
    """True for a failure that loses an entry: a full or damaged disk, a locked file. Not while the data is closed (signed out), nor for an
    organization that was just removed: there is no log to miss it."""
    from core import datakey
    return not (datakey.exists() and not datakey.is_open()) and "has no file" not in str(e) and "no such table" not in str(e)


def recent(limit=500, text=""):
    """Newest first, each with 'org'."""
    q, args = "SELECT id, at, actor, action, detail FROM audit", []
    if text:
        q += " WHERE action LIKE ? OR detail LIKE ? OR actor LIKE ?"
        args = [f"%{text}%"] * 3
    q += " ORDER BY id DESC LIMIT ?"

    def here():
        with db.connect() as c:
            return [dict(r) for r in c.execute(q, args + [limit])]
    rows = db.gather(here)
    if len({r["org"] for r in rows}) > 1:
        rows.sort(key=lambda r: (r["at"], r["id"]), reverse=True)
    return rows[:limit]


def purge(days):
    """Forget old entries, in Global's file and every organization's: the oldest ones up to the first that is still kept, so what is left
    is one unbroken list (an organization's entries moved here when it was removed stay until those before them go)."""
    cutoff = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    for org in [db.GLOBAL] + [r["id"] for r in db.org_rows()]:
        with db.within(org), db.connect() as c:
            _purge_here(c, cutoff)


def _purge_here(c, cutoff):
    if not c.in_transaction:
        c.execute("BEGIN IMMEDIATE")
    keep = c.execute("SELECT MIN(id) FROM audit WHERE at >= ?", (cutoff,)).fetchone()[0]
    where, args = ("id < ?", (keep,)) if keep is not None else ("1=1", ())
    last = c.execute(f"SELECT seal FROM audit WHERE {where} AND seal != '' ORDER BY id DESC LIMIT 1", args).fetchone()
    if last:
        c.execute("UPDATE audit_chain SET start = ? WHERE id = 1", (last[0],))
    c.execute(f"DELETE FROM audit WHERE {where}", args)


# ---------------------------------------------------------------- checking the seals
class Checked(NamedTuple):
    entries: int          # sealed entries looked at
    broken: list          # [(at, action)]: each entry whose seal doesn't follow from the one before it (it, or what was before it, changed)
    cut: bool             # the newest entries are gone, or the chain's end was changed
    unsealed: int         # entries without a seal: put in by an older Toner, or by hand
    first: str            # when the oldest sealed entry was written
    head: str             # the newest seal

    @property
    def fine(self):
        return not self.broken and not self.cut and not self.unsealed


def verify():
    """Check every seal of the organization this runs in."""
    with db.connect() as c:
        if not c.in_transaction:
            c.execute("BEGIN")                       # one view of the file: an entry added meanwhile is not a broken end
        chain = c.execute("SELECT start, head FROM audit_chain WHERE id = 1").fetchone()
        start, head = (chain[0], chain[1]) if chain else ("", "")
        before, n, broken, unsealed, first = start, 0, [], 0, ""
        for r in c.execute("SELECT at, actor, action, detail, seal FROM audit ORDER BY id"):
            if not r["seal"]:
                unsealed += 1
                continue
            n += 1
            first = first or r["at"]
            if seal(before, r["at"], r["actor"], r["action"], r["detail"]) != r["seal"]:
                broken.append((r["at"], r["action"]))
            before = r["seal"]
    return Checked(n, broken, before != head or chain is None, unsealed, first, head)


def verify_all():
    """{organization: Checked} for what is on screen: Global checks every organization's, an organization its own."""
    orgs = [db.GLOBAL] + [r["id"] for r in db.org_rows()] if db.home() == db.GLOBAL else [db.home()]
    out = {}
    for org in orgs:
        with db.within(org):
            out[org] = verify()
    return out


def said(checked):
    """(kind, text) on what verify_all found: "ok", "warn" (entries without a seal) or "fail"."""
    several = len(checked) > 1
    where = lambda org: f" ({db.org_name(org)})" if several else ""
    lines = []
    for org, v in checked.items():
        if v.broken:
            at, action = v.broken[0]
            more = f", and {len(v.broken) - 1} more" if len(v.broken) > 1 else ""
            lines.append(f"The entry of {at} (“{action}”), or one just before it, was changed or removed{where(org)}{more}.")
        elif v.cut:
            lines.append(f"The newest entries were removed{where(org)}.")
    loose = sum(v.unsealed for v in checked.values())
    if loose:
        one = loose == 1
        lines.append(f"{loose:,} entr{'y has' if one else 'ies have'} no seal: an older version of Toner wrote {'it' if one else 'them'}, or {'it was' if one else 'they were'} put in by hand.")
    if lines:
        return ("fail" if any(v.broken or v.cut for v in checked.values()) else "warn"), " ".join(lines)
    n = sum(v.entries for v in checked.values())
    own = next(iter(checked.values()))
    text = f"{n:,} entr{'y is' if n == 1 else 'ies are'} as {'it was' if n == 1 else 'they were'} written. None was changed or removed."
    return "ok", text + (f" Newest seal: {own.head[:16]}" if own.head and not several else "")
