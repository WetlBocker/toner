"""Accepted hardening findings: "we know, it stays like this until that day, and this is why".

An acceptance is of one finding of one device: the rule, how bad it is and what the scan found. Until its last day the finding is no
problem any more (its row says Accepted, by whom, until when and why) on the Scanning page, in the reports and to the Assistant. The
finding is back when the day has passed, when it gets worse, or when the scan finds something else than what was accepted.

Scans are stored as they were found. An acceptance is laid over the rows when they are read, so making one, ending one and a day going by
all show at once, and nothing about the scan itself is changed. The entries are in the device's own file, by the device's id: they follow
a rename and a move to another organization, and go when the device is removed."""
import re
from datetime import date, datetime, timedelta

from core import audit, db, perms

PREFIX, WORD = "Hardening: ", "Accepted"             # a rule's row (core/hardening.py), and the value of an accepted one
LEVELS = {"WARN": "Moderate", "FAIL": "Serious"}      # as the reports call them; only these can be accepted
LONGEST, REASON_MAX = 366, 500                        # days, characters
PAGE = "settings:Scanning"                           # who may switch a rule off for everyone may accept one of its findings
_READ = re.compile(r" \((?:backup of|read) [\d :-]+\)$")
_COUNT = re.compile(r"\b(\d+) of (\d+)\b")
_ROW = re.compile(r"^Accepted until (\S+) by (.*?): (.*)\. (Serious|Moderate) finding: (.*)$", re.S)


class Refused(ValueError):
    """Why a finding can't be accepted like this, in words for the person."""


def can(row):
    """This row is a finding that can be accepted."""
    return row.status in LEVELS and row.check.startswith(PREFIX)


def is_accepted(row):
    return row.value == WORD and row.status == "N/A" and row.check.startswith(PREFIX)


def allowed():
    return perms.allowed(PAGE)


def _parts(finding):
    """(the finding without its counts and the date of the backup it was read from, [how many of each count])."""
    text = _READ.sub("", finding or "")
    return _COUNT.sub("#", text), [int(m[1]) for m in _COUNT.finditer(text)]


def covers(entry, status, finding, today=None):
    """The entry still speaks for this finding: its day has not passed, and the finding is what was accepted. "3 of 40 ports" may become
    3 of 41 or 2 of 40, never 4."""
    if (today or date.today()).isoformat() > entry["until"] or status not in LEVELS:
        return False
    if status == "FAIL" and entry["status"] != "FAIL":
        return False
    (was, had), (now, has) = _parts(entry["finding"]), _parts(finding)
    return was == now and all(n <= h for n, h in zip(has, had))


def archived(org):
    """An archived organization is only looked at: nothing in it is accepted or ended."""
    return (db.target() if org is None else org) in db.archived_ids()


def grouped(rows):
    """The accepted ones among a report's rows, the same rule accepted for the same reason until the same day once:
    [(rule, level, until, who, reason, [devices])], the first to end first."""
    out = {}
    for r in rows:
        if is_accepted(r):
            p = said(r)
            out.setdefault((p["until"], r.check[len(PREFIX):], p["level"], p["who"], p["reason"]), []).append(r.device)
    return [(rule, level, until, who, reason, on) for (until, rule, level, who, reason), on in sorted(out.items())]


# ---------------------------------------------------------------- the entries
def here():
    """{(device name, rule's row name): entry} of the file being written to, those whose day has passed included."""
    with db.connect() as c:
        return {(r["name"], r["check_name"]): dict(r) for r in c.execute(
            "SELECT d.name, a.check_name, a.status, a.finding, a.reason, a.who, a.at, a.until FROM accepted_findings a JOIN devices d ON d.id = a.device_id")}


def _said(entry, status, finding):
    return f"{WORD} until {entry['until']} by {entry['who']}: {entry['reason'].rstrip('.')}. {LEVELS[status]} finding: {finding}"


def said(row):
    """An accepted row's message in parts: {'until', 'who', 'reason', 'level', 'finding'}."""
    m = _ROW.match(row.message or "")
    return dict(zip(("until", "who", "reason", "level", "finding"), m.groups() if m else ("", "", row.message or "", "", "")))


def lay_over(rows, today=None):
    """The file's stored scan rows (dicts, as db.own_scan reads them) with what is accepted marked so, in place."""
    if not any(r["status"] in LEVELS and r["check_name"].startswith(PREFIX) for r in rows):
        return rows
    entries = here()
    for r in rows if entries else ():
        entry = entries.get((r["device"], r["check_name"]))
        if entry and covers(entry, r["status"], r["message"] or "", today):
            r.update(status="N/A", value=WORD, message=_said(entry, r["status"], r["message"] or ""))
    return rows


def shown(results, today=None):
    """The same for Results on a page, whose devices can be keys of several files: a new list, with copies of the rows that are accepted."""
    by_org, known = {}, set(db.each_org(archived=True))
    for r in results:
        if can(r):
            org = file_of(r)[1]
            if org not in by_org:
                with db.within(org):
                    by_org[org] = here() if org is None or org in known else {}
    if not any(by_org.values()):
        return results
    out = []
    for r in results:
        name, org = file_of(r)
        entry = by_org.get(org, {}).get((name, r.check)) if can(r) else None
        if entry and covers(entry, r.status, r.message or "", today):
            r = type(r)(r.device, r.check, "N/A", WORD, _said(entry, r.status, r.message or ""), org=r.org)
        out.append(r)
    return out


def file_of(row):
    """(the device's name, the organization whose file holds it; None: the one being written to)."""
    name, org = db.split_key(row.device)
    return name, (org if org is not None else row.org)


def entry_for(row):
    """The entry of this row's device and rule, also one that has ended, or None."""
    name, org = file_of(row)
    with db.within(org):
        return here().get((name, row.check))


def accept(rows, reason, until, who=None, today=None):
    """Accept these findings (Results as the scan found them) until the end of `until`, a date. Returns how many were."""
    perms.require(PAGE)
    today, reason = today or date.today(), " ".join((reason or "").split())
    if not reason:
        raise Refused("Say why it is accepted.")
    if len(reason) > REASON_MAX:
        raise Refused(f"Keep the reason under {REASON_MAX} characters.")
    if not today <= until <= today + timedelta(days=LONGEST):
        raise Refused("Pick a last day within a year from now.")
    done = 0
    for row in rows:
        name, org = file_of(row)
        if not can(row) or archived(org):
            continue
        with db.within(org):
            with db.connect() as c:
                dev = c.execute("SELECT id FROM devices WHERE name=?", (name,)).fetchone()
                if not dev:
                    continue
                c.execute("INSERT OR REPLACE INTO accepted_findings(device_id, check_name, status, finding, reason, who, at, until) VALUES(?,?,?,?,?,?,?,?)",
                          (dev[0], row.check, row.status, row.message or "", reason, who or audit.actor(), datetime.now().strftime("%Y-%m-%d %H:%M:%S"), until.isoformat()))
            audit.log("finding accepted", f"{name}: {row.check[len(PREFIX):]}, until {until.isoformat()}: {reason}")
        done += 1
    return done


def stop(rows):
    """These findings are no longer accepted. Returns how many were."""
    perms.require(PAGE)
    done = 0
    for row in rows:
        name, org = file_of(row)
        if archived(org):
            continue
        with db.within(org):
            with db.connect() as c:
                n = c.execute("DELETE FROM accepted_findings WHERE check_name=? AND device_id IN (SELECT id FROM devices WHERE name=?)", (row.check, name)).rowcount
            if n:
                audit.log("finding no longer accepted", f"{name}: {row.check[len(PREFIX):]}")
        done += n
    return done


def copy(src_dev, dst_dev):
    """A device moved to another organization keeps what was accepted for it (its stored finding included)."""
    with db.within(src_dev.get("org")):
        with db.connect() as c:
            rows = [tuple(r) for r in c.execute("SELECT check_name, status, finding, reason, who, at, until FROM accepted_findings WHERE device_id=?", (src_dev["id"],))]
    if rows:
        with db.within(dst_dev.get("org")):
            with db.connect() as c:
                c.executemany("INSERT OR REPLACE INTO accepted_findings(device_id, check_name, status, finding, reason, who, at, until) VALUES(?,?,?,?,?,?,?,?)",
                              [(dst_dev["id"], *r) for r in rows])
