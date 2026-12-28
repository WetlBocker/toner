"""An organization's short summary of itself: its status, how many of its devices are down, failing or warned, its five worst problems
and its last run. It is kept in the organization's own file (the one row of org_summary), and Global's list of organizations reads only
that, so it stays quick with any number of devices.

A summary matches its file while nothing it is made from has changed since: the file counts those changes itself (db._m20_org_summary).
One that no longer matches is still shown until it has been worked out again (ui/orgboard.py; core/service.py after a run).

The status, worst first:
    ERROR        shared equipment is down
    FAIL         shared equipment has a failing check
    Overdue      its scheduled checks have not run for a while (core/jobs.late: told when the list is read, never kept here)
    WARN         a PC has a failing check, or anything has a warning
    OK           none of these (some PCs may be down: they are counted, and change nothing)
    Not checked  no results yet
Shared equipment is everything but PCs, unless a device's own setting says otherwise (turns_red). Devices put aside (acknowledged or
snoozed) count for none of it."""
import json
import logging
from datetime import datetime

from core import acks, db

log = logging.getLogger(__name__)
VERSION = 1                                                  # one made by other rules never matches
RANK = {"ERROR": 4, "FAIL": 3, "Overdue": 2, "WARN": 1, "OK": 0, "Not checked": -1}
WORST = 5                                                    # problems kept
TEXT = 200                                                   # characters of a problem's message
BAD = ("FAIL", "ERROR")
_FMT = "%Y-%m-%d %H:%M:%S"


# ---------------------------------------------------------------- the rules
def is_pc(dev):
    """A Windows PC or a Mac, told from a server by the system version last read. A Linux computer counts as a server (its desktops look
    the same), and so does one never read, so that a server is not missed."""
    if dev.get("vendor") != "windows":
        return False
    system = (dev.get("sw_version") or "").lower()
    return system.startswith("macos") or ("windows" in system and "server" not in system)


def turns_red(dev):
    """Whether this device being down or failing makes its organization red."""
    return {"on": True, "off": False}.get(dev.get("turns_red") or "", not is_pc(dev))


def silent(dev, health):
    """Its agent has stopped reporting (the check's failure limit has passed)."""
    return dev.get("vendor") == "windows" and any(c == "reachability" and s == "FAIL" for c, s, _m in (health or {}).get("problems", ()))


def is_down(dev, health):
    """Toner could not connect to it in its last run, or its agent has stopped reporting."""
    return any(c == "connection" and s == "ERROR" for c, s, _m in (health or {}).get("problems", ())) or silent(dev, health)


def tally(pairs):
    """(down, failing, warned) for [(device, its health)], without those put aside. Each device counts once: down, else failing (any FAIL
    or ERROR), else warned."""
    down = failing = warned = 0
    for dev, v in pairs:
        if is_down(dev, v):
            down += 1
        elif v["status"] in BAD:
            failing += 1
        elif v["status"] == "WARN":
            warned += 1
    return down, failing, warned


def status_of(pairs, checked):
    """The organization's status from the same list; checked: it has results at all."""
    worst = "OK" if checked else "Not checked"
    for dev, v in pairs:
        down, red = is_down(dev, v), turns_red(dev)
        if down:
            s = "ERROR" if red else "OK"
        elif v["status"] in BAD:
            s = "FAIL" if red else "WARN"
        else:
            s = "WARN" if v["status"] == "WARN" else "OK"
        if RANK[s] > RANK[worst]:
            worst = s
    return worst


# ---------------------------------------------------------------- working one out (always for the file being written to)
def _problem(dev, v):
    red, down = turns_red(dev), is_down(dev, v)
    kind = "down" if down else "failing" if v["status"] in BAD else "warning"
    check, _s, message = next(((c, s, m) for c, s, m in v["problems"] if (c, s) in (("connection", "ERROR"), ("reachability", "FAIL"))),
                              v["problems"][0]) if down else v["problems"][0]
    return {"device": dev["name"], "kind": kind, "check": check, "message": str(message or "")[:TEXT], "since": "",
            "more": len(v["problems"]) - 1, "red": red, "pc": is_pc(dev)}


def _order(p):
    """Worst first: shared equipment down, then failing; PCs failing; warnings; and PCs down last."""
    place = {("down", True): 0, ("failing", True): 1, ("failing", False): 2, ("warning", True): 3, ("warning", False): 3, ("down", False): 4}
    return place[p["kind"], p["red"]], -p["more"], p["device"].lower()


def _since(name, check):
    """When a device that is down was last heard from: '2026-12-28 09:15:00', or ''."""
    if check == "connection":
        return db.down_since(name) or ""
    with db.connect() as c:                                  # a silent agent: its last report
        row = c.execute("SELECT received_at FROM agent_reports WHERE device=?", (name,)).fetchone()
    try:
        at = datetime.fromisoformat(row["received_at"]) if row and row["received_at"] else None
        return at.astimezone().strftime(_FMT) if at else ""
    except ValueError:
        return ""


def make(now=None):
    """The summary of the organization being written to, as its file is now. It changes nothing."""
    now = now or datetime.now()
    with db.connect() as c:
        devs = {r["name"]: dict(r) for r in c.execute("SELECT name, vendor, enabled, sw_version, turns_red FROM devices")}
        run = c.execute("SELECT started_at FROM runs ORDER BY id DESC LIMIT 1").fetchone()
        entries = acks.in_file(c)                            # (not through the settings kept in memory: an acknowledgement made a moment
                                                             # ago, here or by another program, would be missed for good)
    health = {k: v for k, v in db.own_health().items() if k in devs}
    aside = acks._aside_here(health, now, entries)
    open_ = [(devs[k], v) for k, v in health.items() if k not in aside]
    down, failing, warned = tally(open_)
    problems = sorted((_problem(d, v) for d, v in open_ if v["problems"]), key=_order)[:WORST]
    for p in problems:
        if p["kind"] == "down":
            p["since"] = _since(p["device"], p["check"])
    bad = {k for k, v in health.items() if v["status"] in BAD}
    warns = {k for k, v in health.items() if any(s == "WARN" for _c, s, _m in v["problems"])}
    return {"v": VERSION, "status": status_of(open_, bool(health)), "down": down, "failing": failing, "warned": warned,
            "devices": len(devs), "enabled": sum(1 for d in devs.values() if d["enabled"]), "last_run": run["started_at"] if run else "",
            "ok": sum(1 for v in health.values() if v["status"] == "OK"), "any_warning": len(warns), "bad": len(bad), "both": len(bad & warns),
            "until": min((e["until"] for _s, e in aside.values() if e.get("until")), default=""),      # when the first snooze is over
            "problems": problems}


def read(now=None):
    """(the summary kept in the file being written to, or None; whether it still matches the file)."""
    with db.connect() as c:
        row = c.execute("SELECT changes, made, body FROM org_summary").fetchone()
    try:
        kept = json.loads(row["body"]) if row and row["body"] else None
    except ValueError:
        kept = None
    if not isinstance(kept, dict) or kept.get("v") != VERSION:
        return None, False
    over = kept["until"] and (now or datetime.now()).strftime(_FMT) >= kept["until"]
    return kept, row["made"] == row["changes"] and not over


def update(now=None):
    """Work it out again, keep it and return it. A change made meanwhile leaves it not matching (read), so it is redone; one that another
    program has worked out from a newer state is not replaced."""
    with db.connect() as c:
        at = c.execute("SELECT changes FROM org_summary").fetchone()[0]
    summary = make(now)
    with db.connect() as c:
        c.execute("UPDATE org_summary SET body=?, made=? WHERE made <= ?", (json.dumps(summary), at, at))
    return summary


def shown(summary, late):
    """The status an organization is shown with: its own, or Overdue when its scheduled checks are late and nothing is worse."""
    return "Overdue" if late and RANK[summary["status"]] < RANK["Overdue"] else summary["status"]


def after_run(orgs):
    """The organizations whose results were just stored, by whoever ran the checks. Never raises: the run itself went well."""
    for org in orgs:
        try:
            with db.within(org), db.in_turn():
                update()
        except Exception:
            log.exception("organization %s: its summary could not be worked out", org)
