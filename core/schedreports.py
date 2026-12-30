"""The reports that are made on a schedule (Settings > Reports): whose are due, made one after another on a thread of their own by the
program that has the schedules (core/service.owns_schedule), so none is made or mailed twice.

Global has a schedule for each report, and an organization that sets its own follows that one, Off included, whichever organization is
picked. When Global's falls due with "Also one report per organization" on, the others each get theirs in the same round. Global keeps
the list of those still to come (trend_round), so a round that Toner's closing cut short goes on later, and nothing the clock does makes
one twice. An organization's report is mailed only to an address the organization itself has, never to Global's."""
import logging
import os
import threading
import time
from datetime import datetime, timedelta

from core import audit, db, globalreports, periods, scanreports, trends

log = logging.getLogger("toner")
LABELS = {"trend": "Trend report", **{k: v[0] for k, v in scanreports.KINDS.items()}}
AGAIN = 25 * 60                              # seconds before one that failed is tried again (the window looks every half hour)
_one = threading.Lock()                      # one look at a time in this program
_again = {}                                  # (the data, report, organization) -> not before
_stopping = threading.Event()
_thread = None
_starting = threading.Lock()                 # start() and stop() come from different threads: a thread is seen once it is started


def _left(report):
    """The organizations whose report of Global's round is still to come."""
    with db.within(db.GLOBAL):
        kept, now = db.get_setting(f"{report}_round"), db.each_org()
        on = db.get_setting(f"{report}_per_org") and db.get_setting(f"{report}_schedule")
        left = [org for org in kept if org in now] if on else []                    # (turned off, or removed or archived, meanwhile)
        if left != kept:
            db.set_setting(f"{report}_round", left)
        return left


def _begin(report):
    if db.get_setting(f"{report}_per_org"):
        db.set_setting(f"{report}_round", [org for org in db.each_org() if org != db.GLOBAL])


def _done(report, org):
    with db.within(db.GLOBAL):
        db.set_setting(f"{report}_round", [o for o in db.get_setting(f"{report}_round") if o != org])


def _due(report, org, now):
    """(its report is due, it is one of Global's round) for the organization being written to."""
    if org == db.GLOBAL or db.overridden(f"{report}_schedule"):
        return periods.is_due(db.get_setting(f"{report}_schedule"), db.get_setting(f"{report}_last"), now), False
    return org in _left(report), True


def _anything(report, now):
    """The organization's own file has something to report on (its report would otherwise be empty, or hold Global's Shared devices alone)."""
    with db.connect() as c:
        if report != "trend":
            return c.execute("SELECT 1 FROM scans LIMIT 1").fetchone() is not None
        since = (now - timedelta(days=trends.window(db.get_setting("trend_schedule")))).strftime(periods.FMT)
        return c.execute("SELECT 1 FROM runs WHERE started_at >= ? AND EXISTS (SELECT 1 FROM results WHERE run_id = runs.id AND "
                         "check_name != 'config backup') LIMIT 1", (since,)).fetchone() is not None


def _make(report, org, in_round, now):
    """Make it, keep when, and mail it. Returns its path, or '' when there was nothing to make. What is still to come is kept before the
    mail, which can take longer than closing Toner waits."""
    generate = trends.generate_scheduled if report == "trend" else lambda *a, **k: scanreports.generate_scheduled(report, *a, **k)
    if org == db.GLOBAL:
        return generate(now, stop=_stopping.is_set, made_it=lambda: _begin(report))
    to = db.get_setting(f"{report}_email") if db.overridden(f"{report}_email") else ""
    with db.passing_through():
        if not in_round:
            return generate(now, to=to)
        path = generate(now, to=to, made_it=lambda: _done(report, org)) if _anything(report, now) else ""
    if not path and os.path.isdir(db.get_setting("report_folder") or ""):                 # nothing to report on
        _done(report, org)
        db.set_setting(f"{report}_last", now.strftime(periods.FMT))
    return path


def run(now=None, scans=lambda: True, said=None, who=None):
    """Make every report that is due, and return [(its label, path)]. scans(): the reports of a scan can be made (none is due or
    running). One that fails is logged, stops no other, and is tried again about half an hour later."""
    from core import service
    made = []
    if not _one.acquire(blocking=False):
        return made
    try:
        for report, label in LABELS.items():
            for org in db.each_org():
                if _stopping.is_set():
                    return made
                if org not in db.each_org():                 # removed or archived since this look began
                    _left(report)
                    continue
                if not service.owns_schedule() or report != "trend" and not scans():
                    break
                key = str(db.base_path()), report, org
                if time.monotonic() < _again.get(key, 0):
                    continue
                try:
                    with db.within(org):
                        due, in_round = _due(report, org, now or datetime.now())
                        path = _make(report, org, in_round, now or datetime.now()) if due else ""
                        if path:
                            made.append((label, path))
                            (said or log.info)(f"{label.lower()}: {path}")
                            audit.log(f"{label.lower()} made", path, who=who)
                    _again.pop(key, None)
                except globalreports.Stopped:
                    return made
                except Exception as e:
                    if org not in db.each_org():             # removed or archived meanwhile
                        continue
                    _again[key] = time.monotonic() + AGAIN
                    log.exception("%s failed%s", label.lower(), f" for {db.org_name(org)}" if org else "")
                    if said:
                        said(f"{label.lower()} failed: {type(e).__name__}: {e}")
        return made
    finally:
        _one.release()


def start(**kw):
    """run() on a thread, unless one is still at it."""
    global _thread
    with _starting:
        if _thread is not None and _thread.is_alive():
            return
        _stopping.clear()
        _thread = threading.Thread(target=run, kwargs=kw, daemon=True, name="toner-reports")
        _thread.start()


def wait(seconds=60):
    """Until the thread is done. True when it is."""
    with _starting:
        t = _thread
    if t is not None:
        t.join(seconds)
    return t is None or not t.is_alive()


def stop(seconds=5):
    """Toner closes: the report being made is finished if that is quick, and the rest wait for the next start."""
    with _starting:
        _stopping.set()
    return wait(seconds)
