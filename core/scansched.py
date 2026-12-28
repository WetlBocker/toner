"""Scans on a schedule (Settings > Scanning > Scan automatically): one schedule for every organization, a job for each (core/jobs.py)."""
import logging
from datetime import datetime

from core import advisories, audit, db, jobs, periods, service

log = logging.getLogger(__name__)


def scan_due(now=None):
    with db.within(db.GLOBAL):                       # one schedule and one clock for every organization (Settings > Scanning is Global's)
        return periods.is_due(db.get_setting("scan_schedule"), db.get_setting("scan_last"), now)


def devices():
    """The devices a scheduled scan covers in the organization being written to: its own enabled ones in the chosen groups ([] when it
    has none of those groups)."""
    with db.within(db.GLOBAL):
        groups = db.get_setting("scan_groups")
    alive = service._groups_alive(groups)
    out = [] if alive is None else service.own_devices(alive)
    for d in out:
        d["key"] = f"{d['name']}@@{d['org']}"                # a scan thread has no organization set: the key says whose backups to read (Global's is @@0)
    return out


def begin(now=None, who=None):
    """Start a round: remember it now (before its network work: a source that fails must not make it start again each minute), write the
    audit line, and ask Global and every organization that is not archived, and has devices to scan, for one (core/jobs.py; one cut
    short keeps its request). Returns those organizations."""
    with db.within(db.GLOBAL):
        db.set_setting("scan_last", (now or datetime.now()).strftime(periods.FMT))
    orgs, count = [], 0
    for org in [db.GLOBAL] + [o["id"] for o in db.org_rows() if not o["archived"]]:
        try:
            with db.within(org):
                n = len(devices())
                if n:
                    jobs.ask("scan")
                    orgs.append(org)
                    count += n
        except Exception:                                    # its file can't be read: the others are scanned all the same
            log.exception("organization %s could not be asked for a scan", org)
    if orgs:
        with db.within(db.GLOBAL):
            audit.log("scan", f"{count} device(s)" + (f" ({who})" if who else ""), who=who)
    return orgs


def scan(devices, on_rows=None):
    """Scan these devices and save each row in its device's organization's file (save_scan routes them, as save_run does)."""
    rows = advisories.scan_all(devices, on_rows=on_rows)
    if rows:
        db.save_scan(rows)
    return rows
