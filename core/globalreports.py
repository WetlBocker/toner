"""Global's reports, once there are organizations: one row for each, instead of every device of every organization. They go through
the organizations' files one at a time and keep only the totals, so they can be made with any number of devices, and no device of one
organization is in a report that another's could be mistaken for. An organization's own reports are core/trends.py and
core/scanreports.py, made from its file alone."""
import logging
from datetime import datetime, timedelta

from core import accepted, brand, db, display, periods, reports
from core.reportdoc import Heading, Level, Para, Report, Row, Table, Text
from core.reports import ORDER, _n
from drivers.base import Result

log = logging.getLogger("toner")
FMT = periods.FMT


class Stopped(Exception):
    """Toner closes: the report is made another time."""


def on():
    """True when a report made now is Global's and there are organizations to sum up."""
    return db.target() == db.GLOBAL and not db.everything() and len(db.each_org()) > 1


# ---------------------------------------------------------------- one organization's numbers, from the file being written to
def _trend(names, days, now):
    def add_up(start, end):
        own = [v for d, v in db.own_availability(start.strftime(FMT), end.strftime(FMT)).items() if d in names]
        return len(own), sum(v["runs"] for v in own), sum(v["healthy"] for v in own), sum(v["reachable"] for v in own)
    start = now - timedelta(days=days)
    (n, runs, healthy, reachable), before = add_up(start, now), add_up(start - timedelta(days=days), start)
    return {"devices": n, "runs": runs, "healthy": healthy, "reachable": reachable, "runs_before": before[1], "healthy_before": before[2]}


def _scan(names, want):
    vuln, hard, last = [], [], ""
    for r in db.own_scan():
        if r["device"] in names:
            (hard if reports.is_rule(r["check_name"]) else vuln).append((Result(r["device"], r["check_name"], r["status"], r["value"] or "", r["message"] or ""), r["at"]))
    kept = hard if want == "hardening_report" else vuln
    last = max((at for _r, at in kept), default="")
    by = reports.split_scan([r for r, _at in kept])[1 if want == "hardening_report" else 0]
    state = {d: (reports.hard_state if want == "hardening_report" else reports.vuln_state)(rows) for d, rows in by.items()}
    told = [r for d, rows in by.items() if state[d] != "N/A" for r in rows]
    return {"count": {s: sum(v == s for v in state.values()) for s in ORDER}, "devices": len(state), "last": last,
            "accepted": sum(accepted.is_accepted(r) for r, _at in kept), "serious_on": len({r.device for r in told if r.status in ("FAIL", "ERROR")}),
            "serious": sum(r.status in ("FAIL", "ERROR") for r in told), "moderate": sum(r.status == "WARN" for r in told)}


def gather(report, days, now, stop=None):
    """[{'org', 'name', ...the numbers}] of Global's own file, when it has any devices, and of every organization that is not archived."""
    out = []
    for org in db.each_org():
        if stop and stop():
            raise Stopped()
        try:
            with db.within(org):
                with db.connect() as c:
                    names = {r[0] for r in c.execute("SELECT name FROM devices")}
                if names or org:
                    out.append({"org": org, "name": db.org_name(org), **(_trend(names, days, now) if report == "trend" else _scan(names, report))})
        except Exception:
            if org in db.each_org():                         # (not one that was just removed)
                log.exception("Global's report: organization %s could not be read", org)
                out.append({"org": org, "name": db.org_name(org), "unread": True, **(dict.fromkeys(("devices", "runs", "healthy", "reachable", "runs_before", "healthy_before"), 0)
                            if report == "trend" else {"count": dict.fromkeys(ORDER, 0), "devices": 0, "last": "", "serious_on": 0, "serious": 0, "moderate": 0, "accepted": 0})})
    return out


# ---------------------------------------------------------------- the reports
def report(report, days, now=None, stop=None):
    """Global's report ("trend", "vuln_report" or "hardening_report") as a core/reportdoc.Report, or None when nothing was ever scanned."""
    now = now or datetime.now()
    rows = gather(report, days, now, stop)
    if report != "trend" and not any(r["devices"] for r in rows):
        return None
    return reports.branded({"trend": _trend_doc, "vuln_report": _vuln_doc, "hardening_report": _hard_doc}[report](rows, days, now))


def _unread(rows):
    """' 1 organization could not be read.', so that the answer is not taken for everybody's."""
    n = sum(bool(r.get("unread")) for r in rows)
    return f" {_n(n, 'organization')} could not be read." if n else ""


def _doc(title, facts, now, verdict, detail, parts):
    org, by = reports.whose()
    return Report(brand.titled(title), org, ([f"Prepared by {by}"] if by else []) + [f"Generated {now:%Y-%m-%d %H:%M}", *facts], verdict, detail, parts)


def _pct(part, whole):
    return part / whole * 100 if whole else None


def _share(p):
    return "-" if p is None else f"{p:.1f}%"


def _points(now, before):
    if now is None or before is None:
        return ""
    return "Same" if abs(now - before) <= 0.05 else f"{now - before:+.1f} points"


def _orgs(rows, key):
    """How many organizations the report's numbers are from, Global counted as one (as _where does)."""
    return _n(sum(bool(r[key]) for r in rows), "organization")


def _trend_doc(rows, days, now):
    all_ = {k: sum(r[k] for r in rows) for k in ("devices", "runs", "healthy", "reachable", "runs_before", "healthy_before")}
    healthy, before = _pct(all_["healthy"], all_["runs"]), _pct(all_["healthy_before"], all_["runs_before"])
    if healthy is None:
        verdict, detail = "No runs in this period", _unread(rows).strip()
    else:
        d = None if before is None else healthy - before
        verdict = f"Healthy in {_share(healthy)} of runs" + ("" if d is None else f", {'up' if d > 0 else 'down'} {abs(d):.1f} points on the {days} days before" if abs(d) > 0.05
                                                             else f", the same as the {days} days before")
        detail = f"Reachable in {_share(_pct(all_['reachable'], all_['runs']))}. Counted over {_n(all_['devices'], 'device')} of {_orgs(rows, 'runs')}." + _unread(rows)
    table = []
    for r in sorted(rows, key=lambda r: (not r["runs"], _pct(r["healthy"], r["runs"]) or 0, r["name"].lower())):
        h, was = _pct(r["healthy"], r["runs"]), _pct(r["healthy_before"], r["runs_before"])
        name = Text(r["name"], bold=True, sub="" if r["org"] else "Its own and Shared devices")
        table.append(Row([name, Level(h, _share(h), "OK" if h >= 99.5 else "WARN" if h >= 95 else "FAIL", was), _points(h, was), _share(_pct(r["reachable"], r["runs"])), f"{r['devices']:,}"]
                         if r["runs"] else [name, Text("Could not be read", status="ERROR") if r.get("unread") else "No runs", "", "", ""]))
    return _doc((db.get_setting("report_title").strip() or "Toner Health Report") + f", {days}-day trend",
                [f"Covers {display.read_on((now - timedelta(days=days)).strftime(FMT))} to {display.read_on(now.strftime(FMT))}", "Every organization"], now, verdict, detail,
                [Heading("By organization", "The share of runs in which a device had nothing failing. The mark on a bar is the period before."
                         if any(r["runs_before"] for r in rows) else "The share of runs in which a device had nothing failing."),
                 Table([("Organization", 30), ("Healthy", 34), ("Change", 13), ("Reachable", 13), ("Devices", 10)], table)])


def _scanned(rows, key, columns, cells):
    """The table of a scan report: the organizations with most first, then those never scanned."""
    table = []
    for r in sorted(rows, key=lambda r: (not r["devices"], *(-n for n in key(r)), r["name"].lower())):
        name = Text(r["name"], bold=True, sub="" if r["org"] else "Its own and Shared devices")
        table.append(Row([name, *cells(r), f"{r['devices']:,}", display.read_on(r["last"])] if r["devices"] else [name, *[""] * len(cells(r)), "", Text("Could not be read", status="ERROR") if r.get("unread") else "Not scanned"]))
    return [Heading("By organization"), Table([("Organization", 26), *columns, ("Last scan", 18)], table)]


def _number(n, status=""):
    return Text(f"{n:,}", status=status if n else "", bold=bool(n and status))


def _where(rows, has):
    """' in 3 organizations', or ' in Acme' when it is the only one."""
    at = [r["name"] for r in rows if has(r)]
    return f" in {at[0]}" if len(at) == 1 else f" in {len(at)} organizations"


def _vuln_doc(rows, _days, now):
    count = {s: sum(r["count"][s] for r in rows) for s in ORDER}
    total, unsure = sum(count.values()), count["N/A"] + count["ERROR"]
    runs = lambda s, what: f"{_n(count[s], 'device')}{_where(rows, lambda r: r['count'][s])} run{'s' if count[s] == 1 else ''} software with a {what} vulnerability"
    verdict = (runs("FAIL", "critical or exploited") if count["FAIL"] else runs("WARN", "high-severity") if count["WARN"] else
               "No device could be checked for known vulnerabilities" if unsure == total else f"No serious vulnerability is known for the software of {_n(count['OK'], 'device')}")
    detail = f"{_n(total, 'device')} of {_orgs(rows, 'devices')} scanned." + (f" {_n(unsure, 'device')} could not be checked." if unsure else "") + _unread(rows)
    return _doc("Toner Vulnerability Report", ["Covers every organization"], now, verdict, detail, [
        reports.vuln_share(count),
        *_scanned(rows, lambda r: (r["count"]["FAIL"], r["count"]["WARN"]), [("Critical or exploited", 14), ("High severity", 14), ("Not checked", 14), ("Devices scanned", 14)],
                  lambda r: [_number(r["count"]["FAIL"], "FAIL"), _number(r["count"]["WARN"], "WARN"), _number(r["count"]["N/A"] + r["count"]["ERROR"])]),
        Para("Each device counts once, by its worst finding. The advisories and the devices they are on are in each organization's own report.", muted=True)])


def _hard_doc(rows, _days, now):
    count = {s: sum(r["count"][s] for r in rows) for s in ORDER}
    on, could = sum(r["serious_on"] for r in rows), sum(count.values()) - count["N/A"]
    serious, moderate, known = (sum(r[k] for r in rows) for k in ("serious", "moderate", "accepted"))
    verdict = ("No device's configuration could be checked" if not could else
               f"{on:,} of {_n(could, 'checked device')} {'has' if on == 1 else 'have'} a serious hardening problem" if on else
               f"No serious hardening problem on {_n(could, 'device')}" if moderate else f"No open hardening finding on {_n(could, 'device')}" if known else f"{_n(could, 'device keeps', 'devices keep')} every hardening rule")
    found = reports._and([_n(serious, "serious finding") if serious else "", _n(moderate, "moderate one" if serious else "moderate finding") if moderate else ""])
    detail = " ".join(x for x in (f"{found}{_where(rows, lambda r: r['serious'] or r['moderate'])}." if found else "", f"{_n(known, 'finding is', 'findings are')} accepted." if known else "", f"{_n(count['N/A'], 'device')} could not be checked." if count["N/A"] else "", _unread(rows).strip()) if x)
    return _doc("Toner Hardening Report", ["Covers every organization"], now, verdict, detail, [
        reports.hard_share(count, bool(known)),
        *_scanned(rows, lambda r: (r["serious_on"], r["serious"], r["moderate"]), [("With a serious problem", 14), ("Serious findings", 14), ("Moderate findings", 14), ("Devices scanned", 14)],
                  lambda r: [_number(r["serious_on"], "FAIL"), _number(r["serious"]), _number(r["moderate"])]),
        Para("A finding is a rule that a device does not keep. The rules and the devices are in each organization's own report.", muted=True)])


def save(rep, path):
    """As a PDF or HTML, by the file's name."""
    if path.endswith(".pdf"):
        from core import reportpdf
        reportpdf.save(rep, path)
    else:
        from core import reportdoc
        with open(path, "w", encoding="utf-8") as f:
            f.write(reportdoc.html(rep))
