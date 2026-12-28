"""The weekly or monthly report: how the network did over a period and against the one before it, who the worst offenders
were, what keeps failing, what is still wrong now, what changed, and how the Windows computers are trending."""
import csv
import os
from datetime import datetime, timedelta

from core import backup, brand, db, display, fleet, periods, reportdoc, reportlarge, reports
from core.reportdoc import Chip, Heading, Level, Lines, Para, Report, Row, Table, Text

PERIODS = [("Last 7 days", 7), ("Last 30 days", 30), ("Last 90 days", 90)]
SCHEDULES = [(periods.LABELS[k], k) for k in ("", "weekly", "biweekly", "monthly", "quarterly")]     # Settings > Reports, each report's drop-down
FMT = periods.FMT


def window(kind):
    """The days a report sent on this schedule covers (Off, sent by hand: a week)."""
    return {"biweekly": 14, "monthly": 30, "quarterly": 90}.get(kind, 7)


def _pct(part, whole):
    return None if not whole else part / whole * 100


def _overall(stats):
    runs = sum(s["runs"] for s in stats.values())
    return {"runs": runs, "healthy": _pct(sum(s["healthy"] for s in stats.values()), runs),
            "reachable": _pct(sum(s["reachable"] for s in stats.values()), runs)}


def compute(days=7, now=None):
    """Everything the trend report says, as plain data."""
    now = now or datetime.now()
    start, prev_start = now - timedelta(days=days), now - timedelta(days=2 * days)
    cur = db.availability(start=start.strftime(FMT), end=now.strftime(FMT))
    prev = db.availability(start=prev_start.strftime(FMT), end=start.strftime(FMT))
    names = {d["key"] for d in db.list_devices()}
    cur = {k: v for k, v in cur.items() if k in names}
    prev = {k: v for k, v in prev.items() if k in names}
    now_o, before_o = _overall(cur), _overall(prev)
    delta = None if now_o["healthy"] is None or before_o["healthy"] is None else now_o["healthy"] - before_o["healthy"]
    worst = sorted(((db.label_org(d), _pct(s["healthy"], s["runs"]), _pct(s["reachable"], s["runs"]), s["runs"],
                     None if d not in prev else _pct(prev[d]["healthy"], prev[d]["runs"])) for d, s in cur.items() if s["runs"]),
                   key=lambda r: (r[1], r[0].lower()))
    worst = [w for w in worst if w[1] < 100][:10]
    title, place = reportlarge.places([db.label_org(d) for d in cur])
    sites = {}
    for d, s in cur.items():                           # each location's share of healthy runs, now and in the period before
        at = sites.setdefault(place[db.label_org(d)], [0, 0, 0, 0, 0])
        for i, n in enumerate((1, s["runs"], s["healthy"], prev.get(d, {}).get("runs", 0), prev.get(d, {}).get("healthy", 0))):
            at[i] += n
    sites = sorted(((p, n, _pct(h, r), _pct(ph, pr)) for p, (n, r, h, pr, ph) in sites.items() if r), key=lambda x: (x[2], x[0].lower()))
    failing, still, cpu, growth, runs, daily = {}, [], [], [], 0, {}
    for org, only in db._each_file():                  # every organization's file in Global; one's own (and Shared devices) otherwise
        with db.within(org):
            part = _raw(start, now)
        keep = (lambda d: True) if only is None else (lambda d: (d or "").split(" / ")[0] in only)
        name = lambda d: db.label_org(db.dkey(d, org))
        for check, n, devices in part["failing"]:
            if only is None:
                was = failing.get(check, (0, 0))
                failing[check] = (was[0] + n, was[1] + devices)
        still += [(name(d), c, st, since) for d, c, st, since in part["still"] if keep(d)]
        cpu += [(name(d), a, m) for d, a, m in part["cpu"] if keep(d)]
        growth += [(name(d), a, b, g) for d, a, b, g in part["growth"] if keep(d)]
        runs += part["runs"] if only is None else 0
        for day, d, *n in part["daily"]:
            if keep(d) and db.dkey(d, org) in names:
                daily[day] = [a + b for a, b in zip(daily.get(day, (0, 0, 0)), n)]
    failing = sorted(((c, n, d) for c, (n, d) in failing.items()), key=lambda f: (-f[1], f[0]))[:10]
    still.sort(key=lambda x: x[3] or "")
    cpu = sorted(cpu, key=lambda x: -(x[1] or 0))[:5]
    growth.sort(key=lambda g: -g[3])
    s = fleet.summary()
    dates = [f"{start + timedelta(days=i):%Y-%m-%d}" for i in range((now.date() - start.date()).days + 1)]
    daily = [(day, _pct(daily[day][1], daily[day][0]), _pct(daily[day][2], daily[day][0])) if day in daily else (day, None, None) for day in dates]
    return {"days": days, "start": start.strftime(FMT), "end": now.strftime(FMT), "runs": runs, "devices": len(cur),
            "healthy": now_o["healthy"], "reachable": now_o["reachable"], "daily": daily, "previous": before_o["healthy"], "delta": delta,
            "worst": worst, "by": title, "places": sites, "failing": failing, "still": still, "changes": len(backup.recent_changes(24 * days)),
            "busiest": cpu, "disk_growth": growth[:5], "certs": s["sections"]["certs"] if s else [],
            "silent": s["sections"]["silent"] if s else [], "computers": s["computers"] if s else 0}


def _raw(start, now):
    """What one file says about the period: failing checks, problems still open, the busiest and fastest-filling computers, runs."""
    with db.connect() as c:
        failing = [(r["check_name"], r["n"], r["devices"]) for r in c.execute(
            "SELECT check_name, COUNT(*) n, COUNT(DISTINCT device) devices FROM results JOIN runs ON runs.id = results.run_id "
            "WHERE runs.started_at >= ? AND runs.started_at < ? AND results.status IN ('FAIL','ERROR') AND check_name != 'config backup' "
            "GROUP BY check_name ORDER BY n DESC, check_name LIMIT 10", (start.strftime(FMT), now.strftime(FMT)))]
        still = [(r["device"], r["check_name"], r["status"], r["since"]) for r in c.execute(
            "SELECT device, check_name, status, since FROM alert_state WHERE status != 'OK' ORDER BY since")]
        cpu = [(r["device"], r["a"], r["m"]) for r in c.execute(
            "SELECT device, AVG(cpu) a, MAX(cpu) m FROM agent_metrics WHERE at >= ? AND cpu IS NOT NULL GROUP BY device "
            "ORDER BY a DESC LIMIT 5", (start.strftime(FMT),))]
        growth = []
        for r in c.execute("SELECT DISTINCT device FROM agent_metrics WHERE at >= ?", (start.strftime(FMT),)).fetchall():
            first = c.execute("SELECT disk FROM agent_metrics WHERE device=? AND at >= ? AND disk IS NOT NULL ORDER BY at LIMIT 1",
                              (r["device"], start.strftime(FMT))).fetchone()
            last = c.execute("SELECT disk FROM agent_metrics WHERE device=? AND disk IS NOT NULL ORDER BY at DESC LIMIT 1", (r["device"],)).fetchone()
            if first and last and last["disk"] - first["disk"] >= 1:
                growth.append((r["device"], first["disk"], last["disk"], last["disk"] - first["disk"]))
        daily = [tuple(r) for r in c.execute(                    # each day's runs of each device, and in how many it was healthy and reachable, as db.availability counts
            "SELECT day, dev, COUNT(*), SUM(1 - bad), SUM(1 - conn) FROM (SELECT substr(runs.started_at, 1, 10) AS day,"
            " CASE WHEN instr(r.device, ' / ') > 0 THEN substr(r.device, 1, instr(r.device, ' / ') - 1) ELSE r.device END AS dev,"
            " MAX(r.check_name = 'connection' AND r.status = 'ERROR') AS conn, MAX(r.status IN ('FAIL', 'ERROR')) AS bad"
            " FROM results r JOIN runs ON runs.id = r.run_id WHERE runs.started_at >= ? AND runs.started_at < ?"
            " AND r.check_name != 'config backup' GROUP BY r.run_id, dev) GROUP BY day, dev", (start.strftime(FMT), now.strftime(FMT)))]
        runs = c.execute("SELECT COUNT(*) FROM runs WHERE started_at >= ? AND started_at < ?", (start.strftime(FMT), now.strftime(FMT))).fetchone()[0]
    return {"failing": failing, "still": still, "cpu": cpu, "growth": growth, "runs": runs, "daily": daily}


def _fmt(p):
    return "-" if p is None else f"{p:.1f}%"


def _status(p):
    return "OK" if p is None or p >= 99.5 else "WARN" if p >= 95 else "FAIL"


def _lasted(since, end):
    """'12 days', '5 hours': how long something has been wrong when the report ends."""
    try:
        hours = (datetime.strptime(end, FMT) - datetime.strptime(since, FMT)).total_seconds() / 3600
    except (TypeError, ValueError):
        return ""
    return reports._n(round(hours / 24), "day") if hours >= 36 else reports._n(max(1, round(hours)), "hour")


SHOWN = 10                                # rows of a list in a large network's report


def _first(rows, many):
    """The rows of a list of (device, detail); a large network's stops at SHOWN and names the others."""
    out = [Row([Text(a, bold=True), b]) for a, b in (rows[:SHOWN] if many else rows)]
    rest = [a for a, _b in rows[SHOWN:]] if many else []
    return out + ([Row([f"{len(rest):,} more", Text("", sub=", ".join(rest[:reportlarge.NAMES]))])] if rest else [])


def _open(data, rows):
    words = reports.WORDS["health"]
    return Table([("Device", 24), ("Status", 12), ("Check", 27), ("Since", 21), ("For", 11)],
                 [Row([Text(a, bold=True), Chip(st, words.get(st, "")), display.check_name(c), display.read_on(since), _lasted(since, data["end"])]) for a, c, st, since in rows])


def _open_by_problem(data):
    """What is still wrong in a large network: each check once with its devices, then the problems that have been open longest."""
    by = {}
    for row in data["still"]:
        by.setdefault(row[1], []).append(row)
    order = sorted(by.items(), key=lambda kv: (min(reports.ORDER.get(r[2], 9) for r in kv[1]), -len(kv[1]), kv[0]))
    words, rows = reports.WORDS["health"], []
    for check, had in order:
        worst, oldest = min((r[2] for r in had), key=lambda s: reports.ORDER.get(s, 9)), min(r[3] or data["end"] for r in had)
        what, why = reportlarge.plain(check)
        rows.append(Row([Text(what, sub=why, bold=True), Chip(worst, words.get(worst, "")), f"{len({r[0] for r in had}):,}", _lasted(oldest, data["end"])]))
    return [Heading("Still wrong now"), Table([("Problem", 54), ("Level", 13), ("Devices", 13), ("Oldest", 15)], rows),
            Heading("Open the longest"), _open(data, sorted(data["still"], key=lambda r: r[3] or "")[:SHOWN])]


def report(data):
    """The trend report (core/reportdoc.Report) of compute()'s numbers."""
    days, h, d = data["days"], data["healthy"], data["delta"]
    title = brand.titled(db.get_setting("report_title").strip() or "Toner Health Report") + f", {days}-day trend"
    if h is None:
        verdict = "No runs in this period"
    else:
        verdict = f"Healthy in {_fmt(h)} of runs" + ("" if d is None else f", {'up' if d > 0 else 'down'} {abs(d):.1f} points on the {days} days before" if abs(d) > 0.05
                                                      else f", the same as the {days} days before")
    changed = data["changes"]
    detail = (f"Reachable in {_fmt(data['reachable'])}. " if h is not None else "") + (
        f"Counted over {reports._n(data['runs'], 'run')} of {reports._n(data['devices'], 'device')}. "
        f"{reports._n(changed, 'configuration change') if changed else 'No configuration changes'} in the period.")
    parts = []
    daily = data.get("daily") or []
    if sum(x[1] is not None for x in daily) > 1:
        parts += [Heading("Day by day", "The share of runs in which a device had nothing failing, and in which it answered."),
                  Lines([x[0] for x in daily], [("Healthy", [x[1] for x in daily], reportdoc.LINK), ("Reachable", [x[2] for x in daily], reportdoc.MUTED)],
                        data["previous"], "Healthy before")]
    many, sites = data["devices"] > reports.LARGE, data.get("places") or []
    if many and len(sites) > 1:
        top = reportlarge.PLACES
        more = f" The {top} lowest of {len(sites)}." if len(sites) > top else ""
        parts += [Heading(f"By {data['by'].lower()}", ("The mark on a bar is the period before." if any(x[3] is not None for x in sites) else "") + more),
                  Table([(data["by"], 30), ("Devices", 11), ("Healthy", 43), ("Before", 11)],
                        [Row([Text(p, bold=True), f"{n:,}", Level(now, _fmt(now), _status(now), was), _fmt(was)]) for p, n, now, was in sites[:top]])]
    failing = []
    if data["failing"]:
        most = max(n for _c, n, _k in data["failing"])
        failing = [Heading("What keeps failing"), Table([("Check", 24), ("Times failed", 49), ("Devices", 22)],
                                                       [Row([display.check_name(c), Level(n / most * 100, f"{n:,}"), str(k)]) for c, n, k in data["failing"][:5 if many else None]])]
    parts += failing if many else []
    parts.append(Heading("Worst offenders", "The mark on a bar is the period before." if any(w[4] is not None for w in data["worst"]) else "", page=many))
    parts.append(Table([("Device", 24), ("Healthy", 38), ("Before", 11), ("Reachable", 13), ("Runs", 9)],
                       [Row([Text(w[0], bold=True), Level(w[1], _fmt(w[1]), _status(w[1]), w[4]), _fmt(w[4]), _fmt(w[2]), str(w[3])]) for w in data["worst"]])
                 if data["worst"] else Para("Every device was healthy in every run."))
    parts += [] if many else failing
    if many and len(data["still"]) > 2 * SHOWN:
        parts += _open_by_problem(data)
    else:
        parts += [Heading("Still wrong now"), _open(data, data["still"]) if data["still"] else Para("Nothing is open.")]
    if data["certs"]:
        parts += [Heading("Certificates running out"), Table([("Device", 24), ("Detail", 71)], _first(data["certs"], many))]
    if data["silent"]:
        parts += [Heading("Windows computers not reporting"), Table([("Computer", 24), ("Last report", 71)], _first(data["silent"], many))]
    if data["computers"] and data["busiest"]:
        parts += [Heading("Busiest Windows computers", "Average CPU over the period. The mark is the peak."),
                  Table([("Computer", 24), ("Average", 49), ("Peak", 22)], [Row([Text(a, bold=True), Level(b, f"{b:.0f}%", mark=c), f"{c:.0f}%"]) for a, b, c in data["busiest"]])]
    if data["computers"] and data["disk_growth"]:
        parts += [Heading("Disks filling up", "Disk space used now. The mark is the start of the period."),
                  Table([("Computer", 24), ("Used now", 44), ("At the start", 13), ("Growth", 14)],
                        [Row([Text(a, bold=True), Level(c, f"{c:.0f}%", mark=b), f"{b:.0f}%", f"+{g:.1f} points"]) for a, b, c, g in data["disk_growth"]])]
    org, by = reports.whose()
    return reports.branded(Report(title, org, ([f"Prepared by {by}"] if by else []) + [f"Generated {datetime.now():%Y-%m-%d %H:%M}", f"Covers {display.read_on(data['start'])} to {display.read_on(data['end'])}"],
                                  verdict, detail, parts))


def to_html(data):
    return reportdoc.html(report(data))


def save_html(data, path):
    with open(path, "w", encoding="utf-8") as f:
        f.write(to_html(data))


def save_pdf(data, path):
    from core import reportpdf
    reportpdf.save(report(data), path)


def to_csv(data, path):
    """One row per device that was not perfect, plus the headline numbers."""
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Period", f"{data['start']} to {data['end']}"])
        w.writerow(["Healthy %", f"{data['healthy']:.1f}" if data["healthy"] is not None else ""])
        w.writerow(["Reachable %", f"{data['reachable']:.1f}" if data["reachable"] is not None else ""])
        w.writerow([])
        w.writerow(["Device", "Healthy %", "Reachable %", "Runs", "Healthy % before"])
        for d, h, r, n, b in data["worst"]:
            w.writerow([d, f"{h:.1f}", f"{r:.1f}", n, "" if b is None else f"{b:.1f}"])


# ---------------------------------------------------------------- on a schedule
def due(now=None):
    """True when the scheduled trend report should be made now (Settings > Reports)."""
    return periods.is_due(db.get_setting("trend_schedule"), db.get_setting("trend_last"), now)


def pdf_ok():
    """True when the program has a Qt application, so a report is a PDF; else HTML (a service has no window system)."""
    try:
        from PySide6.QtGui import QGuiApplication
        return QGuiApplication.instance() is not None
    except Exception:
        return False


def make(folder, kind, now):
    with db.whole():
        return _make(folder, kind, now)


def _make(folder, kind, now):
    """Save the trend report for this schedule's period into `folder`, and in Global one per organization when asked. Returns the paths."""
    pdf = pdf_ok()
    path = os.path.join(folder, f"{brand.file_word()}-trend-{now:%Y-%m-%d}") + (".pdf" if pdf else ".html")
    (save_pdf if pdf else save_html)(compute(window(kind), now), path)
    made = [path]
    if db.get_setting("trend_per_org") and db.everything():            # Global: and one report per organization, from its own file
        for o in db.org_rows():
            if o["archived"]:
                continue
            with db.within(o["id"]):                                  # (all of it: the report carries this organization's name and logo)
                part = compute(window(kind), now)
                if part["runs"]:
                    name = o["code"] or str(o["id"])                  # (codes are letters, digits, - and _: safe in a file name)
                    made.append(os.path.join(folder, f"{brand.file_word()}-trend-{name}-{now:%Y-%m-%d}") + (".pdf" if pdf else ".html"))
                    (save_pdf if pdf else save_html)(part, made[-1])
    return made


def mail(label, kind, to, files, now):
    """Mail a report from Settings > Reports to its own addresses and say so in the audit log. `label` is its row's name ("Trend report");
    the subject names the period its schedule covers. Returns (sent, detail) from notify.mail_files."""
    from core import audit, notify
    name = label.lower()
    if kind:
        subject, body = f"{label}, {now - timedelta(days=window(kind)):%Y-%m-%d} to {now:%Y-%m-%d}", f"The {periods.LABELS.get(kind, kind).lower()} {name} from {brand.name() or 'Toner'} is attached."
    else:                                                        # Send now with the schedule Off
        subject, body = f"{label}, {now:%Y-%m-%d}", f"The {name} from {brand.name() or 'Toner'} is attached."
    sent, detail = notify.mail_files(to, subject, body, files)
    audit.log(f"{name} emailed" if sent else f"{name} not emailed", detail)
    return sent, detail


def generate_scheduled(now=None):
    """Make the report into the reports folder (Settings > Reports) and remember when. PDF when the program has a Qt application,
    else HTML (a service has no window system). Returns the path, or '' when there is nowhere to put it."""
    folder = db.get_setting("report_folder")
    if not folder or not os.path.isdir(folder):
        return ""
    now = now or datetime.now()
    kind = db.get_setting("trend_schedule")
    made = make(folder, kind, now)
    db.set_setting("trend_last", now.strftime(FMT))             # (before the mail: a server that refuses must not make it again each minute)
    to = db.get_setting("trend_email")
    if to:                                                      # Settings > Reports, "Email it to": its own list of addresses
        mail("Trend report", kind, to, made, now)
    return made[0]
