"""The reports of check results and of scans, as CSV, HTML and PDF. What a report says is put together here (report()); how it looks is
core/reportdoc.py (the parts, and HTML) and core/reportpdf.py (PDF). A network of many devices gets the layout of core/reportlarge.py. Global's reports of
many organizations are core/globalreports.py. The trend report is core/trends.py."""
import copy
import csv
import re
from datetime import datetime

from core import accepted, brand, db, display, reportdoc, reportlarge
from core.reportdoc import Chip, Grid, Heading, Item, Meter, Para, Report, Row, Section, Share, Table, Text
from core.reportlarge import LARGE, WORDS
from core.statuscolors import COLOR_PRESETS, COLORS, DEFAULT_COLORS, NA_COLOR, apply_colors, fg_for      # noqa: F401  (asked for here by the rest of Toner)

ORDER = {"ERROR": 0, "FAIL": 1, "WARN": 2, "OK": 3, "N/A": 4}
BAD = ("ERROR", "FAIL", "WARN")
COLS = ["Device", "Check", "Status", "Value", "Message"]
SCAN = "scan"                        # kind: a report of scan rows, vulnerabilities and hardening rules (landscape)
SOFTWARE, KEV, HARDENING = "Software version", "Known exploited (CISA)", "Hardening: "       # as core/advisories and core/hardening name them
ADVISORY = re.compile(r"^(cisco-sa-|CVE-\d|FG-IR-)")
MANY = 5                             # more CVEs than this fixed by the same Windows build are one line


def _row(r):
    return [r.device, display.check_name(r.check), r.status, display.value(r.value), r.message]


def to_csv(results, path, scope="", when=None, title=None, kind=None):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(COLS)
        w.writerows(_row(r) for r in results)


def unconfirmed(rows):
    """The version row of a device whose version could not be looked up (N/A), else None: such a device is not known to be clean."""
    return next((r for r in rows if r.check == SOFTWARE and r.status == "N/A"), None)


# ---------------------------------------------------------------- shared by every report
def _anchor(device):
    return "dev-" + re.sub(r"[^\w-]+", "-", device)


def _n(n, one, many=None):
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def _and(parts):
    parts = [p for p in parts if p]
    return " and ".join([", ".join(parts[:-1]), parts[-1]]) if len(parts) > 1 else "".join(parts)


def _worst(rows):
    return min((r.status for r in rows), key=lambda s: ORDER.get(s, 9), default="N/A")


def _by_device(rows):
    out = {}
    for r in rows:
        out.setdefault(r.device, []).append(r)
    return dict(sorted(out.items(), key=lambda kv: kv[0].lower()))


def _told(rows):
    """'1 failing, 2 warnings'"""
    n = {s: sum(r.status == s for r in rows) for s in BAD}
    return ", ".join(x for x in (f"{n['ERROR']} without a result" if n["ERROR"] else "", f"{n['FAIL']} failing" if n["FAIL"] else "", _n(n["WARN"], "warning") if n["WARN"] else "") if x)


def _chip(status, kind):
    return Chip(status, WORDS[kind][status])


def _section(name, status, kind, note="", parts=()):
    known = status != "N/A"
    return Section(name, _anchor(name), status if known else "", note, list(parts), open=status in BAD, word=WORDS[kind][status] if known else "")


def _parts(rows):
    return [(s, sum(r.status == s for r in rows)) for s in ORDER]


def whose():
    """(the name under a report's title, who prepared it or ''). An organization's report carries its own name: what Settings > Reports says
    while it is picked, else the organization's name, prepared by the name Global has there."""
    name = db.get_setting("report_org").strip()
    if not db.target() or db.overridden("report_org"):
        return name, ""
    return db.org_name(db.target()), "" if name == brand.name() else name         # (the title says it already)


def facts(when, scope):
    org, by = whose()
    scope = "" if scope == org else ("every organization" if db.org_rows() else "") if scope == db.org_name(0) else scope
    said = f"the l{scope[1:]}" if scope.startswith("Last ") else f"f{scope[1:]}" if scope.startswith("From ") else scope
    return ([f"Prepared by {by}"] if by else []) + [f"Generated {when}"] + ([f"Covers {said}"] if scope else [])


# ---------------------------------------------------------------- health checks
def _runs(rows):
    """One device's results over the report's time range as ([the newest of each check], [checks that went wrong and are fine now], {check: (times wrong, runs)}).
    A row's time is `at` (History sets it); rows without one are a single run. A 'connection' row is only made when the device did not
    answer, so an old one is over, and a new one means the device's other results are from before."""
    checks, times = {}, {getattr(r, "at", "") for r in rows}
    for r in sorted(rows, key=lambda r: getattr(r, "at", ""), reverse=True):
        checks.setdefault(r.check, []).append(r)
    newest = max(times)
    lost = any(r.check == "connection" and r.status == "ERROR" and getattr(r, "at", "") == newest for r in rows)
    now, over, count = [], [], {}
    for check, had in checks.items():
        wrong = [r for r in had if r.status in BAD]
        count[check] = (len(wrong), len(times) if check == "connection" else len(had))
        old = getattr(had[0], "at", "") != newest
        if check == "connection" and old:
            over.append(wrong[0]) if wrong else None
        elif not (lost and old):
            now.append(had[0])
            if wrong and had[0].status not in BAD:
                over.append(wrong[0])
    return now, over, count


def _finding(r):
    """The value, with the message under it; the message alone when there is no value."""
    value = display.value(r.value) if r.value else ""
    return Text(value, sub=r.message, bold=True) if value else Text(r.message)


def _health_section(d, state, rows):
    """All results of one device: what is wrong as a table, what is fine side by side."""
    wrong = sorted((r for r in rows if r.status in BAD), key=lambda r: (ORDER[r.status], r.check))
    fine, skipped = [r for r in rows if r.status == "OK"], [r for r in rows if r.status == "N/A"]
    inner = [Table([("Status", 12), ("Check", 20), ("Finding", 68)], [Row([_chip(r.status, "health"), display.check_name(r.check), _finding(r)]) for r in wrong])] if wrong else []
    if fine:
        inner.append(Grid([Item("OK", display.check_name(r.check), display.value(r.value) if r.value else "", r.message) for r in fine]))
    if skipped:
        inner.append(Para(f"Does not apply: {', '.join(display.check_name(r.check) for r in skipped)}.", muted=True))
    return _section(d, state, "health", parts=inner)


def _health(results, title, org, when, scope):
    devices = {d: _runs(rows) for d, rows in _by_device(results).items()}
    many = len({getattr(r, "at", "") for r in results}) > 1
    now = [r for n, _o, _c in devices.values() for r in n]
    state = {d: _worst([r for r in n if r.status != "N/A"]) for d, (n, _o, _c) in devices.items()}
    order = sorted(devices, key=lambda d: (ORDER[state[d]], -sum(r.status in BAD for r in devices[d][0]), d.lower()))
    count = {s: sum(v == s for v in state.values()) for s in ORDER}
    bad = [d for d in order if state[d] in BAD]
    full = db.get_setting("report_include_all")
    verdict = (f"{len(bad)} of {_n(len(devices), 'device')} need{'s' if len(bad) == 1 else ''} attention" if bad else
               "No results" if not devices else f"All {len(devices)} devices are healthy" if len(devices) > 1 else "The device is healthy")
    done = [r for r in now if r.status != "N/A"]
    fine = sum(r.status == "OK" for r in done)
    detail = f"{fine:,} of {_n(len(done), 'check')} passed. {_told(done)[:1].upper()}{_told(done)[1:]}".strip() + ("." if fine < len(done) else "") if done else ""
    share = Share([("ERROR", "Could not be checked", count["ERROR"]), ("FAIL", "Failing", count["FAIL"]), ("WARN", "Warnings", count["WARN"]),
                   ("OK", "Healthy", count["OK"]), ("N/A", "Nothing to check", count["N/A"])])
    sections = [_health_section(d, state[d], devices[d][0]) for d in order] if full else []
    if len(devices) > LARGE:
        return Report(title, org, facts(when, scope), verdict, detail, reportlarge.health(devices, state, sections, share, many))
    parts = [share]
    rows, runs = [], [("Wrong in", 11)] if many else []
    said = lambda d, r: [f"{devices[d][2][r.check][0]} of {_n(devices[d][2][r.check][1], 'run')}"] if many else []
    for d in bad:
        wrong = sorted((r for r in devices[d][0] if r.status in BAD), key=lambda r: (ORDER[r.status], r.check))
        rows += [Row([Text(d, url=f"#{_anchor(d)}" if full else "", bold=True), _chip(r.status, "health"), display.check_name(r.check), _finding(r), *said(d, r)], more=i > 0)
                 for i, r in enumerate(wrong)]
    parts += [Heading("Needs attention"), Table([("Device", 19), ("Status", 12), ("Check", 17), ("Finding", 41), *runs], rows) if rows else Para("No problems found.")]
    over = [(d, r) for d in sorted(devices, key=str.lower) for r in sorted(devices[d][1], key=lambda r: r.check)]
    if over:
        parts += [Heading("Went wrong, fine now", "Problems in this period that the newest run no longer found."),
                  Table([("Device", 19), ("Check", 17), ("Last finding", 36), ("Last seen", 17), ("Wrong in", 11)],
                        [Row([Text(d, url=f"#{_anchor(d)}" if full else "", bold=True), display.check_name(r.check), _finding(r), display.read_on(getattr(r, "at", "")), *said(d, r)],
                             more=i > 0 and over[i - 1][0] == d) for i, (d, r) in enumerate(over)])]
    parts += [Heading("Devices"), Grid([Item(state[d], d, sub=_told(devices[d][0]) or ("Healthy" if state[d] == "OK" else "Nothing to check"),
                                             url=f"#{_anchor(d)}" if full else "") for d in order], columns=4)]
    if full:
        parts += [Heading("All results by device"), *sections]
    return Report(title, org, facts(when, scope), verdict, detail, parts)


# ---------------------------------------------------------------- a scan: vulnerabilities and hardening
def _advisory(r):
    """An advisory's row taken apart: {'id', 'cvss', 'epss', 'title', 'fixed', 'url', 'status'}."""
    from core import advisories
    epss = re.search(r"EPSS (\S+)", r.value or "")
    title, fixed = advisories.split_fixed(r.message)
    return {"id": r.check, "cvss": advisories.cvss_of(r.value), "epss": epss.group(1) if epss else "", "title": title, "fixed": fixed,
            "url": getattr(r, "url", ""), "status": r.status, "device": r.device}


def _score(a):
    return Text("Not scored" if a["cvss"] is None else f"{a['cvss']:g}", bold=True, sub=f"EPSS {a['epss']}" if a["epss"] else "", status=a["status"])


def _bundled(advs):
    """The advisories with the CVEs one Windows build fixes put together when they are many: [an advisory, or (build, [advisories])]."""
    builds, out = {}, []
    for a in advs:
        if a["fixed"].startswith("build "):
            builds.setdefault(a["fixed"], []).append(a)
    for a in advs:
        same = builds.get(a["fixed"], ())
        if len({x["id"] for x in same}) <= MANY:
            out.append(a)
        elif a is same[0]:
            out.append((a["fixed"], same))
    return out


def _key(a):
    return (ORDER[a["status"]], a["cvss"] is None, -(a["cvss"] or 0), a["id"])


def is_rule(check):
    """A scan's row of a hardening rule (else it is one of the version's)."""
    return check == HARDENING.rstrip(": ") or check.startswith(HARDENING)


def split_scan(results):
    """A scan's rows as ({device: its version lookups}, {device: its hardening rules})."""
    vuln, hard = {}, {}
    for d, rows in _by_device(results).items():
        rules = [r for r in rows if is_rule(r.check)]
        rest = [r for r in rows if r not in rules]
        if rules:
            hard[d] = rules
        if rest:
            vuln[d] = rest
    return vuln, hard


def vuln_state(rows):
    """A device's status from its version lookups: FAIL (critical or exploited), WARN (high), OK, ERROR, or N/A (could not be checked)."""
    return "N/A" if unconfirmed(rows) and _worst(rows) not in BAD else _worst(rows)


def hard_state(rows):
    """A device's status from its hardening rules; N/A when none of them could be checked. An accepted finding was checked, and is no problem."""
    rest = [r for r in rows if not accepted.is_accepted(r)]
    if len(rest) < len(rows) and all(r.status == "N/A" for r in rest):
        return "OK"
    return "N/A" if all(r.status == "N/A" for r in rows) else _worst(rows)


def _accepted_table(rows):
    """[heading, table] of the findings that were accepted among a report's rows, or []."""
    got = accepted.grouped(rows)
    return [Heading("Accepted findings", "Known, and left as they are until the day given. They do not count as problems above."),
            Table([("Rule", 30), ("Level", 10), ("Why", 28), ("Until", 11), ("On", 21)],
                  [Row([Text(rule, bold=True), level, Text(reason, sub=f"Accepted by {who}" if who else ""), until, names] if not i else ["", "", "", "", names], more=i > 0)
                   for rule, level, until, who, reason, on in got for i, names in enumerate(reportlarge._named(on))])] if got else []


def _scan(results, title, org, when, scope):
    vuln, hard = split_scan(results)
    hot = {d: re.findall(r"CVE-\d{4}-\d+", " ".join(r.message for r in rows if r.check == KEV and r.status == "FAIL")) for d, rows in vuln.items()}
    advs = {}
    for d, rows in vuln.items():
        advs[d] = [_advisory(r) for r in rows if ADVISORY.match(r.check)]
        for a in advs[d]:
            a["hot"] = a["id"] in hot[d] or (a["status"] == "FAIL" and (a["cvss"] or 0) < 9)      # (under 9 only CISA's list makes one a FAIL)
            a["maybe"] = bool(hot[d]) and a["status"] == "FAIL" and not a["hot"] and not a["id"].startswith("CVE-")
        advs[d].sort(key=_key)
    state = {d: vuln_state(rows) for d, rows in vuln.items()}
    kept = {d: hard_state(rows) for d, rows in hard.items()}
    said, parts, links = [], [], {d: f"#{_anchor(d)}" for d in {**vuln, **hard}
                                  if advs.get(d) or any(r.check.startswith(HARDENING) for r in hard.get(d, ())) or any(r.status in BAD for r in vuln.get(d, ()))}
    sections = []
    for d in sorted(links, key=lambda d: (min(ORDER[state.get(d, "N/A")], ORDER[kept.get(d, "N/A")]), d.lower())):
        worst = min((state.get(d, "N/A"), kept.get(d, "N/A")), key=ORDER.get)
        sections.append(_section(d, worst, "vuln" if state.get(d, "N/A") == worst else "hard", *_device_scan(vuln.get(d, []), advs.get(d, []), hard.get(d, []))))
    large = len({**vuln, **hard}) > LARGE
    if vuln:
        said.append(_vulnerable(vuln, state, hot))
    if hard:
        said.append(_hardened(hard, kept))
    if large:
        place = {}
        if vuln:
            first, rest, place = reportlarge.vulnerable(vuln, advs, state, hot, _vuln_share(state), lambda told: _advisories(advs, told, large=True))
            parts += first + rest
        if hard:
            first, rest, places = reportlarge.hardened(hard, kept, _hard_share(kept, any(accepted.is_accepted(r) for rows in hard.values() for r in rows)), bool(vuln))
            parts, place = parts + first + rest, {**places, **place}
        parts += [reportlarge.folded(place, sections)] if sections else []
    else:
        parts += _vuln_parts(vuln, advs, state, hot, links) if vuln else []
        parts += _hard_parts(hard, kept, links, second=bool(vuln)) if hard else []
        parts += [Heading("By device"), *sections] if sections else []
    verdict, detail = said[0] if said else ("No results", "")
    if len(said) > 1:
        detail = f"{detail} {said[1][0]}. {said[1][1]}".strip()
    return Report(title, org, facts(when, scope), verdict, detail, parts, landscape=not large)


def _vulnerable(vuln, state, hot):
    """(verdict, detail) on the software versions."""
    n, exploited = len(vuln), sum(bool(h) for h in hot.values())
    count = {s: sum(v == s for v in state.values()) for s in ORDER}
    runs = lambda k: f"{k} of {_n(n, 'device')} run{'s' if k == 1 else ''}"
    unsure = count["N/A"] + count["ERROR"]
    if exploited:
        verdict = f"{runs(exploited)} software with a vulnerability attackers are known to use"
    elif count["FAIL"]:
        verdict = f"{runs(count['FAIL'])} software with a critical vulnerability"
    elif count["WARN"]:
        verdict = f"{runs(count['WARN'])} software with a high-severity vulnerability"
    elif unsure == n:
        verdict = "No device could be checked for known vulnerabilities"
    else:
        verdict = f"No serious vulnerability is known for the software of {_n(count['OK'], 'device')}"
    detail = "Known to be used: on CISA's known exploited list. " if exploited else ""
    return verdict, detail + (f"{_n(unsure, 'device')} could not be checked." if unsure else "")


def _vuln_share(state):
    return vuln_share({s: sum(v == s for v in state.values()) for s in ORDER})


def vuln_share(count):
    return Share([("ERROR", "Scan failed", count["ERROR"]), ("FAIL", "Critical, or known to be exploited", count["FAIL"]), ("WARN", "High severity", count["WARN"]),
                  ("OK", "Nothing serious known", count["OK"]), ("N/A", "Could not be checked", count["N/A"])])


def _advisories(advs, told, large=False):
    """[heading, table]: one row per advisory, whatever the number of devices it is on. told(devices) is the line under their number."""
    found = {}
    for d in advs:
        for a in _bundled(advs[d]):
            if isinstance(a, tuple):
                serious = [x for x in a[1] if x["status"] in BAD]
                if serious:
                    found.setdefault(a[0], []).extend(serious)
            elif a["status"] in BAD:
                found.setdefault(a["id"], []).append(a)
    rows, unsure = [], False
    for key, same in sorted(found.items(), key=lambda kv: (min(map(_key, kv[1]))[:3], -len({a["device"] for a in kv[1]}), kv[0])):
        top, on, used = min(same, key=_key), list(dict.fromkeys(a["device"] for a in same)), sum({a["id"]: a["hot"] for a in same}.values())
        maybe = not used and any(a["maybe"] for a in same)
        unsure = unsure or maybe
        bundle = key.startswith("build ")
        if bundle:
            ids = list(dict.fromkeys(a["id"] for a in sorted(same, key=_key)))
            what = Text(f"{_n(len(ids), 'Windows CVE')} fixed by one update", bold=True, sub=", ".join(ids[:3]) + (f" and {len(ids) - 3} more{'' if large else ', listed by device'}" if len(ids) > 3 else ""))
            seen = Text(f"{used} exploited" if used else "", status="FAIL")
        else:
            what, seen = Text(key, url=top["url"], sub=top["title"]), Text("Exploited", status="FAIL") if used else "Possibly" if maybe else ""
        rows.append(Row([_score(max(same, key=lambda a: a["cvss"] or 0) if bundle else top), seen, what, top["fixed"] or "No fix listed", Text(_n(len(on), "device"), sub=told(on))]))
    return [Heading("What to update", "Each advisory once: first those that are critical (CVSS 9 or more) or known to be exploited, then the rest, by CVSS score."
                      + (" Possibly: a device it is on has a CVE that is known to be exploited, and the scan does not say which advisory that one is from." if unsure else "")),
              Table([("CVSS", 11 if large else 8), ("In use", 12 if large else 8), ("Advisory", 38 if large else 42), ("Fixed in", 16 if large else 17), ("Devices", 23 if large else 25)], rows)] if rows else []


def _vuln_parts(vuln, advs, state, hot, links):
    parts = [_vuln_share(state)] + _advisories(advs, ", ".join)
    order = sorted(vuln, key=lambda d: (ORDER[state[d]], -len(hot[d]), -len(advs[d]), d.lower()))
    rows = []
    for d in order:
        version = next((r for r in vuln[d] if r.check == SOFTWARE), None)
        scores = [a["cvss"] for a in advs[d] if a["cvss"] is not None]
        found_ = (Meter([(s, sum(a["status"] == s for a in advs[d])) for s in ORDER], f"{len(advs[d]):,}") if advs[d] else
                  "None known" if state[d] == "OK" else "")
        used = hot[d]
        rows.append(Row([Text(d, url=links.get(d, ""), bold=True), _chip(state[d], "vuln"),
                         display.value(version.value) if version and version.value else "Unknown", found_, f"{max(scores):g}" if scores else "",
                         ", ".join(used[:3]) + (f" and {len(used) - 3} more" if len(used) > 3 else "") if used or not version or version.status not in ("N/A", "ERROR")
                         else Text("", sub=version.message)]))
    return parts + [Heading("Devices"), Table([("Device", 15), ("Status", 10), ("Software version", 20), ("Advisories", 15), ("Worst CVSS", 8), ("Known exploited", 32)], rows)]


def _rule(r):
    return r.check[len(HARDENING):] if r.check.startswith(HARDENING) else r.check


def _hardened(hard, kept):
    """(verdict, detail) on the hardening rules."""
    could = [d for d in hard if kept[d] != "N/A"]
    every = [r for d in could for r in hard[d]]
    fail, warn = [r for r in every if r.status in ("FAIL", "ERROR")], [r for r in every if r.status == "WARN"]
    on, known = len({r.device for r in fail}), sum(map(accepted.is_accepted, every))
    if not could:
        verdict = "No device's configuration could be checked"
    elif fail:
        verdict = f"{on} of {_n(len(could), 'checked device')} {'has' if on == 1 else 'have'} a serious hardening problem"
    elif warn:
        verdict = f"No serious hardening problem on {_n(len(could), 'device')}, {_n(len(warn), 'moderate one', 'moderate ones')} to look at"
    else:
        verdict = f"{_n(len(could), 'device keeps', 'devices keep')} every hardening rule" if not known else f"No open hardening finding on {_n(len(could), 'device')}"
    missed = len(hard) - len(could)
    detail = _and([_n(len(fail), "serious finding") if fail else "", _n(len(warn), "moderate one", "moderate ones") if fail and warn else ""])
    return verdict, " ".join(x for x in (f"{detail}." if detail else "", f"{_n(known, 'more finding is', 'more findings are') if fail or warn else _n(known, 'finding is', 'findings are')} accepted." if known else "",
                                      f"{_n(missed, 'device')} could not be checked." if missed else "") if x)


def _hard_share(kept, known=False):
    return hard_share({s: sum(v == s for v in kept.values()) for s in ORDER}, known)


def hard_share(count, known=False):
    """known: some findings are accepted, so a device without a problem may not keep every rule."""
    return Share([("ERROR", "Scan failed", count["ERROR"]), ("FAIL", "With a serious problem", count["FAIL"]), ("WARN", "With moderate ones only", count["WARN"]),
                  ("OK", "Every rule kept or accepted" if known else "Every rule kept", count["OK"]), ("N/A", "Could not be checked", count["N/A"])])


def _hard_parts(hard, kept, links, second):
    every = [r for d, rows in hard.items() if kept[d] != "N/A" for r in rows]
    parts = ([Heading("Configuration hardening")] if second else []) + [_hard_share(kept, any(map(accepted.is_accepted, every)))]
    rows, any_known = [], any(map(accepted.is_accepted, every))
    for d in sorted(hard, key=lambda d: (ORDER[kept[d]], -sum(r.status == "FAIL" for r in hard[d]), -sum(r.status == "WARN" for r in hard[d]), d.lower())):
        got = hard[d]
        if kept[d] == "N/A":
            rows.append(Row([Text(d, url=links.get(d, ""), bold=True), Text("Not checked", sub=got[0].message), "", "", ""] + ([""] if any_known else [])))
            continue
        n, known = {s: sum(r.status == s for r in got) for s in ORDER}, sum(map(accepted.is_accepted, got))
        rows.append(Row([Text(d, url=links.get(d, ""), bold=True), Meter(_parts(got), f"{n['OK']} of {len(got)} kept"), str(n["FAIL"] + n["ERROR"]), str(n["WARN"]), str(n["N/A"] - known)] + ([str(known)] if any_known else [])))
    parts += [Heading("Devices"), Table([("Device", 20), ("Rules", 44), ("Serious", 11), ("Moderate", 12), ("Could not be told", 13)] + ([("Accepted", 10)] if any_known else []), rows)]
    broken = {}
    for r in every:
        if r.status in BAD:
            broken.setdefault((r.status, _rule(r)), []).append(r.device)
    rows = [Row([_chip(s, "hard"), rule, str(len(on)), ", ".join(on)])
            for (s, rule), on in sorted(broken.items(), key=lambda kv: (ORDER[kv[0][0]], -len(kv[1]), kv[0][1].lower()))]
    return parts + ([Heading("What to fix", "Each rule once. What was found on each device is under By device."),
                     Table([("Status", 9), ("Rule", 45), ("Devices", 8), ("On", 38)], rows)] if rows else []) + _accepted_table(every)


def _device_scan(vuln, advs, hard):
    """(note, parts) of one device's section."""
    version = next((r for r in vuln if r.check == SOFTWARE), None)
    used = next((r for r in vuln if r.check == KEV and r.status == "FAIL"), None)
    note = ". ".join(r.message.rstrip(".") for r in (version, used) if r and r.message)
    note = re.sub(r"(\d+) (FAIL|WARN)\b", lambda m: f"{m[1]} {WORDS['vuln'][m[2]].lower()}", note)
    parts, bundles, rows = [], [], []
    for a in _bundled(advs):
        if isinstance(a, tuple):
            build, same = a
            hot = [x["id"] for x in same if x["hot"]]
            rows.append(Row([_chip(same[0]["status"], "vuln"), _score(same[0]), Text(f"{len(same):,} CVEs", bold=True, sub=f"{', '.join(hot)} known to be exploited" if hot else ""), build]))
            bundles.append(Para(f"Fixed in {build}: {', '.join(x['id'] for x in same)}.", muted=True))
        else:
            rows.append(Row([_chip(a["status"], "vuln") if a["status"] != "OK" else Chip("OK", "Lower"), _score(a), Text(a["id"], url=a["url"], sub=a["title"]), a["fixed"] or "No fix listed"]))
    if rows:
        parts.append(Table([("Status", 9), ("CVSS", 10), ("Advisory", 59), ("Fixed in", 22)], rows))
    parts += bundles
    parts += [Para(f"{r.check}: {r.message}", muted=True) for r in vuln if r is not version and r.check != KEV and not ADVISORY.match(r.check) and r.message]
    flagged = sorted((r for r in hard if r.status in BAD), key=lambda r: (ORDER[r.status], _rule(r).lower()))
    if flagged:
        parts.append(Table([("Status", 9), ("Rule", 38), ("Found", 53)], [Row([_chip(r.status, "hard"), _rule(r), r.message]) for r in flagged]))
    known = [r for r in hard if accepted.is_accepted(r)]
    if known:
        parts.append(Table([("Accepted", 47), ("Why", 53)], [Row([_rule(r), r.message]) for r in known]))
    untold = [r for r in hard if r.status == "N/A" and r not in known]
    if untold:
        parts.append(Table([("Could not be told", 47), ("Why", 53)], [Row([_rule(r), r.message]) for r in untold]))
    good = [_rule(r) for r in hard if r.status == "OK"]
    if good:
        parts.append(Para(f"Checked and fine: {'; '.join(good)}.", muted=True))
    return note, parts


# ---------------------------------------------------------------- the files
def report(results, when=None, scope="", title=None, kind=None):
    """The report of these rows (core/reportdoc.Report)."""
    when = when or datetime.now().strftime("%Y-%m-%d %H:%M")
    title = brand.titled(title or db.get_setting("report_title").strip() or "Toner Health Report")
    if brand.name():
        results = [r if brand.said(r.message) == r.message else _reworded(r) for r in results]
    return branded((_scan if kind == SCAN else _health)(results, title, whose()[0], when, scope))


def _reworded(r):
    r = copy.copy(r)
    r.message = brand.said(r.message)
    return r


def branded(rep):
    """The report with the company's name and logo of Settings > Reports, when there are any."""
    rep.maker, rep.logo = brand.name(), brand.logo()
    return rep


def to_html(results, when=None, scope="", title=None, kind=None):
    return reportdoc.html(report(results, when=when, scope=scope, title=title, kind=kind))


def save_html(results, path, scope="", when=None, title=None, kind=None):
    with open(path, "w", encoding="utf-8") as f:
        f.write(to_html(results, when=when, scope=scope, title=title, kind=kind))


def save_pdf(results, path, scope="", when=None, title=None, kind=None):
    """The report as a PDF, with the wait cursor while it is made (a long one takes a while)."""
    from PySide6.QtCore import Qt, QThread
    from PySide6.QtGui import QCursor
    from PySide6.QtWidgets import QApplication
    from core import reportpdf
    gui = QApplication.instance() is not None and QThread.currentThread() == QApplication.instance().thread()   # (Send now makes it on a worker thread)
    if gui:
        QApplication.setOverrideCursor(QCursor(Qt.CursorShape.WaitCursor))
    try:
        reportpdf.save(report(results, when=when, scope=scope, title=title, kind=kind), path)
    finally:
        if gui:
            QApplication.restoreOverrideCursor()
