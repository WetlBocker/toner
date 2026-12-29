"""The reports of a network of more than LARGE devices. Page one is for someone who reads nothing else: the answer, the main problems in
plain words, how each location does. The pages after it are for the people who fix things, by problem and by software version, so their
number follows the number of problems and not the number of devices. Each device's own results are in the HTML only (reportdoc.Web)."""
from core import db, display
from core.reportdoc import Chip, Heading, Meter, Para, Row, Section, Table, Text, Web

LARGE = 40                           # more devices than this: the reports are laid out as here
TOP, PLACES = 6, 8                   # rows of page one's two tables
EACH = 25                            # devices written out under one problem; the others are named together
MOST = 15                            # devices named as the ones with the most to do
NAMES = 120                          # names in one row of a table (a row is never split over pages)

# a check as someone who does not run networks would say it: (the problem, why it matters)
PLAIN = {
    "connection": ("Devices that did not answer", "Nothing is known about their condition until they do."),
    "reachability": ("Devices that do not respond or report late", "They may be off or cut off from the network."),
    "cpu": ("Processors under heavy load", "Work on them slows down."),
    "memory": ("Memory running short", "Programs slow down or stop."),
    "disks": ("Disks filling up", "A full disk stops programs and updates."),
    "disk": ("Disks filling up", "A full disk stops programs and updates."),
    "storage": ("Storage filling up", "Full storage stops programs and backups."),
    "datastores": ("Storage filling up", "Full storage stops the virtual machines on it."),
    "flash": ("Little room left for updates", "New software may not fit on the device."),
    "disk health": ("Disks showing faults", "A failing disk can lose data."),
    "uptime": ("Recent restarts", "An unplanned restart can point to a fault or a power problem."),
    "interfaces": ("Network ports down", "What is connected to them may be cut off."),
    "interface errors": ("Network ports with errors", "Often a bad cable or port; connections slow down or drop."),
    "bandwidth": ("Network links near their limit", "Traffic slows down at busy times."),
    "wan usage": ("Internet links near their limit", "Traffic slows down at busy times."),
    "wan links": ("Internet links with a problem", "A site may be offline or on its backup link."),
    "uplinks": ("Internet links with a problem", "A site may be offline or on its backup link."),
    "bgp": ("Routing connections down", "Sites or the internet may be reached by a backup path, or not at all."),
    "ospf": ("Routing connections down", "Parts of the network may be reached by a backup path, or not at all."),
    "eigrp": ("Routing connections down", "Parts of the network may be reached by a backup path, or not at all."),
    "vpn": ("Site-to-site tunnels down", "The sites at their ends may be cut off."),
    "vpn tunnels": ("Site-to-site tunnels down", "The sites at their ends may be cut off."),
    "ipsec tunnels": ("Site-to-site tunnels down", "The sites at their ends may be cut off."),
    "ha": ("Backup units not ready", "If the active unit fails, nothing takes over."),
    "ha sync": ("Backup units not ready", "If the active unit fails, the other may not take over cleanly."),
    "failover": ("Backup units not ready", "If the active unit fails, nothing takes over."),
    "power supplies": ("Power supplies failed", "One more failure can switch the device off."),
    "fans": ("Fans failed", "The device can overheat."),
    "temperature": ("Devices running hot", "Heat shortens their life and can switch them off."),
    "environment": ("Hardware faults: fans, power or heat", "One more failure can switch the device off."),
    "ntp": ("Clocks not synchronized", "Logs and sign-ins depend on the right time."),
    "clock": ("Clocks that are wrong", "Logs and sign-ins depend on the right time."),
    "patches": ("Updates overdue", "Known security holes stay open."),
    "pending reboot": ("Restarts waiting", "Installed updates do not work until the restart."),
    "certificate": ("Certificates running out", "When one expires, people see warnings or cannot connect."),
    "certificates": ("Certificates running out", "When one expires, people see warnings or cannot connect."),
    "licenses": ("Licenses or subscriptions running out", "Protection or support can stop."),
    "licensing": ("Licenses or subscriptions running out", "Protection or support can stop."),
    "firmware": ("Software out of date", "Fixes and security updates are missing."),
    "antivirus": ("Antivirus not fully working", "The computer is not fully protected."),
    "firewall": ("Windows firewall off", "The computer is open to others on its network."),
    "bitlocker": ("Disks not encrypted", "Data can be read if the computer is lost or stolen."),
    "services": ("Services not running", "What depends on them does not work."),
    "events": ("Errors in the Windows logs", "Something on the computer keeps going wrong."),
    "tasks": ("Scheduled jobs failing", "Work that should happen by itself does not."),
    "logons": ("Many failed sign-ins", "A forgotten password, or someone guessing."),
    "backup": ("Computer backups overdue", "Recent data could not be restored."),
    "backups": ("Backups failing", "Recent data could not be restored."),
    "config backup": ("Settings not backed up", "A replacement device would take longer to set up."),
    "ad replication": ("Domain controllers out of step", "Accounts and passwords may differ between them."),
    "unsaved config": ("Changes not saved", "They are lost at the next restart."),
    "stack": ("Switch stacks with a missing member", "Its ports are down, or the stack has no spare."),
}
_SNMP = ("Devices that can be read or changed with a well-known password", "Anyone on the network can try it.")
_TELNET = ("Device sign-ins sent unencrypted", "Someone on the network can read the password.")
_OPEN = ("A firewall rule that lets everything through", "The firewall does not protect what is behind it.")
# the serious hardening rules (core/hardening*.py: the FAIL ones) said the same way
RULE = {
    "Telnet allowed on VTY lines": _TELNET, "Telnet on": _TELNET, "Telnet or HTTP admin access": _TELNET, "Telnet or HTTP management on": _TELNET,
    "Telnet, FTP or HTTP service on": _TELNET,
    "HTTP server on": ("Device web pages without encryption", "Someone on the network can read the password."),
    "HTTP management on": ("Device web pages without encryption", "Someone on the network can read the password."),
    "eAPI over plain HTTP": ("Device web pages without encryption", "Someone on the network can read the password."),
    "Web UI open to any address": ("Device web pages open to every address", "Anyone who can reach the device can try to sign in."),
    "SNMP community public, private or read-write": _SNMP, "SNMP community public or private": _SNMP, "SNMP community public or private, or read-write": _SNMP,
    "SNMP community public, or write access": _SNMP,
    "enable password instead of enable secret": ("Administrator passwords stored in a weak form", "Whoever sees the configuration can work the password out."),
    "VTY lines without login, or no aaa new-model": ("Weak or missing sign-in for administrators", "Someone may get in without an account of their own."),
    "User without a password": ("Accounts without a password", "Anyone who can reach the device can sign in."),
    "Access list permitting ip any any": _OPEN, "Rule allowing everything": _OPEN,
    "Policy accepting everything from a WAN interface": ("A firewall rule that lets the internet in", "The firewall does not protect what is behind it."),
    "Policy permitting everything from untrust": ("A firewall rule that lets the internet in", "The firewall does not protect what is behind it."),
    "Untrust zone allows all services in": ("Firewall management open to the internet", "Anyone on the internet can try to sign in."),
    "Admin access on a WAN interface": ("Firewall management open to the internet", "Anyone on the internet can try to sign in."),
    "SMBv1 on": ("An outdated file-sharing protocol is on", "Ransomware has spread through it."),
    "LAN Manager level below 5": ("Old, weak sign-in methods are allowed", "Captured sign-ins are easier to crack."),
    "WDigest stores credentials": ("Windows keeps passwords readable in memory", "Someone who gets into the computer can take them."),
    "Windows Firewall off": ("Windows firewall off", "The computer is open to others on its network."),
    "UAC off": ("Programs get administrator rights without asking", "Harmful software can take over the computer."),
    "Guest account enabled": ("The Windows guest account is on", "Someone may sign in without an account of their own."),
    "Reversible password encryption on": ("Passwords stored in a readable form", "Someone who gets the list can read them."),
    "Defender real-time protection off": ("Antivirus not watching", "Harmful software is not stopped when it starts."),
}
WORDS = {"health": {"ERROR": "No result", "FAIL": "Failing", "WARN": "Warning", "OK": "OK", "N/A": "Nothing to check"},
         "vuln": {"ERROR": "Scan failed", "FAIL": "Critical", "WARN": "High", "OK": "OK", "N/A": "Not checked"},
         "hard": {"ERROR": "Scan failed", "FAIL": "Serious", "WARN": "Moderate", "OK": "OK", "N/A": "Not checked"}}


def places(devices):
    """How this network divides, as (heading, {device: place}): by organization in Global, else by location, else by top folder, else by
    vendor. A division counts when it makes two places or more and at least half of the devices have one."""
    known = {db.label_org(d["key"]): d for d in db.list_devices()}
    of = {d: known.get(d) or known.get(d.split(" / ")[0]) or {} for d in devices}
    folders = {}

    def folder(dev):
        org = dev.get("org")
        if org not in folders:
            with db.within(org):
                folders[org] = db.folder_paths()
        return (folders[org].get(dev.get("folder_id")) or "").split("/")[0]
    ways = [("Location", lambda x: (x.get("location") or "").strip()), ("Folder", lambda x: folder(x) if x.get("folder_id") else "")]
    if db.several():
        ways.insert(0, ("Organization", lambda x: db.org_name(x["org"]) if x.get("org") else ""))
    for name, way in ways:
        got = {d: way(x) for d, x in of.items()}
        if len({p for p in got.values() if p}) > 1 and sum(map(bool, got.values())) * 2 >= len(got):
            return name, {d: p or f"No {name.lower()}" for d, p in got.items()}
    return "Vendor", {d: display.vendor_name(x["vendor"]) if x.get("vendor") else "Other" for d, x in of.items()}


def plain(check):
    return PLAIN.get(check) or PLAIN.get(check.split(" (")[0]) or (display.check_name(check), "")


def _names(devices):
    return ", ".join(sorted(devices, key=str.lower))


def _named(devices):
    """These devices' names in lots of NAMES, so no row is longer than a page."""
    all_ = sorted(devices, key=str.lower)
    return [", ".join(all_[i:i + NAMES]) for i in range(0, len(all_), NAMES)]


def _except(devices, asked):
    """Which devices, as (words, names): when most of those asked have it, the ones that do not are named."""
    rest = asked - set(devices)
    if not rest:
        return "All of them" if len(asked) > 1 else "", "" if len(asked) > 1 else _names(devices)
    return ("All except", _names(rest)) if len(rest) * 2 < len(asked) else ("", None)


def _on(rows):
    return list(dict.fromkeys(r.device for r in rows))


def main_problems(heading, first, rows, total):
    """Page one's list. rows: [(problem, why, chip, devices, of how many)], in order; those after TOP are counted in a line."""
    out = [Heading(heading), Table([(first, 66), ("Level", 16), ("Devices", 18)],
                                   [Row([Text(what, sub=why, bold=True), chip, f"{n:,} of {of or total:,}"]) for what, why, chip, n, of in rows[:TOP]])]
    rest = len(rows) - TOP
    return out + ([Para(f"{rest} more {'is' if rest == 1 else 'are'} in the details that follow.", muted=True)] if rest > 0 else [])


def by_place(title, place, state, bad=("ERROR", "FAIL", "WARN"), column="Need attention"):
    """Page one's second table: each place's devices by condition, the place with the most to do first."""
    at = {}
    for d, p in place.items():
        if d in state:
            at.setdefault(p, []).append(state[d])
    if len(at) < 2:
        return []
    n = lambda had: sum(s in bad for s in had)
    order = sorted(at.items(), key=lambda kv: (-n(kv[1]), -len(kv[1]), kv[0].lower()))
    if len(order) > PLACES + 1:
        rest = order[PLACES:]
        order = order[:PLACES] + [(f"{len(rest)} others", [s for _p, had in rest for s in had])]
    rows = [Row([Text(p, bold=True), f"{len(had):,}", Meter([(s, had.count(s)) for s in ("ERROR", "FAIL", "WARN", "OK", "N/A")], ""), f"{n(had):,}" if n(had) else "None"]) for p, had in order]
    return [Heading(f"By {title.lower()}"), Table([(title, 36), ("Devices", 12), ("Condition", 34), (column, 18)], rows)]


def folded(place, sections):
    """Every device's section under its place, for the web page only. sections: [Section], in order."""
    at = {}
    for s in sections:
        at.setdefault(place.get(s.name, "Other"), []).append(s)
    return Web([Heading("Every device", "Open a location, then a device, for all of its results.")]
               + [Section(p, "place-" + "".join(c if c.isalnum() else "-" for c in p), note=f"{len(had):,} device{'' if len(had) == 1 else 's'}", parts=had, open=False)
                  for p, had in sorted(at.items(), key=lambda kv: kv[0].lower())])


# ---------------------------------------------------------------- health
def health(devices, state, sections, share, many):
    """The parts of a health report. devices: {device: (newest results, went wrong and fine now, {check: (times wrong, runs)})}."""
    from core.reports import BAD, ORDER, _anchor, _finding
    title, place = places(devices)
    words = WORDS["health"]
    wrong, over = {}, {}
    for d, (now, was, _count) in devices.items():
        for r in now:
            if r.status in BAD:
                wrong.setdefault(r.check, []).append(r)
        for r in was:
            over.setdefault(r.check, []).append(r)
    worst = lambda rows: min((r.status for r in rows), key=ORDER.get)
    order = sorted(wrong, key=lambda c: (ORDER[worst(wrong[c])], -len(_on(wrong[c])), c))
    parts = [share]
    if order:
        parts += main_problems("Main problems", "Problem", [(*plain(c), Chip(worst(wrong[c]), words[worst(wrong[c])]), len(_on(wrong[c])), 0) for c in order], len(devices))
    parts += by_place(title, place, state)
    runs = [("Runs wrong", 10)] if many else []
    rows = []
    for c in order:
        had = sorted(wrong[c], key=lambda r: (ORDER[r.status], -devices[r.device][2][c][0], r.device.lower()))
        shown = had if len(had) <= EACH + 2 else had[:EACH]
        for i, r in enumerate(shown):
            bad, of = devices[r.device][2][c]
            rows.append(Row([Text(display.check_name(c), bold=True), Chip(r.status, words[r.status]), Text(r.device, url=f"#{_anchor(r.device)}"), place[r.device], _finding(r)]
                            + ([f"{bad} of {of}"] if many else []), more=i > 0))
        left = [r.device for r in had[len(shown):]]
        for names in _named(left):
            rows.append(Row([Text(display.check_name(c), bold=True), "", f"{len(left):,} more", "", Text("", sub=names)] + ([""] if many else []), more=True))
    if rows:
        parts += [Heading("Details: what needs attention", "By problem, the most serious first, with every device that has it.", page=True),
                  Table([("Check", 16), ("Level", 12), ("Device", 17), (title, 18), ("Finding", 33), *runs], rows)]
    if over:
        rows = []
        for c, had in sorted(over.items(), key=lambda kv: (-len(_on(kv[1])), kv[0])):
            often = sorted(had, key=lambda r: (-devices[r.device][2][c][0], r.device.lower()))[:3]
            rows.append(Row([Text(display.check_name(c), bold=True), f"{len(_on(had)):,}", ", ".join("{} ({} of {} runs)".format(r.device, *devices[r.device][2][c]) for r in often)]))
        parts += [Heading("Went wrong, fine now", "Problems in this period that the newest run no longer found."), Table([("Check", 22), ("Devices", 12), ("Most often", 66)], rows)]
    parts += covered(title, place, "Devices checked", "Every device in this report. One that is not named above has no open problem.")
    return parts + ([folded(place, sections)] if sections else [])


def covered(title, place, heading, note):
    at = {}
    for d, p in place.items():
        at.setdefault(p, []).append(d)
    return [Heading(heading, note), Table([(title, 22), ("Devices", 78)], [Row([Text(p, bold=True), Text("", sub=names)], more=i > 0) for p, had in sorted(at.items(), key=lambda kv: kv[0].lower())
                                                                          for i, names in enumerate(_named(had))])]


# ---------------------------------------------------------------- vulnerabilities
def software(rows):
    """(name, version) of a device's software from its version row: 'IOS XE 17.09.04a'."""
    import re
    from core.reports import SOFTWARE
    r = next((r for r in rows if r.check == SOFTWARE), None)
    if r is None:
        return "Unknown"
    if r.status in ("N/A", "ERROR"):
        return display.value(r.value) if r.value else "Unknown"
    return re.split(r", (?:read \d|from the configuration|\d+ advisor)", r.message or "")[0].rstrip(".") or display.value(r.value) or "Unknown"


def vulnerable(vuln, advs, state, hot, share, advisories):
    """The parts of the vulnerability report, page one and the rest. `advisories` is reports' own table of them, given what to say of the devices."""
    from core.reports import ORDER, SOFTWARE
    title, place = places(vuln)
    words, groups = WORDS["vuln"], {}
    for d, rows in vuln.items():
        why = next((r.message for r in rows if r.check == SOFTWARE), "") if state[d] in ("N/A", "ERROR") else ""
        groups.setdefault((software(rows), state[d], why), []).append(d)
    order = sorted(groups, key=lambda g: (ORDER[g[1]], not any(hot[d] for d in groups[g]), -len(groups[g]), g[0].lower()))
    why = lambda g: ("Attackers are known to use a flaw in this version." if any(hot[d] for d in groups[g]) else "This version has a critical flaw." if g[1] == "FAIL" else "This version has a serious flaw.")
    update = [g for g in order if g[1] in ("FAIL", "WARN")]
    parts = [share]
    if update:
        parts += main_problems("What to update first", "Software", [(g[0], why(g), Chip(g[1], words[g[1]]), len(groups[g]), 0) for g in update], len(vuln))
    first = parts + by_place(title, place, state, ("FAIL", "WARN"), "To update")
    runs = {d: g[0] for g, had in groups.items() for d in had}
    table = advisories(lambda on: ", ".join(sorted({runs[d] for d in on}, key=str.lower)))
    if table:
        table[0].page, table[0].text = True, "Details: known vulnerabilities"
    rows = []
    for g in order:
        had = groups[g]
        ids = {a["id"] for d in had for a in advs[d]}
        scores = [a["cvss"] for d in had for a in advs[d] if a["cvss"] is not None]
        for i, names in enumerate(_named(had)):
            rows.append(Row([Text(g[0], sub=g[2], bold=True), *(("", "", "") if i else (Chip(g[1], words[g[1]]), f"{len(ids):,}" if ids else "None" if g[1] == "OK" else "", f"{max(scores):g}" if scores else "")),
                             Text(f"{len(had):,} device{'' if len(had) == 1 else 's'}" if not i else "", sub=names)], more=i > 0))
    return first, table + [Heading("Devices by software version", page=not table), Table([("Software", 22), ("Level", 13), ("Advisories", 11), ("Worst CVSS", 8), ("Devices", 46)], rows)], place


# ---------------------------------------------------------------- hardening
def hardened(hard, kept, share, second):
    """The parts of the hardening report: (page one, the rest, {device: place})."""
    from core.reports import BAD, ORDER, _accepted_table, _anchor, _rule
    title, place = places(hard)
    words = WORDS["hard"]
    every = [r for d, rows in hard.items() if kept[d] != "N/A" for r in rows]
    asked, broken = {}, {}
    for r in every:
        asked.setdefault(_rule(r), set()).add(r.device)
        if r.status in BAD:
            broken.setdefault((r.status, _rule(r)), []).append(r.device)
    order = sorted(broken, key=lambda k: (ORDER[k[0]], -len(broken[k]), k[1].lower()))
    first = ([Heading("Configuration hardening", page=True)] if second else []) + [share]
    if order:
        same = {}                                                # rules that say the same thing of different makes are one line here
        for k in order:
            had = same.setdefault((k[0], *RULE.get(k[1], (k[1], ""))), (set(), set()))
            had[0].update(broken[k])
            had[1].update(asked[k[1]])
        first += main_problems("Main problems", "Problem", [(what, why, Chip(level, words[level]), len(on), len(of)) for (level, what, why), (on, of) in
                                                            sorted(same.items(), key=lambda kv: (ORDER[kv[0][0]], -len(kv[1][0])))], len(hard))
    first += by_place(title, place, kept, ("ERROR", "FAIL"), "Serious problem")
    rest = []
    if order:
        rows = []
        for k in order:
            said, names = _except(broken[k], asked[k[1]])
            lots = _named(broken[k]) if names is None else [names]
            for i, lot in enumerate(lots):
                rows.append(Row([Text(k[1], sub=RULE.get(k[1], ("", ""))[0], bold=True), *(("", "") if i else (Chip(k[0], words[k[0]]), f"{len(broken[k]):,} of {len(asked[k[1]]):,}")),
                                 Text(said, sub=lot)], more=i > 0))
        rest += [Heading("Details: what to fix", "Each rule once, with the devices that break it, out of those it applies to.", page=True),
                 Table([("Rule", 35), ("Level", 13), ("Devices", 13), ("Which", 39)], rows)]
        n = {d: [sum(r.status in s for r in rows) for s in (("FAIL", "ERROR"), ("WARN",), ("OK",))] for d, rows in hard.items() if kept[d] in BAD}
        most = sorted(n, key=lambda d: (-n[d][0], -n[d][1], d.lower()))
        rest += [Heading("Where most is to be done", f"The {MOST} devices with the most serious findings, of {len(most):,} that break a rule." if len(most) > MOST else ""),
                 Table([("Device", 20), (title, 24), ("Rules", 32), ("Serious", 11), ("Moderate", 13)],
                       [Row([Text(d, url=f"#{_anchor(d)}", bold=True), place[d], Meter([(s, sum(r.status == s for r in hard[d])) for s in ORDER], f"{n[d][2]} of {len(hard[d])} kept"), str(n[d][0]), str(n[d][1])])
                        for d in most[:MOST]])]
    rest += _accepted_table(every)
    missed = {}
    for d in hard:
        if kept[d] == "N/A":
            missed.setdefault(hard[d][0].message, []).append(d)
    if missed:
        rest += [Heading("Not checked"), Table([("Why", 40), ("Devices", 60)], [Row([why, Text(f"{len(had):,} device{'' if len(had) == 1 else 's'}" if not i else "", sub=names)], more=i > 0)
                                                                              for why, had in sorted(missed.items(), key=lambda kv: -len(kv[1])) for i, names in enumerate(_named(had))])]
    return first, rest, place
