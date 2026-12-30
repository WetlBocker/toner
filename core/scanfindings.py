"""A scan's rows by what was found instead of by device, for the Scanning page: each advisory, or each hardening rule, once, with the
devices it is on. 150 devices with 35 rows each are a few dozen findings.

Nothing a scan says is left out because it is no advisory: what could not be looked up or read is a finding of its own, so a device
Toner knows nothing about is never mistaken for a clean one."""
import re
from dataclasses import dataclass, field

from core import accepted, advisories, hardening
from core.alerts import base as device_of
from drivers.base import ERROR, NA, OK, SEVERITY, is_problem

VULN, HARD = "vuln", "hard"                    # the Scanning page's two tabs
FIXED_BUILD = re.compile(r"(?:^| )Fixed in build (\S+?)[.,](?:\s|$)")
UNCHECKED, UNSETTLED, CLEAN = "Could not be checked", "May be affected", "No known vulnerabilities"
RULE = hardening.PREFIX.rstrip(": ")           # the row of a device whose rules could not be read at all


def is_advisory(r):
    """A row that is an advisory of its own: with a CVSS score, or the words for one that has none, in its value."""
    return r.check not in advisories.FIXED_ROWS and (advisories.cvss_of(r.value) is not None or advisories.is_unscored(r.value))


def count(n, what):
    return f"{n} {what}{'' if n == 1 else 's'}"


@dataclass
class Finding:
    key: str
    title: str
    rows: list = field(default_factory=list)   # what is listed under it: the rows of the devices it is on
    message: str = ""
    of: int = 0                                # how many devices were checked for it (0: that says nothing here)
    build: bool = False                        # the CVEs one Windows build fixes: a device's are listed under the device
    kept: list = field(default_factory=list)   # the rules no device breaks, folded into one line: [(rule, how many devices)]
    last: int = 0                              # among those that are no problem: the higher, the further down

    @property
    def worst(self):
        return max(self.rows, key=lambda r: (SEVERITY.get(r.status, 0), r.status != NA), default=None)

    @property
    def status(self):
        return OK if self.kept else self.worst.status

    @property
    def value(self):
        """What the rows under it have in common: an advisory's score. (The CVEs of a build, and devices accepted beside others, have none.)"""
        return self.worst.value if self.rows and not self.build and self.key.startswith("=") else ""

    @property
    def devices(self):
        """The devices it is on. Those where it is accepted or could not be told are listed under it, but count only when there are no others."""
        bad = {device_of(r.device) for r in self.rows if is_problem(r.status)}
        return bad or {device_of(r.device) for r in self.rows}


def _in_order(found):
    return sorted(found, key=lambda f: (-SEVERITY.get(f.status, 0), f.last, f.title != advisories.KEV, -len(f.devices), f.title.lower()))


def _group(out, key, title, r, **more):
    f = out.get(key)
    if f is None:
        f = out[key] = Finding(key, title, **more)
    f.rows.append(r)


def vulnerabilities(rows, vendors):
    """The findings among the version lookups' rows. vendors: {device: vendor}, for Windows: its CVEs are a line per build that fixes them."""
    out, builds = {}, {}
    for r in rows:
        if r.check == advisories.SOFTWARE:
            if r.status == NA:
                _group(out, f"?{r.message}", UNCHECKED, r, message=r.message, last=1)
            elif r.status == ERROR:                              # (WARN and FAIL only repeat the worst advisory, which has a line)
                _group(out, "?error", UNCHECKED, r, message="The lookup failed; open the row to see why")
        elif r.check == advisories.ADVISORIES and r.status == OK:
            _group(out, "clean", CLEAN, r, message=r.message, last=9)
        elif r.check == advisories.UNSETTLED:
            _group(out, "?unsettled", UNSETTLED, r, message="CVEs whose published data does not settle whether the version is affected", last=2)
        elif r.check == advisories.KEV and not is_problem(r.status):
            pass
        elif r.check in advisories.FIXED_ROWS:
            _group(out, r.check, r.check, r, message="Runs a version with an advisory that CISA lists as exploited" if r.check == advisories.KEV else r.message)
        elif is_advisory(r) and vendors.get(device_of(r.device)) == "windows":
            m = FIXED_BUILD.search(r.message)
            builds.setdefault(m.group(1) if m else "", []).append(r)
        else:
            _group(out, f"={r.check}", r.check, r, message=r.message, last=3)
    for build, cves in builds.items():
        n = len({r.check for r in cves})
        if n == 1:
            for r in cves:
                _group(out, f"={r.check}", r.check, r, message=r.message, last=3)
        else:
            out[f"build {build}"] = Finding(f"build {build}", f"{n} CVEs, " + (f"fixed in build {build}" if build else "no fix stated"), cves,
                                            "Windows CVEs that this build fixes" if build else "Windows CVEs without a build that fixes them", build=True, last=3)
    return _in_order(out.values())


def rules(rows, checked=None):
    """The findings among the hardening rows: a line per rule that is broken, accepted or could not be told somewhere, then one for the
    rules every device keeps. checked: the rows to count "of 62 devices" in, when `rows` leaves some out."""
    out, kept, asked, why = {}, {}, {}, {r.name: r.why for r in hardening.rules()}
    for r in rows if checked is None else checked:
        if r.status != NA or accepted.is_accepted(r):
            asked.setdefault(r.check, set()).add(device_of(r.device))
    for r in rows:
        name = r.check[len(hardening.PREFIX):]
        if r.check == RULE:
            _group(out, f"?{r.message}", UNCHECKED, r, message=r.message, last=1)
        elif r.status == OK:
            kept.setdefault(r.check, set()).add(device_of(r.device))
        else:
            _group(out, f"={r.check}", name, r, message=why.get(name, ""), of=len(asked.get(r.check, ())), last=2)
    whole = sorted((check[len(hardening.PREFIX):], len(on)) for check, on in kept.items() if f"={check}" not in out)
    found = _in_order(out.values())
    if whole:
        found.append(Finding("kept", f"{count(len(whole), 'rule')} kept", message="No device it was checked on breaks it" if len(whole) == 1 else
                             "No device they were checked on breaks them", kept=whole, last=9))
    return found
