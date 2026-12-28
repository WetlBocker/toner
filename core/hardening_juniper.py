"""Junos hardening rules over `show configuration | no-more`, a brace hierarchy. The parse flattens it to the path of every
active statement, with applied groups merged in (`show configuration` does not merge them). Rules get that list."""
import re

from core.hardening_paloalto import OUTSIDE
from drivers.base import FAIL, WARN

BUILT_IN = ("super-user", "superuser", "operator", "read-only")
WORDS = re.compile(r'"[^"]*"|[^\s\[\]]+')


def parse(text):
    """[path tuple, ...]: every statement and block as its words from the root, `inactive:` ones and their children left out,
    and each group named by apply-groups copied under the place that applies it. Group names with wildcards are not matched."""
    if not re.search(r"(?m)^\s*(version\s+\S+;|system\s*\{|interfaces\s*\{)", text):
        raise ValueError("not a Junos configuration")
    paths, stack = [], []
    for raw in text.splitlines():
        l = raw.strip()
        if not l or l.startswith(("#", "/*", "*")):
            continue
        if l == "}":
            stack and stack.pop()
            continue
        if l == "password <masked>":      # older stored backups: the masker ate the block's `{`
            l = "password {"
        opens = l.endswith("{")
        l = l.rstrip("{;").strip()
        inactive = l.startswith("inactive:")
        words = tuple(w.strip('"') for w in WORDS.findall(l.removeprefix("inactive:")))
        base, live = stack[-1] if stack else ((), True)
        path, live = base + words, live and not inactive
        if live and words:
            paths.append(path)
        if opens:
            stack.append((path, live))
    groups = {}
    for p in paths:
        if p[0] == "groups" and len(p) > 2:
            groups.setdefault(p[1], []).append(p[2:])
    doc = [p for p in paths if p[0] != "groups" and "apply-groups" not in p]
    for p in paths:
        if "apply-groups" in p and p[0] != "groups":
            i = p.index("apply-groups")
            doc += [p[:i] + rel for name in p[i + 1:] for rel in groups.get(name, [])]
    return doc


def _has(doc, *pre):
    return any(p[:len(pre)] == pre for p in doc)


def _kids(doc, *pre):
    """The words that follow `pre`, in order, once each."""
    return list(dict.fromkeys(p[len(pre)] for p in doc if p[:len(pre)] == pre and len(p) > len(pre)))


def _n(items, one, many):
    return f"{len(items)} {one if len(items) == 1 else many}"


def _delete(found):
    return "; ".join(f"{f}: delete system services {f}" for f in found) or None


# ---------------------------------------------------------------- test(doc, platform, masked) -> None | reason | ("na", reason)
def telnet_http(doc, plat, masked):
    return _delete([f for f, path in (("telnet", ("telnet",)), ("web-management http", ("web-management", "http")))
                    if _has(doc, "system", "services", *path)])


def services(doc, plat, masked):
    return _delete([s for s in ("ftp", "finger", "rlogin", "rsh", "xnm-clear-text") if _has(doc, "system", "services", s)])


def ssh_root(doc, plat, masked):
    return None if _has(doc, "system", "services", "ssh", "root-login", "deny") else "root-login deny is not set: set system services ssh root-login deny"


def lockout(doc, plat, masked):
    return None if _has(doc, "system", "login", "retry-options", "lockout-period") else "retry-options lockout-period is not set: set system login retry-options lockout-period 15"


def idle_timeout(doc, plat, masked):
    # the built-in classes have no timeout and cannot be edited, so a user on one is the finding
    vals = {c: (_kids(doc, "system", "login", "class", c, "idle-timeout") or [None])[0] for c in _kids(doc, "system", "login", "class")}
    bad = [(c, v) for c, v in vals.items() if v is None or (v.isdigit() and int(v) > 10)]
    out = [f"class {c}: idle-timeout {v or 'not set'}: set system login class {c} idle-timeout 10" for c, v in bad]
    for u in _kids(doc, "system", "login", "user"):
        c = (_kids(doc, "system", "login", "user", u, "class") or [None])[0]
        if c in BUILT_IN:
            out.append(f"user {u}: built-in class {c} has no idle-timeout: use a login class with idle-timeout 10")
    return "; ".join(out) or None


def password_length(doc, plat, masked):
    n = (_kids(doc, "system", "login", "password", "minimum-length") or ["6"])[0]
    return f"minimum-length {n}: set system login password minimum-length 15" if n.isdigit() and int(n) < 15 else None


def banner(doc, plat, masked):
    return None if _has(doc, "system", "login", "message") else "no login message: set system login message"


def snmp_community(doc, plat, masked):
    bad = []
    for n in _kids(doc, "snmp", "community"):
        problems = (["name is public or private"] if n.lower() in ("public", "private") else []) \
            + (["authorization read-write"] if _has(doc, "snmp", "community", n, "authorization", "read-write") else [])
        if problems:
            from core.hardening import community_name          # core.hardening imports this module, so not at the top
            bad.append(f"community {community_name(n)}: {' and '.join(problems)}: rename it and set authorization read-only under snmp community")
    if not bad and any("<masked>" in n for n in _kids(doc, "snmp", "community")):
        from core.hardening import MASKED          # core.hardening imports this module, so not at the top
        return ("na", f"whether it is public or private cannot be told, {MASKED}")
    return "; ".join(bad) or None


def snmp_clients(doc, plat, masked):
    from core.hardening import community_name
    every = _kids(doc, "snmp", "community")
    bad = [n for n in every if not (_has(doc, "snmp", "community", n, "clients") or _has(doc, "snmp", "community", n, "client-list-name"))]
    return f"{len(bad)} of {len(every)} communities without clients: set snmp community {community_name(bad[0])} clients" if bad else None


def snmp_v2c(doc, plat, masked):
    comm = _kids(doc, "snmp", "community")
    users = {n for e in ("local-engine", "remote-engine") for n in _kids(doc, "snmp", "v3", "usm", e, "user")}
    return f"{_n(comm, 'community', 'communities')} (version 1 or 2c); {_n(users, 'SNMPv3 user', 'SNMPv3 users')}: move to snmp v3" if comm else None


def syslog(doc, plat, masked):
    return None if _has(doc, "system", "syslog", "host") else "no syslog host: set system syslog host"


def ntp(doc, plat, masked):
    return None if _has(doc, "system", "ntp", "server") else "no ntp server: set system ntp server"


def ntp_auth(doc, plat, masked):
    if not _has(doc, "system", "ntp", "server"):
        return None
    missing = [k for k in ("authentication-key", "trusted-key") if not _has(doc, "system", "ntp", k)]
    return f"{' and '.join(missing)} not set: set system ntp authentication-key and trusted-key" if missing else None


def lo0_filter(doc, plat, masked):
    if _has(doc, "security", "zones"):           # an SRX limits management by each zone's host-inbound-traffic
        from core.hardening import NOT_HERE        # core.hardening imports this module, so not at the top
        return ("na", NOT_HERE)
    # input-list is the same protection as input, so it counts
    ok = any(_has(doc, "interfaces", "lo0", "unit", "0", "family", "inet", "filter", k) for k in ("input", "input-list"))
    return None if ok else "lo0 unit 0: no family inet filter input: set interfaces lo0 unit 0 family inet filter input"


def _no_zones(doc):
    """The N/A answer for a switch or router: only an SRX has security zones."""
    from core.hardening import NOT_HERE        # core.hardening imports this module, so not at the top
    return None if _has(doc, "security", "zones") else ("na", NOT_HERE)


def policy_any(doc, plat, masked):
    if _no_zones(doc):
        return _no_zones(doc)
    rules = {}                                  # {(zone or None, to-zone, name): {match condition: its words, "permit": True}}, in one pass: an SRX can have thousands
    for p in doc:
        if p[:2] != ("security", "policies"):
            continue
        if p[2:3] == ("from-zone",) and p[4:5] == ("to-zone",) and p[6:7] == ("policy",):
            key, rest = (p[3], p[5], p[7:8]), p[8:]
        elif p[2:4] == ("global", "policy"):
            key, rest = (None, None, p[4:5]), p[5:]
        else:
            continue
        r = rules.setdefault(key, {})
        if rest[:1] == ("match",) and len(rest) > 1:
            r.setdefault(rest[1], set()).update(rest[2:])
        elif rest[:2] == ("then", "permit"):
            r["permit"] = True
    bad = []
    for (zone, _to, name), r in rules.items():
        zones = [zone] if zone else sorted(r.get("from-zone") or {"any"})           # a global policy without zones is for every zone
        out = [z for z in zones if z == "any" or OUTSIDE.search(z)]
        wide = all("any" in r.get(k, ()) for k in ("source-address", "destination-address", "application")) \
            and all("any" in (r.get(k) or {"any"}) for k in ("dynamic-application", "source-identity", "url-category"))
        if out and wide and "permit" in r:
            bad.append(f"policy {''.join(name)} from-zone {', '.join(out)}: any to any, permit")
    return "; ".join(bad) or None


def zone_services(doc, plat, masked):
    if _no_zones(doc):
        return _no_zones(doc)
    bad = []
    for z in _kids(doc, "security", "zones", "security-zone"):
        zone, every = ("security", "zones", "security-zone", z), ("host-inbound-traffic", "system-services", "all")
        if OUTSIDE.search(z) and (_has(doc, *zone, *every) or any(_has(doc, *zone, "interfaces", i, *every) for i in _kids(doc, *zone, "interfaces"))):
            bad.append(f"security-zone {z}: host-inbound-traffic system-services all: list only the services needed")
    return "; ".join(bad) or None


RULES = [
    ("jn telnet http", "Telnet or HTTP management on", FAIL, telnet_http),
    ("jn services", "Legacy services on", WARN, services),
    ("jn ssh root", "Root login over SSH allowed", WARN, ssh_root),
    ("jn lockout", "No lockout after failed logins", WARN, lockout),
    ("jn idle timeout", "Login class without idle timeout", WARN, idle_timeout),
    ("jn password length", "Password minimum under 15", WARN, password_length),
    ("jn banner", "No login banner", WARN, banner),
    ("jn snmp community", "SNMP community public or private, or read-write", FAIL, snmp_community),
    ("jn snmp clients", "SNMP community without clients", WARN, snmp_clients),
    ("jn snmp v2c", "SNMP version 1 or 2c in use", WARN, snmp_v2c),
    ("jn syslog", "No logging host", WARN, syslog),
    ("jn ntp", "No NTP server", WARN, ntp),
    ("jn ntp auth", "NTP not authenticated", WARN, ntp_auth),
    ("jn lo0 filter", "No filter on lo0", WARN, lo0_filter),
    ("jn policy any", "Policy permitting everything from untrust", FAIL, policy_any),
    ("jn untrust services", "Untrust zone allows all services in", FAIL, zone_services),
]
