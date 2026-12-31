"""Configuration hardening for the Scanning section: a device's newest configuration backup, the settings a Windows agent reported, or
those a UniFi console or vCenter is asked for while it is scanned (core/livesettings.py), read against a list of rules, one row per rule with what was found. The rules are a pack of their own that is updated apart from
Toner (core/rulepack.py); core/rulerun.py runs them and core/ruleformats.py reads the configurations for them. Stored backups mask
passwords and communities, so the rules that need the secret itself say so instead of guessing, and a finding never prints a community name
other than public or private."""
import json
from datetime import datetime

from core import backup, db, livesettings, rulepack, rulerun
from core.rulerun import KEPT, MASKED, NOT_HERE, NOT_SWITCH                 # noqa: F401  (part of what a scan says)
from drivers.base import FAIL, NA, WARN, Result

NO_BACKUP = "No configuration backup to read. Configs > Back up now reads one."
NO_RULES = "No hardening rules for this vendor yet."
UNREADABLE = "The backup could not be read as a {} configuration."
NO_SETTINGS = "No Windows settings read yet. Run the health checks; an older agent needs updating."
UNREAD_SETTING = rulerun.UNREAD
PREFIX = "Hardening: "                      # the check name of a rule's row; display.check_name leaves it as written


def vendors():
    """The vendors there are rules for (rulerun.Vendor), in the order they are shown."""
    return rulepack.current().vendors


def vendor_of(vendor):
    """The vendor whose rules a device of this one is checked against: a UniFi console is one, by its login or by its API key."""
    return livesettings.VENDORS.get(vendor, vendor)


def rules():
    return [r for v in vendors() for r in v.rules]


def names():
    return {r.id: r.name for r in rules()}


def plain():
    """{rule name: (problem, what it means)} in a customer's words, for the reports: every FAIL rule has them."""
    return {r.name: r.plain for r in rules() if r.plain}


def rules_off():
    return set(db.get_setting("hardening_off") or [])


def findings(text, platform, off=(), vendor="cisco"):
    """[(rule id, status, message)] for one configuration's text: every rule of the vendor that is on, in order.
    Raises ValueError when the text is not that vendor's configuration format."""
    pack = rulepack.current()
    return rulerun.run(pack.common, next(v for v in pack.vendors if v.id == vendor), text or "", platform, off)


def scan(dev):
    """The hardening rows of one device: one per rule that applies to it, over its newest stored backup, or one row saying why there
    are none. A rule for another platform (NOT_HERE, NOT_SWITCH) has no row; one that applies but cannot be told keeps its N/A."""
    name, org = dev["name"], dev.get("org")
    row = lambda check, status, message="": Result(name, check, status, "", message, org=org)
    pack = rulepack.current()                  # one pack for the whole device, though a newer one may arrive meanwhile
    vendor = next((v for v in pack.vendors if v.id == vendor_of(dev.get("vendor") or "")), None)
    if not vendor:
        return [row(PREFIX.rstrip(": "), NA, NO_RULES)]
    off = rules_off()
    if all(r.id in off for r in vendor.rules):
        return []
    if vendor.id == "windows":                 # the settings an agent reported stand in for a backup
        if "windows" not in (db.software_of(dev)["version"] or "windows").lower():      # Linux and macOS agents report as windows too
            return [row(PREFIX.rstrip(": "), NA, NO_RULES)]
        taken, snap = db.device_settings(dev)
        if not snap:
            return [row(PREFIX.rstrip(": "), NA, NO_SETTINGS)]
        snap = {**snap, "product": db.software_of(dev)["version"]}      # the edition decides some defaults
        text, taken, noun = json.dumps(snap), (taken or "")[:16], "read"
    elif dev["vendor"] in livesettings.VENDORS:
        try:
            text, taken, noun = json.dumps(livesettings.read(dev)), f"{datetime.now():%Y-%m-%d %H:%M}", "read"
        except livesettings.Unread as e:
            return [row(PREFIX.rstrip(": "), NA, str(e))]
    else:
        latest = backup.latest(dev.get("key") or name)
        if not latest:
            return [row(PREFIX.rstrip(": "), NA, NO_BACKUP)]
        text = backup.get_text(latest["id"], latest.get("org"), unmasked=True)     # the password rules, for whoever may see them
        taken, noun = (latest.get("taken_at") or "")[:16], "backup of"
    try:
        found = rulerun.run(pack.common, vendor, text or "", dev.get("platform") or "", off)
    except ValueError:
        return [row(PREFIX.rstrip(": "), NA, UNREADABLE.format(vendor.config))]
    called = {r.id: r.name for r in vendor.rules}
    return [row(PREFIX + called[key], status, f"{message} ({noun} {taken})" if status in (WARN, FAIL) and taken else message)
            for key, status, message in found if message not in (NOT_HERE, NOT_SWITCH)]
