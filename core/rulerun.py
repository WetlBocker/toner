"""Runs the hardening rules of a rule pack (core/rulepack.py) over one configuration.

A rule is a function in a Starlark script, or a simple check that one of the pack's own scripts carries out. Starlark is a small Python-like
language made to be run inside another program: a script has no files, network, clock or modules, no `while` and no recursion, and can call
only what it is given here and in core/ruleformats.py. So a pack can decide what is wrong with a configuration and nothing else. A rule
that fails, or is still busy after LIMIT seconds, answers N/A and the others go on."""
import logging
import re
import time
from typing import NamedTuple

import starlark

from core import backup, ruleformats
from drivers.base import FAIL, NA, OK, WARN

log = logging.getLogger("toner")
LEVEL = 1                                    # what the functions here and in ruleformats.py offer; a pack names the level it needs
LIMIT = 10                                   # seconds one rule may take
KEPT = "No problem found"                    # the message of a rule that is kept
MASKED = "the stored backup masks it (Settings > Config backups)"
NOT_HERE = "Does not apply to this platform."
NOT_SWITCH = "Not a switch configuration."
UNREAD = "Toner could not read this setting on this computer."
BROKEN = "This rule could not be worked out for this device. Toner's log says why."
SEVERITY = {"FAIL": FAIL, "WARN": WARN}


class Rule(NamedTuple):
    id: str
    name: str
    severity: str
    platforms: tuple = ()                    # none: every platform of the vendor
    why: str = ""
    fix: str = ""
    links: tuple = ()                        # ((title, address), ...): the vendor's own pages
    plain: tuple = ()                        # (heading, what it means) in a customer's words, for the FAIL ones
    added: str = ""                          # the pack version it came with
    script: str = ""                         # the function that decides, or
    check: dict = {}                         # a simple check, given to the pack's `simple` function


class Vendor(NamedTuple):
    id: str
    name: str
    config: str                              # what its configuration is called in "could not be read as a ... configuration"
    format: str
    rules: tuple
    script: object


def _dialect():
    d = starlark.Dialect.standard()
    d.enable_def = d.enable_lambda = d.enable_f_strings = True
    d.enable_load = d.enable_top_level_stmt = False
    return d


def compiled(name, text):
    """A pack's script, read once. Raises ValueError when it isn't one."""
    try:
        return starlark.parse(name, text, _dialect())
    except starlark.StarlarkError as e:
        raise ValueError(f"{name} could not be read: {e}") from None


def community_name(name):
    """An SNMP community's name as a finding may show it: only the well-known public and private, else <masked>."""
    return name if (name or "").lower() in ("public", "private") else "<masked>"


def _groups(m):
    return m and [m.group(0), *m.groups()]


def _pick(pattern, items):
    rx = re.compile(pattern, re.I)
    return [i for i in items if rx.match(i)]


def _no_setting(*_):
    raise ValueError("this format has no settings to ask for by name")


COMMON = {
    "setting": _no_setting,                  # (a format that has them brings its own)
    "match": lambda pattern, text: _groups(re.match(pattern, text)),
    "search": lambda pattern, text: _groups(re.search(pattern, text)),
    "pick": _pick,
    # a config line as a finding quotes it: masked as a stored backup is, since the rules may read the unmasked text and a finding goes to
    # results everyone can see (Ruling 17)
    "quote": lambda line: backup.mask_secrets(line.strip()),
    "community_name": community_name,
    "is_public_ip": ruleformats.is_public_ip,
}
WORDS = {"MASKED": MASKED, "NOT_HERE": NOT_HERE, "NOT_SWITCH": NOT_SWITCH, "UNREAD": UNREAD}


def _module(common, vendor, doc, platform, masked):
    m = starlark.Module()
    for name, value in {**WORDS, "platform": platform, "masked": masked}.items():
        m[name] = value
    for name, function in {**COMMON, **ruleformats.FORMATS[vendor.format].functions(doc)}.items():
        m.add_callable(name, function)
    names = starlark.Globals.standard()
    for script in (common, vendor.script):
        starlark.eval(m, script, names)
    return m.freeze()


def _ask(module, rule):
    end = time.monotonic() + LIMIT
    limits = starlark.EvalOptions(check_cancelled=lambda: time.monotonic() > end, max_callstack_size=50)
    got = module.call_with(limits, rule.script).value if rule.script else module.call_with(limits, "simple", rule.check).value
    if got is None or isinstance(got, str):
        return got
    kind, reason = got                       # ["na", reason], or ["warn", reason] from a rule that is a FAIL only at its worst
    if kind not in ("na", "warn") or not isinstance(reason, str):
        raise ValueError(f"an answer of {got!r}")
    return kind, reason


def run(common, vendor, text, platform="", off=(), strict=False):
    """[(rule id, status, message)] for one configuration's text: every rule of the vendor that is on, in order. Raises ValueError when the
    text is not that vendor's configuration. `strict` (the pack's own tests): a rule that fails raises instead of answering N/A."""
    form = ruleformats.FORMATS[vendor.format]
    doc = form.parse(text)
    plat = form.platform(platform, doc)
    module, out = None, []
    for rule in vendor.rules:
        if rule.id in off:
            continue
        if rule.platforms and plat not in rule.platforms:
            out.append((rule.id, NA, NOT_HERE))
            continue
        try:
            module = module or _module(common, vendor, doc, plat, "<masked>" in text)
            got = _ask(module, rule)
        except Exception as e:                                # a script's own mistake, or its time is up: never the end of the scan
            if strict:
                raise
            log.error("hardening rule %r: %s", rule.id, e)
            got = ("na", BROKEN)
        if got is None:
            out.append((rule.id, OK, KEPT))
        elif isinstance(got, tuple):
            out.append((rule.id, WARN if got[0] == "warn" else NA, got[1]))
        else:
            out.append((rule.id, SEVERITY[rule.severity], got))
    return out
