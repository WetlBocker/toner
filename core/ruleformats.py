"""How the rules of a rule pack (core/rulepack.py) read a configuration: one format per vendor.

A format has parse(text), which raises ValueError when the text is not that vendor's configuration, platform(name, doc), and
functions(doc): what a rule's script can call to look at the configuration. These, with the few in core/rulerun.py, are all a script
can do, and toner-rule-pack's docs/functions.md describes them for whoever writes rules. A change here that an existing rule would
notice, or a new function, needs a higher core.rulerun.LEVEL."""
import ipaddress
import json
import re
import xml.etree.ElementTree as ET


# ---------------------------------------------------------------- lines: Cisco, Arista, HPE Aruba
def _lines(text):
    return [l.rstrip() for l in text.replace("\r\n", "\n").split("\n")]


def _blocks(lines, start):
    """[(header line, [indented lines under it])] for every line that starts with `start`."""
    out, i = [], 0
    while i < len(lines):
        if lines[i].startswith(start):
            head, body = lines[i], []
            i += 1
            while i < len(lines) and (lines[i].startswith(" ") or lines[i].startswith("\t")):
                body.append(lines[i].strip())
                i += 1
            out.append((head, body))
        else:
            i += 1
    return out


class Lines:
    """`show running-config` as lines. The first character decides what is indented under what."""
    HEADER = None                               # a pattern the text must hold to be this vendor's
    NAME = "Cisco"
    PLATFORMS = ("cisco_ios", "cisco_xe", "cisco_nxos", "cisco_asa")

    def parse(self, text):
        if self.HEADER and not re.search(self.HEADER, text):
            raise ValueError(f"not a {self.NAME} configuration")
        return _lines(text)

    def platform(self, name, doc):
        return name if name in self.PLATFORMS else self.PLATFORMS[0]

    def functions(self, doc):
        def lines(pattern):
            rx = re.compile(pattern, re.I)
            return [l for l in doc if rx.match(l)]
        return {"lines": lines, "present": lambda pattern: bool(lines(pattern)),
                "blocks": lambda start: [[head, body] for head, body in _blocks(doc, start)]}


class Arista(Lines):
    HEADER = r"(?m)^(! (device|Command): |service routing protocols model |transceiver qsfp |management (api|ssh|telnet|console|security|xmpp|cvx)\b|daemon \S+)"
    NAME, PLATFORMS = "Arista", ("arista_eos",)


class Aruba(Lines):
    HEADER = r"(?m)^(!Version ArubaOS-CX|; .*Configuration Editor|; J[A-Z]?\d{4}\w? )"
    NAME, PLATFORMS = "Aruba", ("aruba_osswitch", "aruba_aoscx")

    def platform(self, name, doc):
        """The device's, else what the header says (AOS-CX prints `!Version ArubaOS-CX`)."""
        return name if name in self.PLATFORMS else "aruba_aoscx" if any(l.startswith("!Version ArubaOS-CX") for l in doc) else "aruba_osswitch"


# ---------------------------------------------------------------- FortiOS
def _unq(v):
    return v.replace('"', "")


class _Name(str):
    """An entry's name as findings show it: `cust/1` for one in a VDOM of several, whose own name is `1`."""
    own = vdom = ""

    @classmethod
    def of(cls, own, vdom):
        n = cls(f"{vdom}/{own}" if vdom else own)
        n.own, n.vdom = own, vdom
        return n


def _parse(text, vdoms):
    """{'system interface': {entry name or None: {setting: value}}, ...}: every `config` section keyed by its own header
    words, its own `set` lines under None, each `edit` under its name. Nested sections are keyed the same way. `vdoms`: name each
    entry with its VDOM, and keep a VDOM's own `set` lines under (VDOM,) as well."""
    if not text.lstrip().startswith("#config-version"):
        raise ValueError("not a FortiOS configuration")
    tree, stack = {}, []
    for raw in text.splitlines():
        l = raw.strip()
        vdom = stack[0][1] or "" if vdoms and len(stack) > 1 and stack[0][0] == "vdom" else ""
        if l.startswith("config "):
            stack.append([l[7:], None])
            tree.setdefault(l[7:], {}).setdefault(None, {})
        elif not stack:
            continue
        elif l.startswith("edit "):
            stack[-1][1] = _Name.of(_unq(l[5:]), vdom)
            tree[stack[-1][0]].setdefault(stack[-1][1], {})
        elif l.startswith(("set ", "unset ")):
            k, _, v = l.partition(" ")[2].partition(" ")
            key, name = stack[-1]
            for at in (name,) if name is not None or not vdom else (None, (vdom,)):
                tree[key].setdefault(at, {})[k] = _unq(v) if l.startswith("set") else ""
        elif l == "next":
            stack[-1][1] = None
        elif l == "end":
            stack.pop()
    return tree


class FortiOS:
    """The full configuration as sections. FortiOS prints only values that differ from the default, so what isn't there is the default."""

    def parse(self, text):
        """With more than one VDOM each VDOM's entries keep apart (two may both have a policy 1)."""
        tree = _parse(text, False)
        return _parse(text, True) if sum(isinstance(k, str) for k in tree.get("vdom", {})) > 1 else tree

    def platform(self, name, doc):
        return "fortinet"

    def functions(self, doc):
        def setting(section, key):
            return doc.get(section, {}).get(None, {}).get(key)
        return {
            "setting": setting,
            "entries": lambda section: [{"name": str(k), "own": k.own, "set": v} for k, v in doc.get(section, {}).items() if isinstance(k, str)],
            "own": lambda section: [v for k, v in doc.get(section, {}).items() if not isinstance(k, str)],
            "present": lambda section: any(isinstance(k, str) for k in doc.get(section, {}))}


# ---------------------------------------------------------------- PAN-OS
class PanOS:
    """An XML export. A masked backup holds `<masked>` inside elements, which is not XML, so it is escaped first."""

    def parse(self, text):
        try:
            root = ET.fromstring(text.replace("<masked>", "&lt;masked&gt;"))
        except ET.ParseError as e:
            raise ValueError(f"not PAN-OS XML: {e}")
        if root.tag != "config":
            raise ValueError("not a PAN-OS configuration")
        return root

    def platform(self, name, doc):
        return "paloalto"

    def functions(self, doc):
        found = [doc]                           # an element is a number to a script: its place here

        def find(path, inside=0):
            at = len(found)
            found.extend(found[inside].findall(path))
            return list(range(at, len(found)))

        def text(path, inside=0):
            el = found[inside].find(path) if path else found[inside]
            return None if el is None else (el.text or "").strip()
        return {"find": find, "text": text, "name": lambda element: found[element].get("name"), "present": lambda path: found[0].find(path) is not None,
                "setting": lambda path: text(path)}


# ---------------------------------------------------------------- Junos
WORDS = re.compile(r'"[^"]*"|[^\s\[\]]+')


class Junos:
    """`show configuration | no-more`, a brace hierarchy, flattened to the path of every active statement, with applied groups merged in
    (`show configuration` does not merge them)."""

    def parse(self, text):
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

    def platform(self, name, doc):
        return "juniper"

    def functions(self, doc):
        def under(*path):
            return [list(p[len(path):]) for p in doc if p[:len(path)] == path and len(p) > len(path)]

        def has(*path):
            return any(p[:len(path)] == path for p in doc)
        return {"has": has, "under": under, "present": lambda path: has(*path.split()),
                "names": lambda *path: list(dict.fromkeys(p[0] for p in under(*path)))}


# ---------------------------------------------------------------- RouterOS
ROS = re.compile(r"(?m)^(# .*RouterOS|/(ip|system|interface|tool|snmp)\b)")
VERBS = r"(?:add|set|remove|disable|enable|unset)"
KV = re.compile(r'([\w-]+)=("(?:[^"\\]|\\.)*"|\S+)')


def _kv(args):
    return {k: v.strip('"') for k, v in KV.findall(args)}


class RouterOS:
    """`/export`, which prints non-default values only and leaves users out: [(path, verb, args)], backslash continuations joined."""

    def parse(self, text):
        if not ROS.search(text):
            raise ValueError("not a RouterOS export")
        out, path = [], ""
        for l in re.sub(r"\\\r?\n\s*", "", text).splitlines():
            l = l.strip()
            if l.startswith("/"):                          # a path header, or a one-line `/ip service set ...`
                m = re.match(rf"(/.*?)(?: ({VERBS}\b.*))?$", l)
                path, l = " ".join(m.group(1).split()), m.group(2) or ""
            v = re.match(rf"({VERBS})\b(.*)", l)
            if v and path:
                out.append((path, v.group(1), v.group(2).strip()))
        return out

    def platform(self, name, doc):
        return "mikrotik"

    def functions(self, doc):
        def settings(path):
            """The merged settings of every `set` line under `path` (a singleton such as /ip ssh)."""
            got = {}
            for p, verb, args in doc:
                if p == path and verb == "set":
                    got.update(_kv(args))
            return got
        return {"commands": lambda path: [{"verb": verb, "args": args, "set": _kv(args)} for p, verb, args in doc if p == path],
                "settings": settings, "setting": lambda path, key: settings(path).get(key), "present": lambda path: any(p == path for p, *_ in doc)}


# ---------------------------------------------------------------- Windows
class Windows:
    """Not a backup but the settings snapshot a Windows agent reports (core/winsettings.py). A value that is null was read and is not set;
    a name that is left out could not be read."""

    def parse(self, text):
        try:
            doc = json.loads(text)
        except ValueError:
            raise ValueError("not a Windows settings snapshot")
        if not isinstance(doc, dict):
            raise ValueError("not a Windows settings snapshot")
        return doc

    def platform(self, name, doc):
        return "windows"

    def functions(self, doc):
        def value(part, key):
            """[the value] (None: read, and not set), or [] when it could not be read."""
            d = doc.get(part)
            return [d[key]] if isinstance(d, dict) and key in d else []
        return {"value": value, "about": doc.get, "present": lambda key: key in doc}


class Settings(Windows):
    """Not a backup either: what Toner read from a UniFi console, a vCenter or an ESXi host while it scanned (core/livesettings.py). A setting
    that is left out could not be read. The rules ask it as they ask a Windows computer's."""

    def platform(self, name, doc):
        return ""


def is_public_ip(address):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_unspecified)


# what a pack's `format` can be
FORMATS = {"cisco": Lines(), "arista": Arista(), "aruba": Aruba(), "fortios": FortiOS(), "panos": PanOS(), "junos": Junos(), "routeros": RouterOS(), "windows": Windows(),
           "settings": Settings()}
