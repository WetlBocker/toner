"""How each vendor's version strings compare. The collector writes these keys into the database and Toner computes the same key for a
device, so both must use this file: a change to a key is a format change. Keys compare as plain text (SQLite's default order)."""
import re
from typing import NamedTuple


class Version(NamedTuple):
    key: str          # sorts in release order
    base: str         # the key without a Junos build number; the same as key everywhere else
    branch: str       # the release train a fix has to be in
    trains: tuple     # every train name that includes it: NX-OS 7.3(4)D1(1) is in 7.3D and in 7.3


def _key(*parts):
    """17, 9, 4, 'a' -> '000017.000009.000004.a'. A shorter key sorts first, and a number sorts before a letter."""
    return ".".join(f"{p:06d}" if isinstance(p, int) else p for p in parts)


def _same(key, branch):
    return Version(key, key, branch, (branch,))


def _tokens(text):
    return [int(t) if t.isdigit() else t for t in re.findall(r"\d+|[a-z]+", text)]


def _numeric(v, size=5):
    """FortiOS, RouterOS, ArubaOS and Windows builds. 7.0 equals 7.0.0; a RouterOS beta or rc sorts before its release."""
    m = re.fullmatch(r"(\d+(?:\.\d+){1,4})(?:(alpha|beta|rc)(\d+))?", v)
    if not m:
        return None
    nums = [int(x) for x in m[1].split(".")]
    stage = [m[2], int(m[3])] if m[2] else ["release", 0]
    stage[0] = {"alpha": "a", "beta": "b", "rc": "c", "release": "r"}[stage[0]]
    branch = ".".join(map(str, nums[:3] if nums[:2] == [10, 0] and len(nums) == 4 and nums[2] >= 10000 else nums[:2]))
    return _same(_key(*nums, *[0] * (size - len(nums)), *stage), branch)


def _asa(v):
    """9.16(4)85, 9.16.4.85 and 9.16(4.85) are one release."""
    return _numeric(re.sub(r"[().]+", ".", v).strip("."))


def _panos(v):
    """11.1.4-h3 is a hotfix of 11.1.4. NVD's 7.1.0:* means 7.1.0 with any hotfix; its key sorts after all of them."""
    m = re.fullmatch(r"(\d+)\.(\d+)(?:\.(\d+))?(?:-?h(\d+)|(\*))?", v)
    return m and _same(_key(*(int(x or 0) for x in m.groups()[:3]), 999999 if m[5] else int(m[4] or 0)), f"{m[1]}.{m[2]}")


def _eos(v):
    """The F or M after the number is a support label, not part of the order. Special builds such as 4.14.5FX sort just after."""
    m = re.fullmatch(r"(\d+)\.(\d+)((?:\.\d+){0,3})([a-z][a-z0-9.-]*)?", v)
    if not m:
        return None
    nums = [int(x) for x in m[3].split(".") if x]
    special = [] if m[4] in (None, "f", "m") else [m[4]]
    return _same(_key(int(m[1]), int(m[2]), *nums, *[0] * (3 - len(nums)), *special), f"{m[1]}.{m[2]}")


def _junos(v):
    """22.4R3-S2.1: release, service release, then the build. 12.1X46-D76 trains are branches of their own. 22.4 alone sorts before
    22.4R1. 22.4R2:* sorts after every service release of 22.4R2. Junos OS Evolved is another product."""
    m = re.fullmatch(r"(\d+)\.(\d+)x(\d+)(?:-?d(\d+)(?:\.(\d+))?)?", v)
    if m:
        a, b, x, d, build = (int(g or 0) for g in m.groups())
        parts, branch = [a, b, "x", x, d, 0], f"{a}.{b}X{x}"
    else:
        m = re.fullmatch(r"(\d+)\.(\d+)(?:-?([fr])(\d+)?(?:(?:-?s(\d+))?(?:\.(\d+))?|(\*)))?", v)
        if not m:
            return None
        a, b = int(m[1]), int(m[2])
        n, s, build = int(m[4] or 0), 999999 if m[7] else int(m[5] or 0), int(m[6] or 0)
        parts, branch = [a, b, m[3] or "a", n, s, 0], f"{a}.{b}" + ("F" if m[3] == "f" else "")
    return Version(_key(*parts, build), _key(*parts, 0), branch, (branch, branch[:-1]) if branch[-1] == "F" else (branch,))


def _ios(v):
    """IOS and NX-OS: 15.2(7)E3, 12.2(55)SE12, 9.3(8), 10.3(3w), 7.3(4)D1(1). The letters after the bracket name the train."""
    m = re.fullmatch(r"(\d+)\.(\d+)\((\d+)([a-z]*)(?:\.(\d+))?([a-z]*)\)([a-z0-9().]*)", v)
    if not m:
        m = re.fullmatch(r"(\d+)\.(\d+)([a-z]*)", v)       # a bare train, 8.2 or 12.2t: where a range starts or ends
        return m and _same(_key(int(m[1]), int(m[2])), f"{int(m[1])}.{int(m[2])}{m[3].upper()}")
    rest = _tokens(m[7])
    train = rest[0] if rest and isinstance(rest[0], str) else ""
    maint = f"{int(m[3]):06d}{m[4]}{m[6]}"
    return _same(_key(int(m[1]), int(m[2]), maint, int(m[5] or 0), *rest), f"{int(m[1])}.{int(m[2])}{train.upper()}")


def _iosxe(v):
    """17.9.4a and 17.09.04a are one release. In 2.x and 3.x the letters name a train, after an optional rebuild letter: 3.2.11aSG is
    rebuild a in train SG, and 3.13S.0 is an older spelling of 3.13.0S. Some records use an IOS number."""
    v = re.sub(r"^([23]\.\d+)([a-z]+)\.(\d+)([a-z]?)$", r"\1.\3\4\2", v)
    m = re.fullmatch(r"(\d+)\.(\d+)(?:\.(\d+))?([a-z]*)(\d*)([a-z]*)", v)
    if not m:
        return _ios(v)
    a, b, c, letters = int(m[1]), int(m[2]), int(m[3] or 0), m[4]
    tail = [int(m[5])] if m[5] else []
    tail += [m[6]] if m[6] else []
    if a > 3:
        return _same(_key(a, b, c, *([letters] if letters else []), *tail), f"{a}.{b}")
    rebuild, train = re.fullmatch(r"([a-z]?)(e|s|sg|sq|xo|ja|)|(.*)", letters).groups()[:2] if letters else ("", "")
    if train is None:
        rebuild, train = "", letters
    return _same(_key(a, b, c, train or "-", *([rebuild] if rebuild else []), *tail), f"{a}.{b}{train.upper()}")


def _nxos(v):
    got = _ios(v)
    return got and got._replace(trains=tuple(dict.fromkeys((got.branch, re.match(r"\d+\.\d+", got.branch)[0]))))


def _hpe(v):
    """AOS-CX and AOS-S: FL.10.13.1000, WC.16.11.0013. The letters name the hardware a build is for (line()), and the sources mostly leave
    them out, so they are not part of the order. Before 15.x each AOS-S line had two numbers of its own, such as H.10.80. A bare 16.11 or 15
    is where that train starts, and 16.11:* or 15:* sorts after all of it."""
    m = re.fullmatch(r"(?:([a-z]{1,2})\.?)?(\d+)(?:\.(\d+)(?:\.(\d+))?)?(\*)?", v)
    if not m or m[5] and m[4]:
        return None
    a, b, c = (int(x or 0) for x in m.group(2, 3, 4))
    if m[5]:
        b, c = b if m[3] else 999999, 999999
    return _same(_key(a, b, c), f"{a}" if m[3] is None or m[1] and m[4] is None else f"{a}.{b:02d}")


_UPDATE = r"(?: ?(?:update|u)[ _]?(\d))?"
_TOP = 99999999


def _esxi(v):
    """8.0.3 build 24585383, as a host reports it, and ESXi80U3d-24585383, ESXi-9.1.0.0200-25557999 or ESXi_7.0.1-0.0.16850804, as VMware names
    its fixes, are all an update level and a build number. Builds only compare within one update level. A bare 8.0 or 7.0 U3 is where that
    level starts, and 8.0u2* sorts after all of it. A letter without a build (8.0 U3d), or a patch name (ESXi670-202210101-SG), has no place
    in this order."""
    m = re.fullmatch(r"(?:esxi)?(\d+)(\d)(?:u(\d))?[a-z]{0,2}-(\d{7,8})", v) or \
        re.fullmatch(r"(?:esxi?[-_ ]?)?(\d+)\.(\d)(?:\.(\d+))?(?:\.\d+)?(?:-(?:\d+\.\d+\.)?| build[- ]?)(\d{7,8})", v)
    if not m:
        m = re.fullmatch(r"(\d+)\.(\d)(?:\.(\d))?(?:\.x)*()", v) or re.fullmatch(rf"(\d+)\.(\d)(?:\.0)?{_UPDATE}(\*?)", v)
    if not m:
        return None
    a, b, c = (int(x or 0) for x in m.groups()[:3])
    return _same(_key(a, b, c, f"{_TOP if m[4] == '*' else int(m[4] or 0):08d}"), f"{a}.{b}")


# How vCenter's own version number (8.0.3.00500) follows from the name VMware uses (8.0 U3e): (release, update): {letter: number}. Only names
# need it, never the version a vCenter reports, so a reader with an older copy still computes the same key for its device.
# From https://knowledge.broadcom.com/external/article/326316 and the release notes; last read 2026-12-31.
def _letters(names, first=100, step=100):
    return {x: first + i * step for i, x in enumerate(names) if x != "-"}


_VCENTER = {
    ("8.0", 3): {"": 0, **_letters("abcde"), **_letters("ghijk-mn", 600)}, ("8.0", 2): {"": 0, **_letters("abcdef")},
    ("8.0", 1): {"": 0, **_letters("abcde")}, ("8.0", 0): _letters("abc", 10100),
    ("7.0", 3): {"": 0, "a": 100, "c": 300, **_letters("defg", 500), **_letters("hijklmnopqrstuvw", 1000)},
    ("7.0", 2): {"": 0, "a": 100, "b": 200, "c": 400, "d": 500}, ("7.0", 1): {"": 0, "a": 100, "c": 200, "d": 300},
    ("7.0", 0): {"a": 10300, "b": 10400, "c": 10600, "d": 10700},
    ("6.7", 3): {"": 40000, "a": 41000, "b": 42000, "c": 42100, "d": 42200, "e": 42300, "f": 43000, "g": 44000, "h": 44100, "i": 44200, "j": 45000,
                 "k": 45100, "l": 46000, "m": 47000, "n": 48000, **_letters("opqrstuvw", 50000, 1000)},
    ("6.7", 2): {"": 30000, "a": 31000, "b": 31100, "c": 32000}, ("6.7", 1): {"": 20000, "a": 20100, "b": 21000},
    ("6.7", 0): _letters("abcd", 11000, 1000),
}


def _vcenter(v):
    """8.0.3.00500 and 8.0 U3e are one release. From 9.0 on there are only numbers: 9.0.2.0100. In 6.7 the update is part of the last number.
    A letter newer than the table is counted on from the last one in it, which is how VMware has numbered them since 7.0 U3h. A bare 8.0 is
    where that release starts, and 8.0u2* sorts after all of update 2."""
    m = re.fullmatch(r"(\d+)\.(\d)(?:\.(\d+))?(?:\.(\d+))?(?:\.x)*", v)
    if m:
        a, b, c, d = (int(x or 0) for x in m.groups())
        return _same(_key(a, b, c, d), f"{a}.{b}")
    m = re.fullmatch(rf"(\d+)\.(\d)(?:\.\d)?{_UPDATE}([a-z]|\*)?", v)
    if not m:
        return None
    release, update = f"{m[1]}.{m[2]}", int(m[3] or 0)
    known = _VCENTER.get((release, update))
    if not known:
        return None
    if m[4] == "*":
        after = _VCENTER.get((release, update + 1)) if release == "6.7" else None
        number = after[""] - 1 if after else 999999
    else:
        number = known.get(m[4] or "")
        if number is None:
            last = max(known)
            if release == "6.7" or not m[4] or m[4] < last:
                return None
            number = known[last] + 100 * (ord(m[4]) - ord(last))
    return _same(_key(int(m[1]), int(m[2]), 0 if release == "6.7" else update, number), release)


def _unifi(v):
    """UniFi Network and UniFi OS: 10.1.89, with or without the build number after it (atag_10.1.89_12345). 9.0* sorts after every 9.0.x."""
    m = re.fullmatch(r"(\d+)\.(\d+)\*", v)
    if m:
        return _same(_key(int(m[1]), int(m[2]), 999999), f"{int(m[1])}.{int(m[2])}")
    m = re.fullmatch(r"(\d+)\.(\d+)(?:\.(\d+))?(?:[.+-]\d+)?", v)
    return m and _same(_key(*(int(x or 0) for x in m.groups())), f"{int(m[1])}.{int(m[2])}")


def line(scheme, raw):
    """The hardware letters of an HPE switch version: 'WC' for WC.16.11.0013. None when it has none, and for every other scheme."""
    m = scheme == "hpe" and re.match(r"([a-z]{1,2})\.\d", raw.strip(), re.I)
    return m[1].upper() if m else None


SCHEMES = {"ios": _ios, "nxos": _nxos, "iosxe": _iosxe, "asa": _asa, "junos": _junos, "panos": _panos, "eos": _eos, "numeric": _numeric, "hpe": _hpe,
           "esxi": _esxi, "vcenter": _vcenter, "unifi": _unifi}


def parse(scheme, raw):
    """The Version of `raw`, a published string or the version:update part of a CPE name such as 15.1:r1. None when it is not one version ('5.6.0 to 5.6.2', 'n/a'). None must never be read as 'not affected'."""
    v = re.sub(r":-$|:", "", raw.strip().lower().replace("\\", ""))
    return SCHEMES[scheme](v[1:] if re.match(r"v\d", v) else v) or None


def ceiling(scheme, raw):
    """The text for 'this release with any hotfix or service release': 11.1.4-h3 gives 11.1.4:*, 22.4R2-S1 gives 22.4R2:*, and for VMware
    'this update level': 8.0 U2d gives 8.0 U2:*. None for the
    schemes and trains that have no such level."""
    if scheme == "esxi":
        m = re.fullmatch(r"esxi(\d+)(\d)(u\d)[a-z]{0,2}-\d+", raw.strip(), re.I)
        return m and f"{m[1]}.{m[2]} {m[3].upper()}:*"
    m = {"panos": r"(\d+\.\d+\.\d+)(?:-?h\d+)?", "junos": r"(\d+\.\d+[rf]\d+)(?:-?s\d+)?(?:\.\d+)?", "vcenter": r"(\d+\.\d ?u\d)[a-z]?",
         "unifi": r"(\d+\.\d+)\.\d+"}.get(scheme)
    m = m and re.fullmatch(m, raw.strip(), re.I)
    return m and m[1] + ":*"


def parse_branch(scheme, raw):
    """The branch name for text that means a whole train: '7.2.*', '20.3*', '7.20.x', IOS '12.2t', Junos '14.1x53:*'. None otherwise.
    An affected entry must be tried here before parse(), which reads a bare IOS or NX-OS train as the point where that train starts."""
    v = raw.strip().lower().replace("\\", "")
    m = re.fullmatch(r"(\d+\.\d+)(x\d+)?(?:\.?\*|(?:\.x)+|:\*)", v)
    if not m and scheme == "esxi" or not m and scheme == "vcenter":        # 'affected: 7.0' names the release with all its updates
        m = re.fullmatch(r"(\d+\.\d)()", v)
    if not m and scheme in ("ios", "nxos"):
        m = re.fullmatch(r"(\d+\.\d+)([a-z]*)", v)
    return m and m[1] + (m[2] or "").upper()
