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


def line(scheme, raw):
    """The hardware letters of an HPE switch version: 'WC' for WC.16.11.0013. None when it has none, and for every other scheme."""
    m = scheme == "hpe" and re.match(r"([a-z]{1,2})\.\d", raw.strip(), re.I)
    return m[1].upper() if m else None


SCHEMES = {"ios": _ios, "nxos": _nxos, "iosxe": _iosxe, "asa": _asa, "junos": _junos, "panos": _panos, "eos": _eos, "numeric": _numeric, "hpe": _hpe}


def parse(scheme, raw):
    """The Version of `raw`, a published string or the version:update part of a CPE name such as 15.1:r1. None when it is not one version ('5.6.0 to 5.6.2', 'n/a'). None must never be read as 'not affected'."""
    v = re.sub(r":-$|:", "", raw.strip().lower().replace("\\", ""))
    return SCHEMES[scheme](v[1:] if re.match(r"v\d", v) else v) or None


def ceiling(scheme, raw):
    """The text for 'this release with any hotfix or service release': 11.1.4-h3 gives 11.1.4:*, 22.4R2-S1 gives 22.4R2:*. None for the
    schemes and trains that have no such level."""
    m = {"panos": r"(\d+\.\d+\.\d+)(?:-?h\d+)?", "junos": r"(\d+\.\d+[rf]\d+)(?:-?s\d+)?(?:\.\d+)?"}.get(scheme)
    m = m and re.fullmatch(m, raw.strip(), re.I)
    return m and m[1] + ":*"


def parse_branch(scheme, raw):
    """The branch name for text that means a whole train: '7.2.*', '20.3*', '7.20.x', IOS '12.2t', Junos '14.1x53:*'. None otherwise.
    An affected entry must be tried here before parse(), which reads a bare IOS or NX-OS train as the point where that train starts."""
    v = raw.strip().lower().replace("\\", "")
    m = re.fullmatch(r"(\d+\.\d+)(x\d+)?(?:\.?\*|\.x|:\*)", v)
    if not m and scheme in ("ios", "nxos"):
        m = re.fullmatch(r"(\d+\.\d+)([a-z]*)", v)
    return m and m[1] + (m[2] or "").upper()
