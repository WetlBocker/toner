"""A copy of a map or a table that is safe to show to others: public addresses, domain names, e-mail addresses and public AS numbers are taken
out. The same one gets the same number everywhere, so the copy can still be read. Private addresses and the devices' own names stay."""
import ipaddress
import re

_MAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_V6 = re.compile(r"(?<![\w:.])(?=[0-9a-f:.]*:[0-9a-f:.]*:)[0-9a-f:]+(?:\d+\.\d+\.\d+\.\d+)?(?![\w:])", re.I)
_V4 = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?!\.?\w)")
_NAME = re.compile(r"(?<![\w.-])[a-z0-9_](?:[\w-]*\w)?(?:\.[a-z0-9_](?:[\w-]*\w)?)*\.[a-z][a-z-]*[a-z](?![\w-]|\.\w)", re.I)
_AS = re.compile(r"\bAS ?(\d+)\b")
_INSIDE = {"local", "lan", "home", "internal", "intranet", "private", "corp", "localdomain", "localnet", "arpa", "test", "example", "invalid", "ad", "domain"}      # what the last part of a name is on a network of one's own
_ZONES = {"com", "net", "org", "info", "biz", "edu", "gov", "mil", "int", "io", "dev", "app", "cloud", "tech", "online", "site", "xyz", "shop", "store", "group", "systems", "solutions", "services", "network", "company", "global", "agency"}


def _public(ip):
    return ip.is_global and not ip.is_multicast


class Share:
    """`names`: the devices' names, for the domains they end in."""
    def __init__(self, names=()):
        self.addresses, self.domains, self.mails, self.systems, self.dropped = {}, {}, {}, set(), set()
        self.known = set()                                             # the domains that devices are in: on their own they are no device
        for n in names:
            parts = (n or "").lower().split(".")
            if len(parts) > 2 and _NAME.fullmatch(n):
                self.known |= {".".join(parts[i:]) for i in range(1, len(parts) - 1)}

    def _address(self, m):
        try:
            ip = ipaddress.ip_address(m[0])
        except ValueError:
            return m[0]
        return f"public {self.addresses.setdefault(ip, len(self.addresses) + 1)}" if _public(ip) else m[0]

    def _name(self, m):
        parts = m[0].lower().split(".")
        zone = parts[-1]
        if len(parts) == 2 and len(parts[0]) < 2:                      # 'e.g', 'i.e'
            return m[0]
        whole = m[0].lower() in self.known or len(parts) == 2 and (zone in _ZONES or len(zone) == 2) and zone not in _INSIDE
        if whole:
            return f"domain {self.domains.setdefault(m[0].lower(), len(self.domains) + 1)}"
        self.dropped.add(".".join(parts[1:]))
        return m[0].split(".")[0]

    def _system(self, m):
        n = int(m[1])
        if 64512 <= n <= 65535 or n >= 4200000000 or n in (0, 23456) or 64496 <= n <= 64511:
            return m[0]
        self.systems.add(n)
        return "AS hidden"

    def text(self, text):
        out = _MAIL.sub(lambda m: f"user {self.mails.setdefault(m[0].lower(), len(self.mails) + 1)}", str(text if text is not None else ""))
        for what, how in ((_V6, self._address), (_V4, self._address), (_NAME, self._name), (_AS, self._system)):
            out = what.sub(how, out)
        return out

    def said(self):
        """How much was taken out, in words; '' for nothing."""
        parts = [f"{n} {word}{'' if n == 1 else more}" for n, word, more in ((len(self.addresses), "public address", "es"), (len(set(self.domains) | self.dropped), "domain name", "s"), (len(self.mails), "e-mail address", "es"), (len(self.systems), "AS number", "s")) if n]
        return " and ".join([", ".join(parts[:-1]), parts[-1]] if len(parts) > 1 else parts)
