"""What runs over the topology's links now (Tools > Topology > Live): each port's traffic, speed, errors and state, read again and again from
the devices on the map. Only reads: SNMP counters, a UniFi console's or firewall's API, or show interfaces over SSH."""
import time
from concurrent.futures import ThreadPoolExecutor

from core import db, profiles, snmp, topology, vendors
from core.topology import short_port

EVERY = 30                                                        # seconds from the end of one round to the next
SLOW = {"ssh": 300, "login": 120}                                 # a device that has to be signed in to is not asked each round
CLI = {"cisco_ios": "show interfaces", "cisco_xe": "show interfaces", "arista_eos": "show interfaces", "cisco_nxos": "show interface", "cisco_asa": "show interface"}


def how(dev):
    """'ssh', 'login' (a UniFi console with a user name) or '' (SNMP or an API key)."""
    v = dev.get("vendor") or ""
    if v in topology.UNIFI:
        return "login" if v == "unifi" else ""
    return "" if profiles.snmp_configured(dev) or vendors.is_snmp(v) or v in topology.API_VENDORS else "ssh"


def port(up=None, speed=0.0, octets=None, rate=(None, None), errors=None):
    """One reading of one port. octets: the byte counters (in, out), from which a rate comes at the next reading; rate: bits per second
    (in, out) when the device gives that itself."""
    return {"up": up, "speed": speed or 0.0, "octets": octets, "in": rate[0], "out": rate[1], "errors": errors, "new": None}


def read(dev):
    """{device on the map: {'up': answers or its console says so, 'ports': {short port name: port()}}} from one inventory device. Raises when it
    can't be read."""
    dev = profiles.resolve(dev)
    key, v = dev.get("key") or dev["name"], dev.get("vendor") or ""
    if v in topology.UNIFI:
        out = {}
        with topology.unifi_console(dev) as (_ask, get, sites):
            for site in sites:
                out.update(unifi_ports(get(f"s/{site}/stat/device"), key, dev.get("host") or ""))
        return out
    if profiles.snmp_configured(dev) or vendors.is_snmp(v):
        creds, at = snmp.credentials_for(dev)
        with snmp.Client(dev["host"], at, creds, timeout=4, retries=1) as c:
            ports = snmp_ports(c)
    else:
        from drivers import DRIVERS
        drv = DRIVERS[v](dev, db.get_thresholds(), db.runtime_options())
        plat = dev.get("platform") or getattr(drv, "DEFAULT_PLATFORM", "")
        if v == "fortinet":
            ports = {n: port(bool(i.get("link")), float(i.get("speed") or 0) * 1e6, (int(i["rx_bytes"]), int(i["tx_bytes"])) if "rx_bytes" in i and "tx_bytes" in i else None,
                             errors=int(i.get("rx_errors") or 0) + int(i.get("tx_errors") or 0)) for n, i in drv._physical().items()}
        elif plat in CLI:
            from drivers import clichecks
            drv.plat = plat
            with drv.connect() as c:
                found = clichecks.interface_live(c.send_command(CLI[plat], read_timeout=60))
            ports = {n: port(p["up"], p["speed"], rate=(p["in"], p["out"]), errors=p["errors"]) for n, p in found.items()}
        else:
            ports = {n: port(None, speed, (i, o)) for n, (i, o, speed) in drv.interface_counters().items()}
    if not ports:
        raise ValueError("it names no ports with counters")
    return {key: {"up": True, "ports": {short_port(n): p for n, p in ports.items()}}}


def snmp_ports(client):
    col = lambda name: client.try_column(snmp.NAMES[name])
    num = snmp.number_of
    names, descr, oper, high, low = col("ifName"), col("ifDescr"), col("ifOperStatus"), col("ifHighSpeed"), col("ifSpeed")
    rx, tx = col("ifHCInOctets"), col("ifHCOutOctets")
    if not rx:                                                         # 32-bit counters on older devices
        rx, tx = col("ifInOctets"), col("ifOutOctets")
    bad_in, bad_out = col("ifInErrors"), col("ifOutErrors")
    out = {}
    for i in set(names) | set(descr):
        errs = None if i not in bad_in and i not in bad_out else int(num(bad_in.get(i), 0) or 0) + int(num(bad_out.get(i), 0) or 0)
        p = port({1: True, 2: False}.get(num(oper.get(i), 0)), (num(high.get(i), 0) or 0) * 1e6 or num(low.get(i), 0) or 0.0,
                 (num(rx.get(i), 0) or 0, num(tx.get(i), 0) or 0) if i in rx and i in tx else None, errors=errs)
        for n in (snmp.text_of(descr.get(i, "")), snmp.text_of(names.get(i, ""))):
            if n:
                out[n] = p
    return out


def unifi_ports(devices, entry, host=""):
    """Every device of a console: its state, and its ports under each name that the map may know them by."""
    from drivers.unifi import own_device
    devices = [d for d in devices or [] if isinstance(d, dict)]
    me, out = own_device(devices, host), {}
    n = lambda x: x if isinstance(x, (int, float)) and not isinstance(x, bool) else None
    for d in devices:
        ports, by = {}, {}
        for p in d.get("port_table") or []:
            if not isinstance(p, dict):
                continue
            rate = tuple(None if n(p.get(k)) is None else p[k] * 8.0 for k in ("rx_bytes-r", "tx_bytes-r"))
            octets = (p["rx_bytes"], p["tx_bytes"]) if n(p.get("rx_bytes")) is not None and n(p.get("tx_bytes")) is not None else None
            errs = [n(p.get(k)) for k in ("rx_errors", "tx_errors")]
            by[p.get("port_idx")] = one = port(p.get("up") if isinstance(p.get("up"), bool) else None, (n(p.get("speed")) or 0) * 1e6, octets, rate if None not in rate else (None, None),
                                               None if errs == [None, None] else int(sum(e or 0 for e in errs)))
            for name in (p.get("name"), p.get("ifname"), f"Port {p.get('port_idx')}"):
                if name:
                    ports.setdefault(short_port(str(name)), one)
        for x in d.get("lldp_table") or []:                            # the name its neighbour list has for a port wins
            if isinstance(x, dict) and x.get("local_port_name") and x.get("local_port_idx") in by:
                ports[short_port(str(x["local_port_name"]))] = by[x["local_port_idx"]]
        name = entry if d is me else topology._pick(d, "name", "hostname", "mac")
        if name:
            out[name] = {"up": d.get("state") != 0, "ports": ports}        # 0: the console has lost it; the other states are updating, adopting...
    return out


class Readings:
    """What was read of each device, and from two readings the rates between them. ask() runs on a thread, take() on the window's."""

    def __init__(self):
        self.now, self.errors, self.at, self.asked = {}, {}, None, {}      # {device: {'up', 'ports', 't'}}, {asked device: why not}, the last round, {asked device: (when, needs a second reading)}

    def due(self, devices, now=None):
        now = now or time.time()
        out = []
        for d in devices:
            when, again = self.asked.get(d.get("key") or d["name"], (0, False))
            if again or now - when >= SLOW.get(how(d), 0):
                out.append(d)
        return out

    @staticmethod
    def ask(devices, workers=6):
        """{asked device: (time, what read() gave, or None; whether it answers at all; why it was not read)}"""
        from core import reach, routing

        def one(d):
            with db.within(d.get("org")):
                try:
                    return time.time(), read(d), True, ""
                except Exception as e:
                    why = routing.quiet_error(e)
                try:
                    answers = reach.probe(profiles.resolve(d), port=d.get("port") or 443 if d.get("vendor") in topology.UNIFI else None, timeout=4).state != "down"
                except Exception:
                    answers = True                                     # not known: a device is only called down when nothing answered
                return time.time(), None, answers, why
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            return dict(zip([d.get("key") or d["name"] for d in devices], pool.map(one, devices)))

    def take(self, answers):
        for key, (t, found, answers_, why) in answers.items():
            self.errors.pop(key, None)
            if found is None:
                self.errors[key] = why
                self.now[key] = {"up": answers_, "ports": {}, "t": t}
                self.asked[key] = (t, False)
                continue
            again = False
            for name, d in found.items():
                was = self.now.get(name) or {}
                gap = t - was.get("t", t)
                for port_, p in d["ports"].items():
                    old = was.get("ports", {}).get(port_)
                    if old and p["errors"] is not None and old["errors"] is not None:
                        p["new"] = max(0, p["errors"] - old["errors"])      # less: they were cleared
                    if p["in"] is None and p["octets"]:
                        d_in, d_out = (a - b for a, b in zip(p["octets"], old["octets"])) if old and old["octets"] else (-1, -1)
                        if gap >= 1 and d_in >= 0 and d_out >= 0:          # a counter that went back was cleared, or it is an old one that ran over
                            p["in"], p["out"] = d_in * 8 / gap, d_out * 8 / gap
                        else:
                            again = True
                self.now[name] = {**d, "t": t}
            self.asked[key] = (t, again)
        self.at = time.time()

    def down(self, device):
        d = self.now.get(device)
        return bool(d) and not d["up"]

    def _end(self, device, names):
        d = self.now.get(device)
        if not d or not d["up"]:
            return []
        return [p for p in (d["ports"].get(short_port(n)) for n in names if n) if p]

    def link(self, l):
        """What runs over a link of the map: {'in' (to A), 'out' (from A), 'speed', 'util' (the busier way, % of the speed; None without either),
        'down', 'new' ({side: new errors})}, or None when neither end's port was read. A Port-Channel is its members together."""
        if l.get("group_link") or l.get("guest") or l.get("change") == "gone":      # a virtual machine's or a Wi-Fi client's has no port of its own
            return None
        if l.get("folded"):                                                # several links to a folded tile: the fullest of them
            each = [r for x in l["folded"] if (r := self.link(x))]
            return {**max(each, key=lambda r: (r["util"] is not None, r["util"] or 0, not r["down"])), "down": all(r["down"] for r in each), "part": any(r["down"] or r["part"] for r in each)} if each else None
        who = {s: l.get(f"{s}_in") or l[s] for s in "ab"}                   # the device itself, where its tile is a folded one
        names = {s: [m[i] for m in l["members"]] if l.get("channel") else [l.get(f"{s}_port")] for i, s in enumerate("ab")}
        ends = {s: self._end(who[s], names[s]) for s in "ab"}
        if l.get("interface") and not ends["a"] and not ends["b"]:         # a line of the Layer 3 map: the interface of the device that told of it
            side = "b" if l.get("of") == who["b"] else "a"
            ends[side] = self._end(who[side], [l["interface"]])
        if not ends["a"] and not ends["b"]:
            return None
        out = {"in": None, "out": None, "speed": 0.0, "util": None, "new": {s: sum(p["new"] or 0 for p in ends[s]) for s in "ab" if any(p["new"] is not None for p in ends[s])}}
        states = [p["up"] for s in "ab" for p in ends[s]]
        out["down"] = any(ends[s] and all(p["up"] is False for p in ends[s]) for s in "ab")
        out["part"] = not out["down"] and False in states                  # some members of a Port-Channel are down
        for s in "ab":
            live = [p for p in ends[s] if p["up"] is not False]
            out["speed"] = out["speed"] or sum(p["speed"] for p in live)
            if out["in"] is None and any(p["in"] is not None for p in live):
                in_, out_ = sum(p["in"] or 0 for p in live), sum(p["out"] or 0 for p in live)
                out["in"], out["out"] = (in_, out_) if s == "a" else (out_, in_)
        if out["in"] is not None and out["speed"]:
            out["util"] = max(out["in"], out["out"]) / out["speed"] * 100
        return out


def band(util, thresholds):
    """0, 1 or 2: under the warning limit of Interface utilization, from it, or from the failing one."""
    t = thresholds["utilization"]
    return 2 if util >= t["fail"] else 1 if util >= t["warn"] else 0


def traffic(r):
    """'12.0 Mbps in, 3.1 Mbps out, 1% of 1.0 Gbps' of a link(), as its first end sees it."""
    if r["in"] is None:
        return ""
    return f"{snmp.fmt_bps(r['in'])} in, {snmp.fmt_bps(r['out'])} out" + (f", {r['util']:.0f}% of {snmp.fmt_bps(r['speed'])}" if r["util"] is not None else "")
