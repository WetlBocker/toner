# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# The topology's Live: ports read from SNMP, a UniFi console and show interfaces, rates between readings, and what the map says of them.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, sys, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "topolive%d.db" % int(time.time())); os.environ["APPDATA"] = os.path.join(SP, "roamingtopolive%d" % int(time.time()))
from core import db
db.init()
import keyring
STORE = {}
keyring.set_password = lambda s, u, p: STORE.__setitem__((s, u), p); keyring.get_password = lambda s, u: STORE.get((s, u)); keyring.delete_password = lambda s, u: STORE.pop((s, u), None)
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
from core import snmp, topology, toprates
from core.toprates import port
from drivers import clichecks


def dev(name, vendor="cisco", platform="cisco_ios"):
    db.save_device(dict(name=name, vendor=vendor, host=f"10.200.0.{len(db.list_devices()) + 1}", port=0, platform=platform, username="", site="", verify_ssl=0, ha_expected=0, enabled=1, location="", details="", folder_id=None))
def row(device, p, name, rport, **kw):
    return {"device": device, "from": device, "via": "SSH", "protocol": "LLDP", "local_port": p, "remote_name": name, "remote_port": rport, "remote_addr": "", "remote_desc": "", "local_up": True, "local_speed": "", **kw}
def cable(a, ap, b, bp, **kw): return [row(a, ap, b, bp, **kw), row(b, bp, a, ap, **kw)]

print("== show interfaces")
IOS = """GigabitEthernet1/0/1 is up, line protocol is up (connected)
  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,
  5 minute input rate 250000000 bits/sec, 30000 packets/sec
  5 minute output rate 1000 bits/sec, 1 packets/sec
     123456 packets input, 98765432 bytes, 0 no buffer
     3 input errors, 2 CRC, 0 frame, 0 overrun, 0 ignored
     65432 packets output, 12345678 bytes, 0 underruns
     4 output errors, 0 collisions, 1 interface resets
GigabitEthernet1/0/2 is administratively down, line protocol is down (disabled)
  MTU 1500 bytes, BW 100000 Kbit/sec, DLY 10 usec,
Vlan10 is up, line protocol is down
"""
NXOS = """Ethernet1/1 is up
admin state is up, Dedicated Interface
  MTU 1500 bytes, BW 10000000 Kbit , DLY 10 usec
  30 seconds input rate 2000 bits/sec, 1 packets/sec
  30 seconds output rate 4000 bits/sec, 2 packets/sec
  Load-Interval #2: 5 minute (300 seconds)
    input rate 9.99 Kbps, 1 pps; output rate 8.88 Kbps, 1 pps
    0 input error  0 short frame  0 overrun   0 underrun  0 ignored
    7 output error  0 collision  0 deferred  0 late collision
Ethernet1/2 is down (Link not connected)
admin state is up, Dedicated Interface
"""
EOS = """Ethernet1 is up, line protocol is up (connected)
  Ethernet MTU 9214 bytes, BW 1000000 kbit
  5 minutes input rate 1.21 Mbps (0.1% with framing overhead), 152 packets/sec
  5 minutes output rate 636 bps (0.0% with framing overhead), 1 packets/sec
     0 input errors, 0 CRC, 0 alignment, 0 symbol, 0 input discards
     0 output errors, 0 collisions
Ethernet3 is administratively down, line protocol is notpresent (disabled)
"""
ASA = """Interface GigabitEthernet0/0 "outside", is up, line protocol is up
  Hardware is net_vmxnet3, BW 1000 Mbps, DLY 10 usec
	0 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored, 0 abort
      1 minute input rate 10 pkts/sec,  1000 bytes/sec
      1 minute output rate 5 pkts/sec,  500 bytes/sec
"""
got = clichecks.interface_live(IOS)
check("IOS: state, speed, the device's own rates and its errors", got["GigabitEthernet1/0/1"] == {"up": True, "speed": 1e9, "in": 250e6, "out": 1000.0, "errors": 7}, got)
check("...a port that is shut, and a VLAN whose line is down", not got["GigabitEthernet1/0/2"]["up"] and not got["Vlan10"]["up"] and len(got) == 3, got)
got = clichecks.interface_live(NXOS)
check("NX-OS: the 30 second rates, not the 5 minute ones", got == {"Ethernet1/1": {"up": True, "speed": 1e10, "in": 2000.0, "out": 4000.0, "errors": 7}, "Ethernet1/2": {"up": False, "speed": 0.0, "in": None, "out": None, "errors": None}}, got)
got = clichecks.interface_live(EOS)
check("EOS: rates in Mbps and bps", got["Ethernet1"] == {"up": True, "speed": 1e9, "in": 1.21e6, "out": 636.0, "errors": 0} and got["Ethernet3"]["up"] is False, got)
check("ASA: rates in bytes", clichecks.interface_live(ASA) == {"GigabitEthernet0/0": {"up": True, "speed": 1e9, "in": 8000.0, "out": 4000.0, "errors": 0}}, clichecks.interface_live(ASA))
check("nothing readable is nothing", clichecks.interface_live("% Invalid input") == {} == clichecks.interface_live(""))

print("== SNMP")
class Client:
    def __init__(self, **cols): self.cols = {snmp.NAMES[k]: v for k, v in cols.items()}
    def try_column(self, root): return self.cols.get(root, {})
p = toprates.snmp_ports(Client(ifName={"1": "Gi1"}, ifDescr={"1": "GigabitEthernet1", "2": "old"}, ifOperStatus={"1": 1, "2": 2}, ifHighSpeed={"1": 1000}, ifSpeed={"2": 10000000}, ifHCInOctets={"1": 5}, ifHCOutOctets={"1": 6}, ifInErrors={"1": 1}, ifOutErrors={"1": 2}))
check("a port under both its names, with its counters", p["Gi1"] is p["GigabitEthernet1"] and p["Gi1"]["octets"] == (5, 6) and p["Gi1"]["errors"] == 3 and p["Gi1"]["speed"] == 1e9 and p["Gi1"]["up"] is True, p)
check("one without counters keeps its state", p["old"]["up"] is False and p["old"]["octets"] is None and p["old"]["errors"] is None and p["old"]["speed"] == 1e7, p["old"])
old = toprates.snmp_ports(Client(ifDescr={"1": "e1"}, ifInOctets={"1": 7}, ifOutOctets={"1": 8}))
check("an older device's 32-bit counters", old["e1"]["octets"] == (7, 8) and old["e1"]["up"] is None, old)

print("== a UniFi console")
DEVICES = [{"type": "udm", "mac": "02:00:00:00:00:01", "ip": "10.200.0.1", "name": "Gateway", "state": 1, "port_table": [
                {"port_idx": 1, "name": "Port 1", "ifname": "eth0", "up": True, "speed": 2500, "rx_bytes": 10, "tx_bytes": 20, "rx_bytes-r": 1000.0, "tx_bytes-r": 500, "rx_errors": 1, "tx_errors": 0}]},
           {"type": "usw", "mac": "02:00:00:00:00:02", "ip": "10.200.0.2", "name": "Rack switch", "state": 1, "port_table": [
                {"port_idx": 25, "name": "Uplink", "up": True, "speed": 1000, "rx_bytes": 0, "tx_bytes": 0}, {"port_idx": 3, "name": "Port 3", "up": False, "speed": 0}],
            "lldp_table": [{"local_port_idx": 25, "local_port_name": "sfp_1", "chassis_id": "02:00:00:00:00:01"}]},
           {"type": "uap", "mac": "02:00:00:00:00:03", "ip": "10.200.0.3", "name": "Lobby AP", "state": 0}]
got = toprates.unifi_ports(DEVICES, "console", "10.200.0.1")
check("each device by its name, the console's own by its entry's", list(got) == ["console", "Rack switch", "Lobby AP"], list(got))
check("a rate the console gives itself, in bits", (got["console"]["ports"]["port1"]["in"], got["console"]["ports"]["port1"]["out"], got["console"]["ports"]["eth0"]["speed"]) == (8000, 4000, 2.5e9), got["console"])
check("a port goes by the name that the neighbour list has for it too", got["Rack switch"]["ports"]["sfp_1"] is got["Rack switch"]["ports"]["port25"] is got["Rack switch"]["ports"]["uplink"], list(got["Rack switch"]["ports"]))
check("a device the console has lost is down", [d["up"] for d in got.values()] == [True, True, False])
check("nothing but dicts is read", toprates.unifi_ports([None, "x", {"name": "a", "port_table": [None], "lldp_table": ["x"]}], "e") == {"a": {"up": True, "ports": {}}} or "e" in toprates.unifi_ports([None, "x", {"name": "a", "port_table": [None], "lldp_table": ["x"]}], "e"))

print("== rates between readings")
R = toprates.Readings()
def give(t, **devs): R.take({k: (t, {k: {"up": True, "ports": v}}, True, "") for k, v in devs.items()})
sw = lambda i, o, errs=0, up=True: {"gi1/0/1": port(up, 1e9, (i, o), errors=errs)}
link = {"a": "s1", "b": "s2", "a_port": "GigabitEthernet1/0/1", "b_port": "Gi1/0/9", "change": ""}
give(100, s1=sw(0, 0, 5))
r = R.link(link)
check("one reading of counters: the port's state, no rate yet, and a second reading is wanted", r["in"] is None and r["util"] is None and not r["down"] and R.asked["s1"] == (100, True), r)
give(110, s1=sw(1_250_000_000 // 2, 1_250_000, 8))
r = R.link(link)
check("two: the rates, how full, and the new errors", (round(r["in"]), round(r["out"]), round(r["util"]), r["new"]) == (500_000_000, 1_000_000, 50, {"a": 3}) and R.asked["s1"][1] is False, r)
check("in words", toprates.traffic(r) == "500.0 Mbps in, 1.0 Mbps out, 50% of 1.0 Gbps", toprates.traffic(r))
r = R.link({**link, "a": "s2", "b": "s1", "a_port": "Gi1/0/9", "b_port": "Gi1/0/1"})
check("read at the far end only, in and out are still those of the first", (round(r["in"]), round(r["out"])) == (1_000_000, 500_000_000), r)
give(120, s1=sw(10, 10, 0))
r = R.link(link)
check("counters that were cleared give no wild rate and no errors", r["in"] is None and r["new"] == {"a": 0}, r)
give(130, s1=sw(10, 10, 0, up=False)); give(130, s2={"gi1/0/9": port(True, 1e9, rate=(0.0, 0.0))})
check("down when either end says so", R.link(link)["down"])
check("a link nobody read, one that is gone and a group's have no reading", R.link({**link, "a": "x", "b": "y"}) is None and R.link({**link, "change": "gone"}) is None and R.link({**link, "group_link": True}) is None)
give(140, s1={"gi1/0/1": port(True, 1e9, rate=(4e8, 0.0)), "gi1/0/2": port(True, 1e9, rate=(4e8, 0.0)), "gi1/0/3": port(False, 1e9)}, s2={})
po = {**link, "channel": True, "a_port": "Po1", "members": [("Gi1/0/1", ""), ("Gi1/0/2", ""), ("Gi1/0/3", "")]}
r = R.link(po)
check("a Port-Channel is its members that are up, together", (r["in"], r["speed"], round(r["util"]), r["down"], r["part"]) == (8e8, 2e9, 40, False, True), r)
give(150, r1={"vlan10": port(True, 1e9, rate=(1e6, 2e6))})
r = R.link({"a": "10.20.10.0/24", "b": "r1", "net": True, "of": "r1", "interface": "Vlan10", "a_port": "Vlan10", "b_port": "", "change": ""})
check("on Layer 3, the interface of the router that told of the network", r and (r["in"], r["out"]) == (2e6, 1e6), r)
R.take({"s1": (160, None, False, "timed out"), "r1": (160, None, True, "login refused")})
check("a device that does not answer is down; one that answers but could not be read is not", R.down("s1") and not R.down("r1") and R.errors == {"s1": "timed out", "r1": "login refused"} and R.link(link) is None or R.link(link)["new"].keys() == {"b"}, (R.now, R.errors))
check("how full: the limits of Interface utilization", [toprates.band(u, db.get_thresholds()) for u in (0, 69.9, 70, 89, 90, 140)] == [0, 0, 1, 1, 2, 2])

print("== who is asked when")
dev("s1"); dev("s2"); dev("fw", "fortinet", "")
devs = {d["name"]: d for d in topology.devices()}
check("SSH is slow, an API is not", (toprates.how(devs["s1"]), toprates.how(devs["fw"]), toprates.how({"vendor": "unifi"}), toprates.how({"vendor": "unifi_network"})) == ("ssh", "", "login", ""))
R = toprates.Readings(); R.asked = {"s1": (1000, False), "s2": (1000, True), "fw": (1000, False)}
names = lambda t: sorted(d["name"] for d in R.due(devs.values(), t))
check("each round but the SSH devices, unless they need a second reading", names(1030) == ["fw", "s2"] and names(1300) == ["fw", "s1", "s2"], (names(1030), names(1300)))
from core import reach
reads = {"s1": {"s1": {"up": True, "ports": {}}}}
def fake_read(d):
    if d["name"] not in reads: raise ValueError("password=hunter2 refused")
    return reads[d["name"]]
real_read, toprates.read = toprates.read, fake_read
reach.probe = lambda d, host=None, port=None, timeout=5: reach.Probe("down" if d["name"] == "s2" else "answered", 22, 1.0, False)
a = toprates.Readings.ask(list(devs.values()))
check("one that fails is tried for an answer, the others are read", a["s1"][1] == reads["s1"] and (a["s2"][1], a["s2"][2]) == (None, False) and a["fw"][2] is True, a)
toprates.read = real_read

print("== the map")
from PySide6.QtWidgets import QApplication
app = QApplication.instance() or QApplication([])
from ui import topology as page
topology.remember(cable("s1", "Gi1/0/1", "s2", "Gi1/0/9") + cable("s1", "Gi1/0/2", "fw", "port1"))
P = page.TopologyTab(); P.resize(1400, 900); P.show(); app.processEvents()
line = lambda a, b: next(e for e in P.l2.lines if {e.link["a"], e.link["b"]} == {a, b})
legend = lambda: [w.text() for w in P.l2.findChildren(page.LegendKey) if not w.isHidden()]
before = line("s1", "s2")._pen().color().name()
rounds = []
def fake_ask(devices, workers=6):
    rounds.append(sorted(d["name"] for d in devices)); return ANSWER
toprates.Readings.ask = staticmethod(fake_ask)
def P_(up=True, rate=(0.0, 0.0), errors=0): return port(up, 1e9, rate=rate, errors=errors)
ANSWER = {"s1": (100, {"s1": {"up": True, "ports": {"gi1/0/1": P_(rate=(9.5e8, 1e6)), "gi1/0/2": P_(rate=(1e6, 1e6))}}}, True, ""), "fw": (100, None, True, "HTTP 403")}
P.live.setChecked(True)
P.live_worker.wait(5000)
for _ in range(10): app.processEvents(); time.sleep(.01)
check("Live asks the devices on the map", rounds == [["fw", "s1", "s2"]], rounds)
check("a full link in the colour and width of its band, a quiet one in the other's", (line("s1", "s2")._pen().color().name().upper(), line("s1", "s2")._pen().widthF()) == page.LOAD[2] and line("s1", "fw")._pen().color().name().upper() == page.LOAD[0][0])
check("the legend says what the colours are", {"Under 70% full", "From 70%", "From 90%", "Down now", "Not read"} <= set(legend()) and "One-way" not in legend(), legend())
check("the line under Checks counts and says who was not read", "2 of 2 links read" in P.live_line.text() and "fw (HTTP 403)" in P.live_line.text() and "Down" not in P.live_line.text(), P.live_line.text())
check("...and there will be another round", P.live_timer.isActive() and P.live_timer.interval() == toprates.EVERY * 1000)
P.select_link(line("s1", "s2").link, "l2")
words = lambda: " | ".join(w.text() for w in P.l2.card.findChildren(page.QLabel) if not w.isHidden())
check("a link's card says what runs over it", "950.0 Mbps in, 1.0 Mbps out, 95% of 1.0 Gbps" in words() and "New errors" not in words(), words())
ANSWER = {"s1": (130, {"s1": {"up": True, "ports": {"gi1/0/1": P_(up=False, errors=4), "gi1/0/2": P_()}}}, True, ""), "s2": (130, None, False, "timed out")}
P._live_read(P.readings, ANSWER)
check("a link that goes down is red and dotted without a discovery, a device's dot says FAIL", line("s1", "s2")._pen().color().name().upper() == page.DOWN.upper() and P.l2.boxes["s2"].status == "FAIL" and "Down now: s2; s1 to s2" in P.live_line.text(), P.live_line.text())
check("the open card follows", "| down |" in words() and "4 at s1" in words(), words())
P.redraw()
check("a redraw keeps it", P.l2.boxes["s2"].status == "FAIL" and line("s1", "s2").live["down"])
stale = P.readings
P.live.setChecked(False)
check("off: the map as it was", line("s1", "s2")._pen().color().name() == before and P.l2.boxes["s2"].status != "FAIL" and P.live_line.isHidden() and not P.live_timer.isActive() and "Down now" not in legend())
P._live_read(stale, ANSWER)
check("a round that comes back after that changes nothing", P.readings is None and P.live_line.isHidden() and not P.live_timer.isActive())
P.live.setChecked(True); P.live_worker.wait(5000); n = len(rounds); P.hide(); P._ask_live()
check("nobody is asked while the map is out of sight", len(rounds) == n and P.live_timer.isActive())
P.reset_view()
check("another organization starts with it off", not P.live.isChecked() and P.readings is None)

print(f"\n{ok} passed, {bad} failed"); sys.exit(1 if bad else 0)
