# Run directly (python tests/test_x.py) or all together (python tests/run_all.py).
# What is taken out of a copy of the map that is safe to share (core/shareable.py).
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
from core.shareable import Share
s = Share(["sw1.branch.example.com", "vpn.example.com", "nas.local"])
print("== addresses")
check("a public address is a number, the same one each time", s.text("8.8.8.8") == "public 1" and s.text("1.1.1.1") == "public 2" and s.text("to 8.8.8.8, up") == "to public 1, up", s.text("to 8.8.8.8, up"))
check("private, shared, link-local and example ones stay", all(s.text(x) == x for x in ("10.1.2.3", "192.168.1.1/24", "172.16.0.1", "100.64.1.1", "169.254.1.1", "127.0.0.1", "0.0.0.0/0", "224.0.0.5", "255.255.255.0")))
check("a public network keeps its size", s.text("9.9.9.0/29") == "public 3/29", s.text("9.9.9.0/29"))
check("IPv6 too", s.text("2606:4700::1111/64 up") == "public 4/64 up" and s.text("fe80::1") == "fe80::1" and s.text("fd00:1::1") == "fd00:1::1", s.text("2606:4700::1111/64 up"))
check("an IPv6 address written long is the same one", s.text("2606:4700:0:0:0:0:0:1111") == "public 4")
check("a MAC address, a version or a port is no address", all(s.text(x) == x for x in ("aa:00:00:00:00:01", "17.12.4", "Gi1/0/1", "15.2(7)E3", "1.1", "12:30:45", "ge-0/0/1.100", "Te1/1/1", "eth0.20", "8.8.8.8.8", "999.1.1.1")), [s.text(x) for x in ("8.8.8.8.8", "12:30:45", "17.12.4")])
print("== names")
check("a device keeps its own name and loses its domain", s.text("sw1.branch.example.com") == "sw1" and s.text("vpn.example.com") == "vpn" and s.text("nas.local") == "nas", s.text("nas.local"))
check("a domain on its own is a number", s.text("example.com") == "domain 1" and s.text("Trust example.com") == "Trust domain 1", s.text("example.com"))
check("...also one that only the devices' names gave away", s.text("branch.example.com") in ("branch", "domain 2"), s.text("branch.example.com"))
check("an e-mail address goes whole", s.text("ann.lee@example.com") == "user 1", s.text("ann.lee@example.com"))
check("names with a point that are no domain stay", all(s.text(x) == x for x in ("st0.1", "vmbr0.20", "Port 5", "U6-Pro", "3 VMs, 1 container", "v1.0.2", "ae0.0", "VLANs 10, 20", "Inc.", "e.g. this")), [s.text(x) for x in ("st0.1", "Inc.", "e.g. this")])
check("a public AS number says whose network it is; a private one does not", s.text("AS 3356") == "AS hidden" and s.text("BGP AS 65001") == "BGP AS 65001" and s.text("AS 4200000001") == "AS 4200000001", s.text("AS 3356"))
check("nothing is left where there was nothing", s.text("") == "" and s.text(None) == "")
print("== what was taken out")
check("it says how much", s.said() == "4 public addresses, 3 domain names, 1 e-mail address and 1 AS number" , s.said())
check("...or that there was nothing", Share([]).said() == "")
print(f"{ok} passed, {bad} failed")
_sys.exit(1 if bad else 0)
