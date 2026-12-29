# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched. The receiver listens on 127.0.0.1.
# Whether Windows Firewall keeps the agents' reports out: how its rules are read (core/winfirewall.py) and what Settings > Agents says.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import os, socket, sys, time
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "wall%d.db" % int(time.time()))
os.environ["APPDATA"] = _tmp.mkdtemp(prefix="netcheck_appdata_")
import keyring
STORE = {}
keyring.set_password = lambda s, u, p: STORE.__setitem__((s, u), p)
keyring.get_password = lambda s, u: STORE.get((s, u))
keyring.delete_password = lambda s, u: STORE.pop((s, u), None)
from core import agents, db, platforms, winfirewall as W
db.init()

ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)

PY = r"C:\Users\Pat Example\AppData\Local\Programs\Python\Python313\python.exe"
def net(name="Office 2", kind=0, gateway=True): return {"name": name, "kind": kind, "gateway": gateway}
def rule(allow=True, kinds=W.PRIVATE, ports="*", program=PY, **kw):
    return {"name": "python.exe", "allow": allow, "kinds": kinds, "ports": ports, "program": program, "service": "", "remote": "*", **kw}
def state(rules=(), networks=None, **kinds):
    return {"program": PY, "networks": networks or [net()], "rules": list(rules),
            "kinds": {str(k): {"on": True, "all": False, "open": False, **kinds.get(W.NAMES[k], {})} for k in (1, 2, 4)}}
why = lambda s, port=8750: (W.blocked(s, port) or {}).get("why")

print("== the rules")
found = W.blocked(state([rule()]), 8750)
check("a public network and a rule for private ones: the port is shut there", found == {"why": "none", "networks": [("Office 2", "public")]}, found)
check("on a private network the same rule lets them in", why(state([rule()], [net(kind=1)])) is None)
check("a rule for the port, for every kind of network, lets them in", why(state([rule(), rule(kinds=0x7FFFFFFF, ports="8750", program="")])) is None)
check("ports are read as lists and ranges", why(state([rule(kinds=4, ports="80,8000-9000")])) is None and why(state([rule(kinds=4, ports="80,443")])) == "none" and why(state([rule(kinds=4, ports="RPC")])) == "none")
check("another program's rule, and a service's, let nothing in here", why(state([rule(kinds=4, program=r"C:\other.exe"), rule(kinds=4, program="", service="W3SVC")])) == "none")
check("the program's path is compared as Windows does", why(state([rule(kinds=4, program=PY.upper().replace("\\", "/"))])) is None)
check("a rule that blocks wins over one that allows, and is named", why(state([rule(kinds=4), rule(allow=False, kinds=4, name="No python")])) == "rule: No python")
check("one that blocks only some addresses is not blamed", why(state([rule(kinds=4), rule(allow=False, kinds=4, remote="203.0.113.0/24")])) is None)
check("a firewall that is off, or lets in what no rule names, shuts nothing out", why(state(public={"on": False})) is None and why(state(public={"open": True})) is None)
check("one that blocks everything does, whatever the rules say", why(state([rule(kinds=4)], public={"all": True})) == "all")
vm = net("Unidentified network", 0, gateway=False)
check("VMware's and WSL's own networks do not count", why(state([rule()], [net(kind=1), vm])) is None)
check("...unless there is no other (a network with no way out)", why(state([rule()], [vm])) == "none")
check("a computer on no network has nothing to say", W.blocked({**state(), "networks": []}, 8750) is None)

if platforms.WINDOWS:
    s = W.read(timeout=90)
    check("Windows' own firewall can be read", set(s["kinds"]) == {"1", "2", "4"} and isinstance(s["rules"], list) and isinstance(s["networks"], list) and s["program"].lower().endswith(".exe"), str(s)[:300])
    print("      here:", W.blocked(s, 8750), len(s["rules"]), "rules")

print("== Settings > Agents")
from PySide6.QtWidgets import QApplication
app = QApplication([])
from ui import theme
theme.apply(app)
from ui.settings import SettingsTab
db.set_setting("agent_enabled", True); db.set_setting("agent_port", 0); db.set_setting("agent_bind", "127.0.0.1"); agents.apply()
port = agents.status()["port"]
looks, answer = [], [W.blocked(state([rule()]), 8750)]
W.check = lambda p: (looks.append(p), answer[0])[1]
import ui.firewallcheck as F
F.WINDOWS = True
tab = SettingsTab(); page = next(p for p in tab.pages if p.title == "Agents"); tab.resize(1300, 800); tab.show()
def settle(until=lambda: page.wall.worker is None):
    end = time.time() + 10
    while time.time() < end:
        app.processEvents(); time.sleep(0.01)
        if until(): break
    app.processEvents()
tab.select_page("Agents"); settle()
check("a receiver for this computer alone needs no firewall rule, so none is looked for", not looks and page.banner.kind == "ok", (looks, page.banner.text.text()))
tab.select_page("General"); agents.local_only = lambda: False
settle(); check("nothing is looked at while the page is not open", not looks)
tab.select_page("Agents"); settle()
said = page.banner.text.text()
check("a network the reports can't come in from is said, as likely, with its name", page.banner.kind == "warn" and "probably" in said and "Office 2 (a public network)" in said, said)
page.banner.buttons[0].click()
check("the command that lets them in is there to copy, for the port in use", app.clipboard().text() == W.allow_command(port) and f"-LocalPort {port} " in app.clipboard().text(), app.clipboard().text())
tab.select_page("General"); tab.select_page("Agents"); settle()
check("opening the page again soon does not look again", looks == [port], looks)
page.banner.buttons[-1].click()
check("Check again says that it is looking", not page.banner.buttons[-1].isEnabled() and page.banner.buttons[-1].text() == "Checking...")
settle(); check("the same answer brings its buttons back", len(looks) == 2 and [b.text() for b in page.banner.buttons] == ["Copy command", "Check again"] and page.banner.buttons[-1].isEnabled())
answer[0] = {"why": "rule: No python", "networks": [("Office 2", "public")]}
page.banner.buttons[-1].click(); settle()
check("a rule that blocks is named; adding one would not help, so no command is offered", "'No python'" in page.banner.text.text() and [b.text() for b in page.banner.buttons] == ["Check again"], page.banner.text.text())
agents._receiver.reached = time.monotonic(); page.refresh()
check("another computer that got through proves the way is open", page.banner.kind == "ok", page.banner.text.text())
agents._receiver.reached = None; page.refresh(); was = page.banner.kind
answer[0] = None; page.banner.buttons[-1].click(); settle()
check("once the rule is there, the warning goes", was == "warn" and page.banner.kind == "ok" and not page.banner.buttons, page.banner.text.text())
def broken(p): raise RuntimeError("PowerShell is not allowed here")
W.check = broken; page.wall.look(again=True); settle()
check("a firewall that can't be read is not blamed", page.banner.kind == "ok")
agents.tally = lambda: {"agents": 3, "silent": 1, "old_scripts": 0}; page.refresh()
check("a silent computer is not counted as reporting too", "2 computers reporting, 1 silent" in page.banner.text.text(), page.banner.text.text())

print("== who connected")
srv = agents._receiver.httpd
class _Conn:                                                 # a connection from another computer: what the server looks at
    def getsockname(self): return ("192.0.2.10", port)
agents._slots.acquire()                                      # (process_request takes one of its own and gives it back below)
import http.server
was, http.server.ThreadingHTTPServer.process_request = http.server.ThreadingHTTPServer.process_request, lambda *a: None
srv.process_request(_Conn(), ("192.0.2.10", 50000)); own = agents.reached(5)
srv.process_request(_Conn(), ("192.0.2.77", 50000)); other = agents.reached(5)
http.server.ThreadingHTTPServer.process_request = was
check("this computer's own agent proves nothing, another computer does", not own and other)
socket.create_connection(("127.0.0.1", port), 5).close()
agents.stop()
check("and a receiver that stopped has heard from nobody", not agents.reached(5))

print(f"\n{ok} passed, {bad} failed"); sys.exit(1 if bad else 0)
