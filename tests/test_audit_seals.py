# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
#
# The audit log: every entry sealed to the one before it, what a change or removal looks like, old entries expiring, organizations merged,
# an upgrade, several programs writing at once, entries that could not be written, and the copy sent to a syslog server (UDP, TCP, TLS).
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
_os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import json, os, re, socket, ssl, subprocess, sys, threading, time
from datetime import datetime, timedelta, timezone
SP = os.environ["SP"]; os.environ.setdefault("NETCHECK_DB", os.path.join(SP, f"seal{int(time.time())}.db")); os.environ["APPDATA"] = SP
import keyring
keyring.set_password = lambda *a: None
keyring.get_password = lambda *a: None
from core import audit, auditsend, db, orgs
if len(sys.argv) > 1 and sys.argv[1] == "write":                 # another program adding entries at the same time (see below)
    for i in range(60): assert audit.log("race", f"{sys.argv[2]}-{i}")
    sys.exit(0)
db.init()

ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)
def sql(q, *a):
    with db.connect() as c: return [tuple(r) for r in c.execute(q, a).fetchall()]
def until(cond, seconds=8):
    end = time.time() + seconds
    while time.time() < end and not cond(): time.sleep(0.05)
    return cond()

print("== sealed")
v = audit.verify(); check("an empty log is fine", v.fine and v.entries == 0, v)
for i in range(6): audit.log("thing done", f"number {i} \u2013 caf\u00e9")
v = audit.verify(); check("six entries, every seal in place", v.fine and v.entries == 6 and len(v.head) == 64, v)
check("the list the page shows has no seals in it", set(audit.recent(1)[0]) == {"id", "at", "actor", "action", "detail", "org"}, audit.recent(1))
kind, text = audit.said({0: v}); check("said plainly", kind == "ok" and text.startswith("6 entries are as they were written. None was changed or removed.") and v.head[:16] in text, text)

print("== what gives a change away")
def undone(name, q, args, expect):
    """Change the file by hand, look, and put it back."""
    keep, chain = sql("SELECT id, at, actor, action, detail, seal FROM audit"), sql("SELECT start, head, sent FROM audit_chain")[0]
    sql(q, *args); got = audit.verify(); check(name, expect(got) and not got.fine, got)
    with db.connect() as c:
        c.execute("DELETE FROM audit"); c.executemany("INSERT INTO audit(id, at, actor, action, detail, seal) VALUES(?,?,?,?,?,?)", keep)
        c.execute("UPDATE audit_chain SET start=?, head=?, sent=?", chain)
    return got
ids = [r[0] for r in sql("SELECT id FROM audit ORDER BY id")]
for col in ("at", "actor", "action", "detail"):
    undone(f"another {col}", f"UPDATE audit SET {col}='x' WHERE id=?", (ids[2],), lambda g: len(g.broken) == 1 and not g.cut)
got = undone("an entry taken out of the middle", "DELETE FROM audit WHERE id=?", (ids[2],), lambda g: len(g.broken) == 1 and not g.cut)
check("...is said, with the time", audit.said({0: got})[0] == "fail" and "was changed or removed" in audit.said({0: got})[1], audit.said({0: got}))
undone("the oldest taken out", "DELETE FROM audit WHERE id=?", (ids[0],), lambda g: len(g.broken) == 1)
got = undone("the newest taken out", "DELETE FROM audit WHERE id=?", (ids[-1],), lambda g: g.cut and not g.broken)
check("...is said", audit.said({0: got}) == ("fail", "The newest entries were removed."), audit.said({0: got}))
undone("all of them taken out", "DELETE FROM audit", (), lambda g: g.cut)
undone("two swapped", "UPDATE audit SET detail = CASE id WHEN ? THEN 'number 2 \u2013 caf\u00e9' ELSE 'number 1 \u2013 caf\u00e9' END WHERE id IN (?, ?)", (ids[1], ids[1], ids[2]), lambda g: len(g.broken) == 2)
got = undone("one put in by hand", "INSERT INTO audit(at, actor, action, detail) VALUES('2020-01-01 00:00:00', 'x', 'y', 'z')", (), lambda g: g.unsealed == 1 and not g.broken and not g.cut)
check("...is a warning: an older Toner writes them so too", audit.said({0: got})[0] == "warn" and "1 entry has no seal" in audit.said({0: got})[1], audit.said({0: got}))
check("and put back, all is well", audit.verify().fine)

print("== old entries expire")
old = (datetime.now() - timedelta(days=400)).strftime("%Y-%m-%d %H:%M:%S")
other = orgs.create("Acme", "ACM") if hasattr(orgs, "create") else None
with db.within(other):
    with db.connect() as c:
        for i in range(3): audit.write(c, old, "me", "long ago", str(i))
    audit.log("recent", "kept"); audit.purge(365); v = audit.verify()
    check("the old ones go, and what is left still checks", v.fine and [r["detail"] for r in audit.recent() if r["action"] in ("long ago", "recent")] == ["kept"], (v, audit.recent()))
    audit.purge(-1); v = audit.verify(); check("with every one gone too", v.fine and v.entries == 0, v)
    audit.log("after", "all that"); check("...and the next one follows on", audit.verify().fine and audit.verify().entries == 1)
    with db.connect() as c: audit.write(c, old, "me", "moved here", "from another organization")
    audit.purge(365); v = audit.verify(); check("an old one behind a newer one stays until that goes", v.fine and v.entries == 2, v)

print("== an organization's entries moved to Global")
n = audit.verify().entries
orgs.remove(other, move_to=0)
v = audit.verify(); check("they are sealed again after Global's own", v.fine and v.entries >= n + 2 and any(r["action"] == "moved here" and r["actor"] == "me" and r["at"] == old for r in audit.recent()), v)

print("== several programs at once")
procs = [subprocess.Popen([sys.executable, os.path.abspath(__file__), "write", str(i)], env=dict(os.environ)) for i in range(3)]
threads_ = [threading.Thread(target=lambda k=k: [audit.log("race", f"t{k}-{i}") for i in range(60)]) for k in range(3)]
for t in threads_: t.start()
for t in threads_: t.join()
codes = [p.wait(60) for p in procs]
v = audit.verify(); check("360 entries from three programs and three threads: one unbroken list", codes == [0, 0, 0] and v.fine and len(sql("SELECT 1 FROM audit WHERE action='race'")) == 360, (codes, v))

print("== inside another transaction")
try:
    with db.connect() as c:
        c.execute("UPDATE audit_chain SET sent = sent"); audit.log("undone", "with the rest"); raise KeyError
except KeyError: pass
check("an entry undone with the transaction around it takes its seal along", audit.verify().fine and not sql("SELECT 1 FROM audit WHERE action='undone'"))

print("== entries that could not be written")
real = audit.write
def full(*a): raise db.sqlite3.OperationalError("database or disk is full")
audit.write = full; said = [audit.log("lost", "1"), audit.log("lost", "2")]; audit.write = real
check("say so to their caller", said == [False, False])
audit.log("found", "again"); two = [(r["actor"], r["action"], r["detail"]) for r in audit.recent(2)]
check("the next one says how many are missing", two[0][1:] == ("found", "again") and two[1][:2] == ("Toner", "audit entries missing") and two[1][2].startswith("2 could not"), two)
audit.log("found", "once more"); check("...once", audit.recent(2)[1]["detail"] == "again" and audit.verify().fine)

print("== an upgrade")
with db.connect() as c:
    c.execute("DROP TABLE audit_chain"); c.execute("ALTER TABLE audit DROP COLUMN seal"); c.execute("PRAGMA user_version = 21")
n = sql("SELECT COUNT(*) FROM audit")[0][0]
db.init(); v = audit.verify(); check("every entry already there gets its seal", v.fine and v.entries == n and db.schema_version() >= 22, v)
check("...and counts as sent: a syslog server switched on later isn't flooded", sql("SELECT sent FROM audit_chain")[0][0] == sql("SELECT MAX(id) FROM audit")[0][0])
db.init(); check("doing it twice changes nothing", audit.verify() == v)

print("== a copy on a syslog server")
auditsend.RETRY, auditsend.SETTLE = 0.3, 0.05
LINE = re.compile(rb"^<110>1 (\S+) (\S+) Toner (\d+) audit - (\{.*\})$")
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.bind(("127.0.0.1", 0)); got = []
threading.Thread(target=lambda: [got.append(udp.recv(65535)) for _ in iter(int, 1)], daemon=True).start()
bodies = lambda: [json.loads(LINE.match(x).group(4)) for x in got]
audit.log("before", "forwarding"); auditsend.save({"on": True, "host": "127.0.0.1", "port": udp.getsockname()[1], "kind": "udp"})
audit.log("first", "caf\u00e9\nsecond line"); until(lambda: len(got) >= 2)
b = bodies(); check("UDP: each entry as an RFC 5424 line with its seal and the one before", [x["action"] for x in b] == ["audit log forwarding changed", "first"] and b[1]["before"] == b[0]["seal"] and b[1]["detail"] == "caf\u00e9\nsecond line"
      and b[1]["organization"] == db.org_name(0) and all(b"\n" not in x for x in got) and datetime.fromisoformat(LINE.match(got[0]).group(1).decode()).tzinfo, got)
check("what the server holds can be checked against the list", all(audit.seal(x["before"], x["at"], x["actor"], x["action"], x["detail"]) == x["seal"] for x in b))
acme = orgs.create("Acme2", "AC2")
with db.within(acme): audit.log("in acme2", "x")
until(lambda: any(x["action"] == "in acme2" for x in bodies())); check("an organization's entries go too, with its name", [x["organization"] for x in bodies() if x["action"] == "in acme2"] == ["Acme2"], bodies()[-3:])

class Server:
    """A TCP or TLS syslog server that keeps what it is sent."""
    def __init__(self, port=0, context=None):
        self.s = socket.create_server(("127.0.0.1", port)); self.port, self.lines, self.context = self.s.getsockname()[1], [], context
        threading.Thread(target=self.run, daemon=True).start()
    def run(self):
        while True:
            try: c, _ = self.s.accept()
            except OSError: return
            try:
                if self.context: c = self.context.wrap_socket(c, server_side=True)
                data = b""
                while chunk := c.recv(65536): data += chunk
                while data:
                    n, _, data = data.partition(b" "); self.lines.append(data[:int(n)]); data = data[int(n):]
            except OSError: pass
            finally: c.close()
    actions = property(lambda self: [json.loads(LINE.match(x).group(4))["action"] for x in self.lines])
tcp = Server(); auditsend.save({"on": True, "host": "127.0.0.1", "port": tcp.port, "kind": "tcp"})
check("TCP: another server, and the old one is told", until(lambda: "audit log forwarding changed" in tcp.actions) and until(lambda: bodies()[-1]["action"] == "audit log forwarding changed"), (tcp.actions, bodies()[-1]))
try: tcp.s.shutdown(socket.SHUT_RDWR)                          # (Linux: a close alone leaves the waiting accept() taking one more)
except OSError: pass
tcp.s.close(); time.sleep(0.2)
for i in range(3): audit.log("while away", str(i))
check("the server is away: the reason is kept, nothing is lost here", until(lambda: auditsend.problem != "") and audit.verify().fine, auditsend.problem)
tcp2 = Server(tcp.port)
check("...and when it is back they arrive, once and in order", until(lambda: tcp2.actions.count("while away") == 3) and [json.loads(LINE.match(x).group(4))["detail"] for x in tcp2.lines if b"while away" in x] == ["0", "1", "2"] and until(lambda: auditsend.problem == ""), (tcp2.actions, auditsend.problem))
with db.connect() as c: c.execute("DELETE FROM audit WHERE id = (SELECT MAX(id) FROM audit)")
audit.log("after a removal", ""); check("an entry that takes a removed one's number is sent all the same", until(lambda: "after a removal" in tcp2.actions), tcp2.actions)

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
import ipaddress
k = ec.generate_private_key(ec.SECP256R1()); name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "syslog")]); now = datetime.now(timezone.utc)
crt = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key()).serial_number(1).not_valid_before(now - timedelta(1)).not_valid_after(now + timedelta(9))
       .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False).add_extension(x509.BasicConstraints(True, None), True).sign(k, hashes.SHA256()))
pem = os.path.join(SP, "syslog.pem")
with open(pem, "wb") as f: f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()) + crt.public_bytes(serialization.Encoding.PEM))
sc = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sc.load_cert_chain(pem); tls = Server(context=sc)
cfg = {"on": True, "host": "127.0.0.1", "port": tls.port, "kind": "tls"}
check("TLS: a certificate nobody vouches for is refused, and nothing is sent", "certificate was not trusted" in auditsend.test(cfg) and not tls.lines, auditsend.test(cfg))
trusting = ssl.create_default_context(cafile=pem); auditsend.send(cfg, [auditsend.line({"at": "", "action": "hello"})], trusting)
check("...one that is trusted gets the line", until(lambda: tls.actions == ["hello"]), tls.lines)
check("a test says why it failed", auditsend.test({"host": "127.0.0.1", "port": 1, "kind": "tcp"}) != "" and auditsend.test({"host": "no-such-host.invalid", "port": 1, "kind": "udp"}) == "No server was found under that name.")
auditsend.save({"on": False, "host": "127.0.0.1", "port": tcp.port, "kind": "tcp"})
check("switched off: the server's last line says so, and so does the log", until(lambda: tcp2.lines and json.loads(LINE.match(tcp2.lines[-1]).group(4))["detail"] == "off") and audit.recent(1)[0]["detail"] == "off", tcp2.lines[-1:])
n = len(tcp2.lines); audit.log("quiet", ""); time.sleep(0.4); check("...and nothing more goes out", len(tcp2.lines) == n)

print("== the page")
from PySide6.QtWidgets import QApplication
app = QApplication([])
import app as A
A.apply_look(app)
from ui.settings_pages.checks import AuditPage
from ui import auditforward
def pump(cond, n=300):
    for _ in range(n):
        app.processEvents(); time.sleep(0.02)
        if cond(): return True
    return bool(cond())
pg = AuditPage(); pg.load(); pg.check()
check("Check for changes: Acme2's file is looked at too; the entry removed by hand above is found", pump(lambda: pg.check_btn.isEnabled()) and pg.said.kind == "fail" and "was changed or removed" in pg.said.text.text(), pg.said.text.text())
db.set_home(acme); pg.load(); pg.check()
check("in an organization: its own only, and all is well", pump(lambda: pg.check_btn.isEnabled()) and pg.said.kind == "ok" and pg.forward_btn.isHidden(), pg.said.text.text())
db.set_home(0); pg.load(); check("Send to syslog... is Global's", not pg.forward_btn.isHidden() and pg.forward_btn.isEnabled())
d = auditforward.ForwardDialog(); d.on.setChecked(True); d.host.setText(""); d.save()
check("no server: not saved, and said", "Enter the server" in d.result.text() and not auditsend.settings()["on"])
d.kind.setCurrentIndex(d.kind.findData("udp")); d.port.setValue(514); d.kind.setCurrentIndex(d.kind.findData("tls")); check("the usual port follows the protocol", d.port.value() == 6514)
d.port.setValue(7000); d.kind.setCurrentIndex(d.kind.findData("tcp")); check("...a port that was typed stays", d.port.value() == 7000)
d.host.setText("127.0.0.1"); d.port.setValue(tcp.port); d.test()
check("Send a test line", pump(lambda: d.test_btn.isEnabled()) and d.result.text() == "Sent." and tcp2.actions[-1] == "test", (d.result.text(), tcp2.actions[-1]))
d.save(); check("saved", auditsend.settings() == {"on": True, "host": "127.0.0.1", "port": tcp.port, "kind": "tcp"} and audit.recent(1)[0]["detail"] == f"TCP to 127.0.0.1:{tcp.port}")
auditsend.problem = "The server did not answer."; pg.load(); check("the page says when entries are waiting", pg.said.kind == "warn" and "are waiting" in pg.said.text.text(), pg.said.text.text())
auditsend.save({"on": False, "host": "", "port": 514, "kind": "udp"})

print(f"\n{ok} passed, {bad} failed")
sys.stdout.flush(); os._exit(1 if bad else 0)
