# Run directly (python tests/test_x.py) or all together (python tests/run_all.py). Each test builds its own
# throw-away database and uses a fake credential store, so nothing on this computer is touched.
# An agent's token starts with its organization's number, so a report opens that organization's file and no other. Tokens from
# before that are replaced as their agents report, a moved computer keeps reporting, and scripts that cannot take a new token
# keep working.
import os as _os, sys as _sys, tempfile as _tmp
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_os.environ.setdefault("SP", _tmp.mkdtemp(prefix="netcheck_test_"))
import os, time, json, ssl, urllib.request, urllib.error
from datetime import datetime, timedelta, timezone
SP = os.environ["SP"]; os.environ["NETCHECK_DB"] = os.path.join(SP, "tok%d.db" % int(time.time())); os.environ["APPDATA"] = SP
import keyring
STORE = {}
keyring.set_password = lambda s, u, p: STORE.__setitem__((s, u), p)
keyring.get_password = lambda s, u: STORE.get((s, u))
keyring.delete_password = lambda s, u: STORE.pop((s, u), None)
from core import agents, db, orgs
db.init()
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print("  ok  ", name)
    else: bad += 1; print("  FAIL", name, extra)

def dev(name, org):
    with db.within(org):
        db.save_device({"name": name, "vendor": "windows", "host": name, "port": 0, "platform": "agent", "username": "", "site": "default",
                        "verify_ssl": 0, "ha_expected": 0, "enabled": 1, "location": "", "details": "", "folder_id": None, "tags": "",
                        "fields": "", "profile_id": None})
def row(name, org):
    with db.within(org), db.connect() as c:
        r = c.execute("SELECT * FROM agent_reports WHERE device=?", (name,)).fetchone()
        return dict(r) if r else None
def put(name, org, **cols):
    with db.within(org), db.connect() as c:
        c.execute("UPDATE agent_reports SET " + ", ".join(k + "=?" for k in cols) + " WHERE device=?", (*cols.values(), name))
def old_token(name, org, text):
    """A computer whose agent has a token from before tokens had a number."""
    dev(name, org)
    with db.within(org):
        db.set_secret(db.secret_name(name, "agent"), text)
        with db.connect() as c:
            c.execute("INSERT INTO agent_reports(device, token_hash, issued_at) VALUES(?,?,?)", (name, agents._hash(text), agents._now()))
    return text
def notes(org):
    with db.within(org), db.connect() as c:
        return {r["token_hash"]: r["org"] for r in c.execute("SELECT token_hash, org FROM agent_moved")}
def device(name, org):
    return next(d for d in db.list_devices() if d["name"] == name and d["org"] == org)
def ago(**kw):
    return (datetime.now(timezone.utc) - timedelta(**kw)).isoformat(timespec="seconds")
class opened:
    """Which organizations' files are opened inside the block."""
    def __enter__(self):
        self.real, self.seen = db.connect, set()
        def spy():
            self.seen.add(db.target())
            return self.real()
        db.connect = spy
        return self.seen
    def __exit__(self, *a):
        db.connect = self.real

acme, beta, corp = (orgs.create(n, c) for n, c in (("Acme", "ACME"), ("Beta", "BETA"), ("Corp", "CORP")))

print("== a token starts with its organization's number")
for o in (0, acme, beta):
    dev(f"pc-{o}", o)
with db.within(acme): ta = agents.token_for("pc-%d" % acme); same = agents.token_for("pc-%d" % acme)
with db.within(beta): tb = agents.token_for("pc-%d" % beta)
with db.within(0): tg = agents.token_for("pc-0")
check("each one names its own organization, and Global is 0", [agents.org_in(t) for t in (ta, tb, tg)] == [acme, beta, 0])
check("asking again gives the same token", ta == same)
check("the random part is as long as before", len(ta.split(".", 1)[1]) >= 43)
check("a token from before has no number, whatever it starts with", agents.org_in("123abc-_x") is None and agents.org_in("") is None and agents.org_in("x.y") is None)
with opened() as seen: got = agents.token_owner(tb)
check("only that organization's file is opened to find it", got == (f"pc-{beta}", beta) and seen == {beta}, (got, seen))
with opened() as seen: got = agents.token_owner(tg)
check("Global's is found in Global's", got == ("pc-0", 0) and seen == {0}, (got, seen))
with opened() as seen: got = agents.token_owner(f"{beta}." + ta.split(".", 1)[1])
check("one organization's token is refused when it names another, and only that one is asked", got == ("", None) and seen == {beta}, (got, seen))
check("a token that names no organization is refused, and makes no file", agents.token_owner("999.abc") == ("", None) and not db.org_path(999).exists())
check("an empty one is refused", agents.token_owner("") == ("", None))
orgs.set_archived(acme, True)
check("an archived organization's agents are still let in, as before", agents.token_owner(ta) == (f"pc-{acme}", acme))
orgs.set_archived(acme, False)
with db.within(acme), db.connect() as c:
    plan = " ".join(str(tuple(r)) for sql in ("token_hash=?", "prev_hash=? AND prev_until>''")
                    for r in c.execute("EXPLAIN QUERY PLAN SELECT device FROM agent_reports WHERE " + sql, ("x",)))
check("it is looked up through an index, not by reading every report", plan.count("USING INDEX") == 2 and "SCAN" not in plan, plan)
oa = old_token("old-a", acme, "11tokenFromBefore")
check("a token from before is found by going through the files", agents.token_owner(oa) == ("old-a", acme))

print("== old tokens are replaced as their agents report")
db.set_setting("agent_enabled", True); db.set_setting("agent_port", 0); db.set_setting("agent_bind", "127.0.0.1"); agents.apply()
port = agents.status()["port"]
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def post(token, version=agents.AGENT_VERSION, **data):
    """(status, answer) of one report. version None: a script from before agents said their version."""
    h = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
    if version: h["X-Toner-Agent"] = version
    body = json.dumps({"computer": "PC", "os": "Windows 11", "now": agents._now(), "cpu": 5, **data}).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(f"https://127.0.0.1:{port}/report", data=body, method="POST", headers=h), context=ctx, timeout=15) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read() or b"{}")
GAP, agents.RENEWAL_GAP = agents.RENEWAL_GAP, 0
code, ans = post(ta)
check("an agent with a numbered token is left alone", code == 200 and "token" not in ans, ans)
code, ans = post(oa); na = ans.get("token", "")
check("one with a token from before is given a numbered one", code == 200 and agents.org_in(na) == acme and STORE[("netcheck", f"org{acme}/old-a:agent")] == na)
check("until the new one is used, the old one has no end", row("old-a", acme)["prev_until"] == agents.UNTAKEN and agents.token_owner(oa) == ("old-a", acme))
code, ans = post(oa)
check("the answer was lost: the same new token is given again", code == 200 and ans.get("token") == na)
code, ans = post(na); r = row("old-a", acme)
days = (datetime.fromisoformat(r["prev_until"]) - datetime.now(timezone.utc)).total_seconds() / 86400
check("the first report with the new one starts the old one's week", code == 200 and "token" not in ans and 6.9 < days <= 7, r["prev_until"])
until = r["prev_until"]; time.sleep(1.1); post(na)
check("...once: later reports do not make it longer", row("old-a", acme)["prev_until"] == until)
check("within the week the old one still works, and is given the new one", (lambda a: a[0] == 200 and a[1].get("token") == na)(post(oa)))
put("old-a", acme, prev_until=ago(minutes=1))
check("after it, the old one is refused", post(oa)[0] == 401 and post(na)[0] == 200)

os1 = old_token("script-1", acme, "aScriptsToken")
code, ans = post(os1, version=None)
check("a script that cannot take a token is not given one", code == 200 and "token" not in ans, ans)
check("...and its token has no end", row("script-1", acme)["prev_hash"] == "" and agents.token_owner(os1) == ("script-1", acme))

ov = old_token("vault-1", beta, "whileTheVaultIsShut")
def shut(*a): raise RuntimeError("the vault is locked")
real, keyring.set_password = keyring.set_password, shut
code, ans = post(ov, cpu=77)
keyring.set_password = real
with db.within(beta): kept = agents.latest("vault-1")[0]
check("the vault cannot be written: the report is kept and answered, without a token", code == 200 and "token" not in ans and kept and kept["cpu"] == 77, (code, ans))
code, ans = post(ov); nv = ans.get("token", "")
check("the next report gets one", code == 200 and agents.org_in(nv) == beta)
STORE[("netcheck", f"org{beta}/vault-1:agent")] = f"{beta}.somethingElse"
code, ans = post(ov); nv2 = ans.get("token", "")
check("the vault holds another token than the table: a new one is made, and the one in use goes on working",
      code == 200 and nv2 not in ("", nv, f"{beta}.somethingElse") and agents.token_owner(nv2) == ("vault-1", beta) and agents.token_owner(ov) == ("vault-1", beta))

agents.RENEWAL_GAP = 60
g1, g2 = old_token("gap-1", beta, "gapOne"), old_token("gap-2", beta, "gapTwo")
agents._last_renewal[0] = 0
a1, a2 = post(g1), post(g2)
check("one replacement at a time: the second agent is let in and asked again later", "token" in a1[1] and a2[0] == 200 and "token" not in a2[1], (a1[0], a2[0]))
check("giving the same new token again does not have to wait", post(g1)[1].get("token") == a1[1]["token"])
agents.RENEWAL_GAP = 0
check("...and later it gets its own", agents.org_in(post(g2)[1].get("token", "")) == beta)
check("no more than 10 a second, so the vault stays free for the checks", GAP == 0.1)

print("== computers that move")
def moved(name, src, dst, with_data=True):
    orgs.move_devices([device(name, src)], dst, with_data=with_data)
for i, (src, dst, data) in enumerate(((acme, beta, True), (acme, beta, False), (0, acme, True), (beta, 0, True))):
    n = f"mover-{i}"; dev(n, src)
    with db.within(src): t = agents.token_for(n)
    moved(n, src, dst, data)
    label = f"from {src} to {dst}{'' if data else ', without its data'}"
    check(f"moved {label}: its token still reports, into the new organization", agents.token_owner(t) == (n, dst), agents.token_owner(t))
    code, ans = post(t); t2 = ans.get("token", "")
    check("...and it is given one with the new number", code == 200 and agents.org_in(t2) == dst and post(t2)[0] == 200)
    with opened() as seen: agents.token_owner(t2)
    check("...which opens only the new organization's file", seen == {dst}, seen)
dev("twice", acme)
with db.within(acme): t = agents.token_for("twice")
moved("twice", acme, beta); moved("twice", beta, corp)
check("moved twice before it reported", agents.token_owner(t) == ("twice", corp))
moved("twice", corp, acme)
check("...and back where it started, with no note left there about itself", agents.token_owner(t) == ("twice", acme) and agents._hash(t) not in notes(acme))
check("...so its token needs no replacing", "token" not in post(t)[1])
moved("twice", acme, beta, with_data=False); moved("twice", beta, acme, with_data=False)
check("...the same without its data", agents.token_owner(t) == ("twice", acme) and agents._hash(t) not in notes(acme))
dev("round", acme)
with db.within(acme): t = agents.token_for("round")
moved("round", acme, beta); t2 = post(t)[1]["token"]; moved("round", beta, acme)
check("moved, given a new token, and moved back: both tokens find it", agents.token_owner(t2) == ("round", acme) and agents.token_owner(t) == ("round", acme))
sm = old_token("script-m", acme, "aMovedScript"); moved("script-m", acme, beta)
check("a script from before moves too, and is still not given a token", post(sm, version=None) == (200, {"ok": True}) and agents.token_owner(sm) == ("script-m", beta))

dev("twin", acme); dev("twin", corp)
with db.within(acme): t = agents.token_for("twin")
with db.within(corp): tc = agents.token_for("twin")
moved("twin", acme, beta)
check("a note leads to that one computer: another organization's of the same name keeps its own", agents.token_owner(t) == ("twin", beta) and agents.token_owner(tc) == ("twin", corp))
with db.within(acme): agents.drop_notes()
check("a note still in use stays", notes(acme).get(agents._hash(t)) == beta)
agents.revoke(f"twin@@{beta}")
check("revoked after the move: refused", agents.token_owner(t) == ("", None) and post(t)[0] == 401)
with db.within(acme): agents.drop_notes()
check("...and the note goes", agents._hash(t) not in notes(acme))
dev("gone", acme)
with db.within(acme): t = agents.token_for("gone")
moved("gone", acme, beta); db.delete_device(device("gone", beta)["key"])
agents.forget(f"gone@@{beta}")
check("deleted after the move: refused", post(t)[0] == 401)
agents._last_purge[0] = 0; post(ta)
check("...and the hourly clean-up takes the note away", agents._hash(t) not in notes(acme))

print("== organizations that are removed")
last = orgs.create("Last", "LAST")
dev("left", last)
with db.within(last): t = agents.token_for("left")
orgs.remove(last, move_to=beta)
check("its computers go on reporting where they went", agents.token_owner(t) == ("left", beta))
new = orgs.create("Next", "NEXT")
check("its number is never used again", new > last, (last, new))
check("...so the moved computer's token still finds it", agents.token_owner(t) == ("left", beta) and agents.org_in(post(t)[1].get("token", "")) == beta)
dev("hop", acme); mid = orgs.create("Middle", "MID")
with db.within(acme): t = agents.token_for("hop")
moved("hop", acme, mid); orgs.remove(mid, move_to=corp)
check("a note that leads to a removed organization still finds the computer", agents.token_owner(t) == ("hop", corp))
with db.within(acme): agents.drop_notes()
check("...and is kept while it is needed", agents.token_owner(t) == ("hop", corp))
nx = orgs.create("Nobody", "NOB"); dev("lost", nx)
with db.within(nx): t = agents.token_for("lost")
orgs.remove(nx)
check("removed with its computers: their agents are refused", post(t)[0] == 401 and not db.org_path(nx).exists())
check("the last number stays with this computer", "org_last_id" in db.NOT_PORTABLE and "org_last_id" in db.GLOBAL_ONLY)

print("== sign-up keys")
with db.within(acme):
    db.set_setting("agent_enroll", True); ka = agents.enroll_key()
with db.within(beta):
    db.set_setting("agent_enroll", True)
    STORE[("netcheck", f"org{beta}/service:agent-enroll")] = "aKeyFromBefore"; kb = agents.enroll_key()
check("a new key starts with its organization's number", agents.org_in(ka) == acme and len(ka.split(".", 1)[1]) >= 32)
check("one from before stays as it is, so packages already downloaded work", kb == "aKeyFromBefore")
asked = []
real = keyring.get_password
keyring.get_password = lambda s, u: (asked.append(u), real(s, u))[1]
who = agents.key_owner(ka)
keyring.get_password = real
check("only that organization's key is compared", who == acme and asked == [f"org{acme}/service:agent-enroll"], asked)
code, ans = agents.enroll("NEW-A", ka, "10.0.0.1")
check("signing up with it adds the computer there, with a numbered token", code == 200 and agents.org_in(ans["token"]) == acme and agents.token_owner(ans["token"]) == ("NEW-A", acme))
code, ans = agents.enroll("NEW-B", kb, "10.0.0.1")
check("so does one from before", code == 200 and agents.token_owner(ans["token"]) == ("NEW-B", beta))
check("a key that names another organization is refused", agents.key_owner(f"{beta}." + ka.split(".", 1)[1]) is None and agents.key_owner("999.x") is None)
orgs.set_archived(acme, True)
check("an archived organization's key is refused", agents.key_owner(ka) is None)
orgs.set_archived(acme, False)
with db.within(beta): kn = agents.enroll_key(rotate=True)
check("New key... makes a numbered one", agents.org_in(kn) == beta and agents.key_owner("aKeyFromBefore") is None)

print("== scripts from before")
def olds(): return {db.split_key(r["device"]) for r in agents.overview() if r["old_script"]}
check("they are pointed out, and nothing else is", olds() == {("script-1", acme), ("script-m", beta)}, olds())
with db.within(acme): text = agents.script_for("script-1", host="toner.example.com")
fresh = STORE[("netcheck", f"org{acme}/script-1:agent")]
check("a new script has a numbered token", agents.org_in(fresh) == acme and fresh in text)
check("the installed one goes on working, and is still pointed out", post(os1, version=None)[0] == 200 and ("script-1", acme) in olds())
with db.within(acme): again = agents.script_for("script-1", host="toner.example.com")
check("making it again gives the same token", fresh in again)
put("script-1", acme, received_at=ago(days=30))
check("...however long it takes to install it", post(os1, version=None)[0] == 200)
check("once the new script reports, it is not pointed out any more", post(fresh, version=None)[0] == 200 and olds() == {("script-m", beta)}, olds())
with db.within(beta): agents.script_for("script-m", host="toner.example.com")
moved("script-m", beta, corp)
with db.within(corp): agents.script_for("script-m", host="toner.example.com")
check("two new scripts made and never installed: the one that is installed still works", agents.token_owner(sm) == ("script-m", corp))
with db.within(corp): agents.script_for("script-m", host="toner.example.com", rotate=True)
check("New token turns it away at once, as it says", agents.token_owner(sm) == ("", None))
check("an agent that takes tokens by itself is never pointed out", not any(r["old_script"] for r in agents.overview() if r["version"]))

agents.stop()
print(f"\n{ok} passed, {bad} failed")
_sys.exit(1 if bad else 0)
