"""What the Assistant can read, defined once and translated per provider (see providers.py).

Every tool reads through Toner's own code, inside the organization the question was asked in, and only reads: nothing here
changes a device, a setting or a database. The one exception is run_commands, offered only while Settings > AI allows it: it
sends commands that only look (the Command Runner's read-only guard, with no way past it, and nothing that writes its output to a
file) to a device through the Command Runner's own code, and records each run as a session log of kind "assistant". Every result
goes through `mask`, which replaces every password Toner holds in its vault (and anything that looks like a password in a URL)
with ****; configuration backups are read from the masked copy only and masked again on the way out. Every call writes one audit
line ("assistant", "read core-sw1's history"; "ran on core-sw1: show interfaces"; "refused on core-sw1: reload (could change the device)").
"""
import json
import os
from datetime import datetime

from core import audit, backup, cmdrun, db, display, sealedfile, sessionlog
from core import firmware as fw

TEXT_LIMIT = 60_000            # characters of one backup or log handed over (the rest is said to be cut)
ROW_LIMIT = 400                # rows of one list handed over
SCREEN_LIMIT = 20_000          # characters of text from the screen
COMMAND_LIMIT = 10             # commands in one run_commands call
COMMAND_SECONDS = 60           # each command's time to answer


class ToolError(Exception):
    """A tool could not do what was asked; its message is handed to the model as the result."""


class Tool:
    """One thing the Assistant can read: its name and description for the model, the JSON schema of its arguments, the function,
    and how a call reads in the panel ("Reading core-sw1's history…") and in the audit log ("read core-sw1's history")."""

    def __init__(self, name, description, schema, fn, step, audit=None):
        self.name, self.description, self.schema, self.fn = name, description, schema, fn
        self._step, self._audit = step, audit

    def step(self, args):
        return self._step(args) + "…"

    def audit(self, args):
        if self._audit:
            return self._audit(args)
        s = self._step(args)                                              # "Reading core-sw1's history" -> "read core-sw1's history"
        for now, then in (("Reading ", "read "), ("Comparing ", "compared ")):
            if s.startswith(now):
                return then + s[len(now):]
        return s[:1].lower() + s[1:]


def _schema(**props):
    """A JSON schema object with these properties; a property given as (schema, True) is required."""
    out, req = {}, []
    for name, spec in props.items():
        if isinstance(spec, tuple):
            spec, required = spec
            if required:
                req.append(name)
        out[name] = spec
    s = {"type": "object", "properties": out}
    if req:
        s["required"] = req
    return s


DEVICE_ARG = ({"type": "string", "description": "The device's name as the Inventory shows it."}, True)


# ---------------------------------------------------------------- masking
_secrets_cache = {"key": None, "values": ()}


def secrets():
    """Every password, token and community string in the vault (Global's and every organization's), newest read once per turn."""
    from core import vault
    try:
        values = tuple(v for v in vault.collect().values() if v and len(v) >= 4)
    except Exception:
        values = ()
    from core.assistant import key_names
    import keyring
    for name in key_names():                                        # the Assistant's own API keys, too
        try:
            v = keyring.get_password(db.SERVICE, name)
        except Exception:
            v = None
        if v and len(v) >= 4:
            values += (v,)
    return values


def mask(text, values=None):
    """`text` with every vault secret replaced by **** (and the password of any user:password@ URL)."""
    return fw.mask(text, secrets() if values is None else values)


def masked(obj, values=None):
    """A copy of a result (dict, list, str) with every string masked."""
    if isinstance(obj, str):
        return mask(obj, values)
    if isinstance(obj, dict):
        return {k: masked(v, values) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [masked(v, values) for v in obj]
    return obj


# ---------------------------------------------------------------- helpers
def _find(name):
    dev = db.find_device(name or "")
    if dev is None:
        raise ToolError(f"No device called '{name}' in this organization. Use list_devices to see the names.")
    return dev


def _whose(dev):
    return dev["name"] + (f" ({db.org_name(dev['org'])})" if dev.get("org") and db.several() else "")


def _device_row(d, health=None):
    """A device as the model sees it: no ids, no settings that only Toner understands, never a secret."""
    h = (health or {}).get(d.get("key") or d["name"])
    try:
        folder = db.path_of(d) or ""
    except Exception:
        folder = ""
    row = {"name": d["name"], "vendor": display.vendor_name(d["vendor"]), "host": d["host"], "platform": d.get("platform") or "",
           "location": d.get("location") or "", "tags": db.split_tags(d.get("tags")), "folder": folder, "details": d.get("details") or "",
           "enabled": bool(d.get("enabled", 1)), "status": (h or {}).get("status") or ("Not checked" if d.get("enabled", 1) else "Disabled"),
           "last_checked": (h or {}).get("at") or "", "software": _software(d)}
    if db.several():
        row["organization"] = db.org_name(d.get("org"))
    if d.get("shared"):
        row["shared"] = True
    return row


def _software(d):
    """The software the device runs as the checks (or the Firmware Transfer wizard) last read it: {'version', 'image', 'mode',
    'read_at'}, the image and mode only where they apply; or a note when nothing was read yet."""
    sw = db.software_of(d)
    if not sw["version"]:
        return {"version": "", "note": "Not read yet: the checks read it when they next sign in to the device."}
    out = {"version": sw["version"], "read_at": sw["read_at"]}
    if sw["image"]:
        out["running_image"] = sw["image"]
    if sw["mode"]:
        out["mode"] = sw["mode"]
    return out


def _cut(text, limit=TEXT_LIMIT):
    text = text or ""
    if len(text) <= limit:
        return text, False
    return text[:limit] + f"\n[cut: showing the first {limit:,} of {len(text):,} characters]", True


# ---------------------------------------------------------------- the tools
def list_devices(args):
    devs = db.list_devices()
    health = db.device_health()
    rows = [_device_row(d, health) for d in devs]
    return {"organization": db.org_name(db.target()) if not db.everything() else "Global (every organization)",
            "count": len(rows), "devices": rows[:ROW_LIMIT], "cut": len(rows) > ROW_LIMIT}


def device_details(args):
    d = _find(args.get("device"))
    health = db.device_health()
    row = _device_row(d, health)
    row["username"] = d.get("username") or ""
    row["port"] = d.get("port") or 0
    row["custom_fields"] = _fields(d)
    h = health.get(d["key"])
    row["problems"] = [{"check": display.check_name(c), "status": s, "message": m} for c, s, m in (h or {}).get("problems", [])]
    row["latest_results"] = latest_results({"device": d["key"]})["results"]
    last = backup.latest(d["key"])
    row["last_backup"] = last["taken_at"] if last else ""
    return row


def _fields(d):
    try:
        raw = d.get("fields") or ""
        return json.loads(raw) if raw.startswith("{") else {}
    except ValueError:
        return {}


def latest_results(args):
    d = _find(args.get("device"))
    rows, _newest = db.latest_results()
    base = lambda name: (name or "").split(" / ")[0]
    mine = [r for r in rows if base(r["device"]) == d["key"]]
    out = [{"device": db.label(r["device"]), "check": display.check_name(r["check_name"]), "status": r["status"],
            "value": display.value(r.get("value")), "message": r.get("message") or "", "at": r.get("at") or ""} for r in mine]
    return {"device": _whose(d), "results": out[:ROW_LIMIT], "count": len(out)}


def vulnerabilities(args):
    """The Scanning section's latest stored rows: one device's, or every device's in the organization, problems first."""
    rows, newest = db.latest_scan_results()
    if args.get("device"):
        d = _find(args.get("device"))
        rows = [r for r in rows if r["device"] == d["key"]]
    order = {"ERROR": 0, "FAIL": 1, "WARN": 2, "OK": 3, "N/A": 4}
    rows.sort(key=lambda r: (order.get(r["status"], 5), r["device"], r["check_name"]))
    out = [{"device": db.label(r["device"]), "check": r["check_name"], "status": r["status"], "value": r.get("value") or "",
            "message": r.get("message") or "", "scanned_at": r.get("at") or ""} for r in rows]
    return {"results": out[:ROW_LIMIT], "count": len(out), "newest_scan": newest,
            "note": "" if out else "Nothing has been scanned yet: the Scanning section's Scan button looks devices up."}


def device_history(args):
    d = _find(args.get("device"))
    limit = max(1, min(int(args.get("runs") or 30), 200))
    check = (args.get("check") or "").strip().lower()
    name, org = db.split_key(d["key"])
    with db.within(org if org is not None else (None if not db.everything() else db.GLOBAL)):
        with db.connect() as c:
            q = ("SELECT results.run_id AS rid, runs.started_at AS at, results.check_name, results.status, results.value, results.message FROM results "
                 "JOIN runs ON runs.id = results.run_id WHERE (results.device = ? OR results.device LIKE ?) ")
            params = [name, name + " / %"]
            if check:
                q += "AND LOWER(results.check_name) = ? "
                params.append(check)
            q += "ORDER BY results.run_id DESC, results.check_name LIMIT ?"
            params.append(limit * 40)
            rows = [dict(r) for r in c.execute(q, params)]
    runs = {}                                                            # by run id: two runs in one second are still two runs
    for r in rows:
        runs.setdefault((r["rid"], r["at"]), []).append({"check": display.check_name(r["check_name"]), "status": r["status"],
                                                         "value": display.value(r.get("value")), "message": r.get("message") or ""})
    out = [{"at": at, "results": res} for (_rid, at), res in list(runs.items())[:limit]]
    checks = sorted({display.check_name(r["check_name"]) for r in rows})
    return {"device": _whose(d), "runs": out, "checks_seen": checks, "note": "Newest run first." if out else "No results stored for this device."}


def list_backups(args):
    d = _find(args.get("device"))
    rows = backup.list_backups(d["key"])
    return {"device": _whose(d), "supported": backup.supported(d), "count": len(rows),
            "versions": [{"id": r["id"], "taken_at": r["taken_at"], "size": r["size"], "lines": r["lines"], "added": r["added"], "removed": r["removed"]}
                         for r in rows[:ROW_LIMIT]],
            "note": "Newest first. Read one with read_backup; compare two with diff_backups." if rows else
                    ("No backup of this device yet." if backup.supported(d) else "Toner cannot back up this kind of device: " + backup.why_unsupported(d))}


def _version(d, backup_id):
    rows = backup.list_backups(d["key"])
    v = next((r for r in rows if r["id"] == int(backup_id)), None)
    if v is None:
        raise ToolError(f"{d['name']} has no backup with id {backup_id}. Use list_backups to see its versions.")
    return v


def _masked_text(v):
    """A stored version, masked whatever the backup setting was when it was stored."""
    return backup.clean(backup.get_text(v["id"], v["org"]), mask=True)


def read_backup(args):
    d = _find(args.get("device"))
    v = _version(d, args.get("backup_id") or (backup.latest(d["key"]) or {}).get("id") or 0)
    text, cut = _cut(_masked_text(v))
    return {"device": _whose(d), "taken_at": v["taken_at"], "backup_id": v["id"], "lines": v["lines"], "configuration": text, "cut": cut,
            "note": "Passwords, keys and SNMP communities are masked."}


def diff_backups(args):
    d = _find(args.get("device"))
    a, b = _version(d, args.get("older_id")), _version(d, args.get("newer_id"))
    if a["id"] > b["id"]:
        a, b = b, a
    lines, added, removed = backup.diff_lines(_masked_text(a), _masked_text(b), f"{d['name']} {a['taken_at']}", f"{d['name']} {b['taken_at']}")
    text, cut = _cut("\n".join(lines))
    return {"device": _whose(d), "older": a["taken_at"], "newer": b["taken_at"], "added": added, "removed": removed,
            "diff": text or "These two versions are identical.", "cut": cut}


LATEST = {"firmware_check": None}          # the Firmware Transfer page puts its newest Check devices results here (per organization)


def firmware_check(args):
    snap = LATEST.get("firmware_check")
    if not snap or snap.get("org") != db.target():
        return {"results": [], "note": "The Firmware Transfer page has not checked any devices in this organization since Toner started. "
                                       "Its results appear here after Tools > Firmware Transfer > Check devices."}
    return {"checked_at": snap["at"], "server": snap.get("server", ""), "results": snap["results"]}


def firmware_snapshot(results, server_text=""):
    """What the Firmware Transfer page hands over after Check devices: the rows as the page shows them, nothing more."""
    rows = []
    for r in results:
        main = r["flashes"][0] if r.get("flashes") else {}
        rows.append({"device": r.get("name", ""), "host": r.get("host", ""), "platform": fw.PLATFORM_NAMES.get(r.get("platform"), r.get("platform", "")),
                     "version": r.get("version", ""), "mode": r.get("mode", ""), "running_image": r.get("image", ""), "boot": list(r.get("boot") or []),
                     "free_space": fw.human_size(main.get("free")) if main and main.get("free") is not None else "",
                     "reaches_server": r.get("ping"), "port_open": r.get("port"), "status": r.get("held") or r.get("note") or "Ready",
                     "stack": [{"member": f["member"], "role": f.get("role", ""), "free_space": fw.human_size(f.get("free")) if f.get("free") is not None else ""}
                               for f in (r.get("flashes") or [])[1:]]})
    LATEST["firmware_check"] = {"org": db.target(), "at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "server": server_text, "results": rows}


def audit_log(args):
    limit = max(1, min(int(args.get("limit") or 100), 500))
    rows = audit.recent(limit, (args.get("text") or "").strip())
    return {"count": len(rows), "entries": [{"at": r["at"], "who": r["actor"], "action": r["action"], "detail": r["detail"],
                                             **({"organization": db.org_name(r["org"])} if db.several() else {})} for r in rows]}


def list_session_logs(args):
    limit = max(1, min(int(args.get("limit") or 100), 500))
    rows = db.gather(lambda: sessionlog.list_sessions(limit))
    rows.sort(key=lambda r: (r["started_at"], r["id"]), reverse=True)
    return {"count": len(rows), "sessions": [{"id": r["id"], "started": r["started_at"], "ended": r["ended_at"] or "", "type": (r.get("kind") or "ssh").upper(),
                                              "device": r["device"], "host": f"{r['host']}:{r['port']}", "user": r["username"], "result": r["reason"] or "",
                                              **({"organization": db.org_name(r["org"])} if db.several() else {})} for r in rows[:limit]],
            "note": "Read one with read_session_log and its id." if rows else "No session logs in this organization."}


def read_session_log(args):
    sid = int(args.get("session_id") or 0)
    rows = db.gather(lambda: sessionlog.list_sessions(5000))
    s = next((r for r in rows if r["id"] == sid), None)
    if s is None:
        raise ToolError(f"No session log with id {sid}. Use list_session_logs to see them.")
    try:
        raw = sealedfile.read_bytes(s["log_path"])
        size = len(raw)
        text = sessionlog.clean(raw[-TEXT_LIMIT:].decode("utf-8", "replace"))
    except (OSError, ValueError, sealedfile.Locked) as e:
        raise ToolError(f"The log file could not be opened: {e}") from None
    note = f"Showing the last {TEXT_LIMIT // 1000} KB of {size // 1000} KB." if size > TEXT_LIMIT else ""
    return {"session_id": sid, "device": s["device"], "host": f"{s['host']}:{s['port']}", "started": s["started_at"], "ended": s["ended_at"] or "",
            "log": text, "note": note}


_WRITES = cmdrun.WRITES                                 # one pattern for the Command Runner and the Assistant


def refused(kind, command):
    """Why the Assistant may not send this command ('' when it may): the Command Runner's read-only guard, and no output to a file."""
    if _WRITES.search(command or ""):
        return "writes its output to a file"
    if not cmdrun.read_only_for(kind, command):
        return "could change the device"
    return ""


CANNOT = {"reports by agent": "it reports through an agent, which only sends.",
          "no SSH login": "no SSH login is stored for it (Edit device > Access).",
          "not supported": "commands cannot be run on this kind of device."}


def run_commands(args):
    from core import assistant as AI
    if not AI.commands_allowed():
        raise ToolError("Running commands from the Assistant is off: Settings > AI.")
    dev = _find(args.get("device"))
    cmds = [str(c).strip() for c in (args.get("commands") or []) if str(c).strip()][:COMMAND_LIMIT]
    if not cmds:
        raise ToolError("No command was given.")
    can, why = cmdrun.runnable(dev)
    if not can:
        raise ToolError(f"{dev['name']} cannot take commands: {CANNOT[why]}")
    kind = cmdrun.kind_of(dev)
    for c in cmds:
        why = refused(kind, c)
        if why:
            audit.log("assistant", f"refused on {dev['name']}: {c} ({why})")
            raise ToolError(f"'{c}' writes its output to a file, so nothing was sent." if why.startswith("writes") else
                            f"'{c}' could change {dev['name']}, so nothing was sent. The Assistant may only run commands that look.")
    audit.log("assistant", f"ran on {dev['name']}: " + "; ".join(cmds))
    with db.within(dev.get("org") or db.target()):
        r = cmdrun.run_on_device(dev, cmds, read_timeout=COMMAND_SECONDS)
        _log_run(dev, kind, r)
    budget, rows, cut = TEXT_LIMIT, [], False
    for cmd, text in r["outputs"]:
        text, was_cut = _cut(text, max(0, budget))
        budget -= len(text)
        cut = cut or was_cut
        rows.append({"command": cmd, "output": text})
    out = {"device": _whose(dev), "outputs": rows}
    if r["error"]:
        out["error"] = r["error"]
    if cut:
        out["note"] = f"The output was cut at {TEXT_LIMIT // 1000} KB."
    return out


def _log_run(dev, kind, r):
    """One session log of kind 'assistant' per run: each command and what the device answered, listed under Sessions > Session logs."""
    port = dev.get("port") or (int(db.get_setting("default_ssh_port") or 22) if kind != "windows" else "")
    try:
        log = sessionlog.SessionLog(dev["name"], dev["host"], port, dev.get("username") or "", kind="assistant")
    except OSError:
        return
    for cmd, text in r["outputs"]:
        log.write(f"> {cmd}\n{text}\n".encode("utf-8"))
    n = len(r["outputs"])
    log.close(f"{n} command{'s' if n != 1 else ''}" if r["ok"] else f"failed: {r['error']}")


def _screen(args, screen=None):
    if not screen:
        return {"note": "Nothing was captured from the screen for this question."}
    return screen


TOOLS = [
    Tool("list_devices", "Every device in the organization being looked at: name, kind, address, location, tags, folder, whether it is enabled, "
         "its latest status (OK, WARN, FAIL, ERROR, Not checked) and its software version as last read by the checks.",
         _schema(), list_devices, lambda a: "Reading the device list"),
    Tool("device_details", "One device in full: its settings (never its passwords), its software version (and image and mode where they apply) "
         "and when that was read, its latest health check results, its problems and when it was last backed up.",
         _schema(device=DEVICE_ARG), device_details, lambda a: f"Reading {a.get('device', '')}'s details"),
    Tool("latest_results", "A device's newest health check results: one row per check with its status, value and message.",
         _schema(device=DEVICE_ARG), latest_results, lambda a: f"Reading {a.get('device', '')}'s latest results"),
    Tool("device_history", "A device's check results over earlier runs, newest run first, to see how a value or status changed. "
         "Optionally one check only.",
         _schema(device=DEVICE_ARG, check={"type": "string", "description": "A check name to narrow to, e.g. 'cpu' or 'uptime' (optional)."},
                 runs={"type": "integer", "description": "How many runs to go back (default 30, at most 200)."}),
         device_history, lambda a: f"Reading {a.get('device', '')}'s history"),
    Tool("vulnerabilities", "The Scanning section's latest results: known vulnerabilities (from Toner's CVE database, Cisco PSIRT or Fortinet, with CVSS, "
         "EPSS and whether CISA lists the CVE as exploited) for each device's software version, as rows with a status. "
         "A 'May be affected' row names CVEs that could not be settled for the version: they are not confirmed. One device, "
         "or every device in the organization.",
         _schema(device={"type": "string", "description": "A device's name as the Inventory shows it (optional: every device)."}),
         vulnerabilities, lambda a: f"Reading {a.get('device') or 'the organization'}'s vulnerability scan"),
    Tool("list_backups", "The stored configuration backups of a device: each version's id, time, size and how many lines changed.",
         _schema(device=DEVICE_ARG), list_backups, lambda a: f"Reading {a.get('device', '')}'s backup list"),
    Tool("read_backup", "The text of one configuration backup (passwords masked). Without a backup_id, the newest.",
         _schema(device=DEVICE_ARG, backup_id={"type": "integer", "description": "The version's id from list_backups (optional: the newest)."}),
         read_backup, lambda a: f"Reading {a.get('device', '')}'s backup" + (f" {a['backup_id']}" if a.get("backup_id") else "")),
    Tool("diff_backups", "What changed between two configuration backups of a device, as a unified diff (passwords masked).",
         _schema(device=DEVICE_ARG, older_id=({"type": "integer", "description": "The older version's id."}, True),
                 newer_id=({"type": "integer", "description": "The newer version's id."}, True)),
         diff_backups, lambda a: f"Comparing {a.get('device', '')}'s backups {a.get('older_id', '?')} and {a.get('newer_id', '?')}"),
    Tool("firmware_check", "The Firmware Transfer page's latest Check devices results in this organization: each device's software version, "
         "mode, free space, whether it reaches the image server, and why it was held back.",
         _schema(), firmware_check, lambda a: "Reading the Firmware Transfer check results"),
    Tool("audit_log", "Toner's audit log: who changed or did what, and when, newest first. Optionally only entries containing a word.",
         _schema(text={"type": "string", "description": "Only entries that mention this (optional)."},
                 limit={"type": "integer", "description": "How many entries (default 100, at most 500)."}),
         audit_log, lambda a: "Reading the audit log"),
    Tool("list_session_logs", "The logged terminal sessions (SSH, Telnet, Serial): when, which device, who, and how each ended. Newest first.",
         _schema(limit={"type": "integer", "description": "How many (default 100, at most 500)."}),
         list_session_logs, lambda a: "Reading the session log list"),
    Tool("read_session_log", "The text of one terminal session log: what the device printed (passwords are never in it).",
         _schema(session_id=({"type": "integer", "description": "The session's id from list_session_logs."}, True)),
         read_session_log, lambda a: f"Reading session log {a.get('session_id', '?')}"),
    Tool("whats_on_screen", "What the person is looking at in Toner right now: the section and page, the organization, what is selected, "
         "and the visible content (tables, output, a configuration). Use it when the question says 'this', 'here' or 'on screen'.",
         _schema(), _screen, lambda a: "Reading what is on screen"),
    Tool("run_commands", "Run one or more commands that only look (show, display, get, dir, ping, traceroute on network devices and firewalls; "
         "Get-… in PowerShell on Windows) on a device over Toner's stored login, and get their output. Use it when the stored results are "
         "too old or do not hold the answer. Commands that could change the device are refused. At most 10 commands in one call, 60 seconds each.",
         _schema(device=DEVICE_ARG, commands=({"type": "array", "items": {"type": "string"}, "description": "The commands, in order."}, True)),
         run_commands, lambda a: f"Running {_which(a)} on {a.get('device', '')}",
         audit=lambda a: ""),                                                # it writes its own lines: ran on … / refused on …
]
BY_NAME = {t.name: t for t in TOOLS}
WHAT_THEY_READ = ["the device list and each device's details (with its software version as last read by the checks)",
                  "the latest check results and each device's history", "the latest vulnerability scan results",
                  "configuration backups (passwords masked) and what changed between versions", "the Firmware Transfer check results",
                  "the audit log", "terminal session logs", "what is on screen"]
CAN_RUN = "show commands on devices, when allowed under Settings > AI"


def _which(a):
    cmds = a.get("commands") or []
    return cmds[0] if len(cmds) == 1 else f"{len(cmds)} commands"


def names_network(text):
    """True when a search query holds something from this network: a device name or address, or the organization's name."""
    low = (text or "").lower()
    if not low:
        return False
    words = [db.org_name(db.target())] if db.target() else []
    for d in db.gather(db.list_devices) if db.everything() else db.list_devices():
        words += [d.get("name") or "", d.get("host") or ""]
    return any(len(w) >= 3 and w.lower() in low for w in words)


SEARCH_SEES = "the internet, through the provider's own search (allowed under Settings > AI)"


def offered():
    """The tools the model is given: every reader, and run_commands only while Settings > AI allows it."""
    from core import assistant as AI
    return [t for t in TOOLS if _may(t.name) and (t.name != "run_commands" or AI.commands_allowed())]


NEEDS = {"run_commands": "tool:command-runner", "list_session_logs": "tool:sessions", "read_session_log": "tool:sessions"}


def _may(name):
    """The signed-in role may use the Assistant and the page this tool reaches (the windows only hide those pages)."""
    from core import perms
    return perms.allowed("ai") and (name not in NEEDS or perms.allowed(NEEDS[name]))


def what_it_sees():
    from core import assistant as AI
    return WHAT_THEY_READ + ([CAN_RUN] if any(t.name == "run_commands" for t in offered()) else []) + ([SEARCH_SEES] if AI.search_allowed() else [])


def run(name, args, screen=None, values=None):
    """Run a tool and return its result as text for the model (JSON), masked. Unknown tools and failures come back as a message, so
    the model can say so instead of the turn failing."""
    tool = BY_NAME.get(name)
    if tool is None:
        return json.dumps({"error": f"There is no tool called {name}."})
    if not _may(name):
        from core import perms
        return json.dumps({"error": perms.REASON})
    args = args if isinstance(args, dict) else {}
    if tool.audit(args):
        audit.log("assistant", tool.audit(args))
    try:
        result = tool.fn(args, screen) if name == "whats_on_screen" else tool.fn(args)
    except ToolError as e:
        result = {"error": str(e)}
    except Exception as e:                                           # noqa: BLE001  (the model is told, the turn goes on)
        result = {"error": f"Toner could not read that: {type(e).__name__}: {e}"}
    return json.dumps(masked(result, values), ensure_ascii=False, default=str)
