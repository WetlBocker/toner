"""The /metrics page for Prometheus, from the stored results. Each organization's part of it is kept, packed, and put together again
only once that organization's file has changed, so a page of 50,000 devices is quick to read every minute and takes little memory."""
import logging
import threading
import zlib
from datetime import datetime, timedelta

from core import db
from drivers.base import SEVERITY

log = logging.getLogger("toner")
_FMT = "%Y-%m-%d %H:%M:%S"
_parts = {}                                  # (the data, organization) -> (what it was made from, its Part)
_lock = threading.Lock()                     # one reader at a time looks and puts together; the next finds it done


class Part:
    """One organization's lines of the three long metrics, how many devices it has and when its newest run started."""

    def __init__(self, status, value, health, devices, last):
        self.packed = [zlib.compress("".join(lines).encode(), 1) for lines in (status, value, health)]
        self.devices, self.last = devices, last


def _esc(v):
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _make(org):
    """The part of the organization being written to."""
    label = lambda name: _esc(db.label_org(db.qualified(name, org)))
    rows, _at = db.own_results()
    rows.sort(key=lambda r: (r["device"], r["check_name"]))
    status, value = [], []
    for r in rows:
        who = f'{{device="{label(r["device"])}",check="{_esc(r["check_name"])}"}}'
        status.append(f'toner_check_status{who} {SEVERITY.get(r["status"], 0)}\n')
        if r["numeric"] is not None:
            value.append(f'toner_check_value{who} {r["numeric"]:g}\n')
    health = [f'toner_device_status{{device="{label(n)}"}} {SEVERITY.get(v["status"], 0)}\n' for n, v in sorted(db.own_health().items())]
    with db.connect() as c:
        devices = c.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
        last = c.execute("SELECT started_at FROM runs ORDER BY id DESC LIMIT 1").fetchone()
    return Part(status, value, health, devices, last[0] if last else "")


def _look():
    """([each organization's Part], how many configurations changed in the last 24 hours)."""
    since, base = (datetime.now() - timedelta(hours=24)).strftime(_FMT), str(db.base_path())
    out, changed = [], 0
    with _lock:
        for org in db.each_org():
            try:
                with db.within(org):
                    with db.connect() as c:
                        mark = c.execute("SELECT changes FROM org_summary").fetchone()[0], db.org_name(org)     # (read before the rows: a run stored meanwhile is read next time)
                        new = c.execute("SELECT COUNT(*) FROM config_backups WHERE taken_at >= ? AND id NOT IN "
                                        "(SELECT MIN(id) FROM config_backups GROUP BY device)", (since,)).fetchone()[0]
                    kept = _parts.get((base, org))
                    if kept is None or kept[0] != mark:
                        kept = _parts[base, org] = (mark, _make(org))
            except Exception:
                if org in db.each_org():                     # (not one that was just removed)
                    log.exception("metrics: organization %s could not be read", org)
                continue
            out.append(kept[1])
            changed += new
        for key in set(_parts) - {(base, org) for org in db.each_org()}:
            del _parts[key]                                  # removed or archived
    return out, changed


def chunks():
    """The page in pieces, as bytes."""
    parts, changed = _look()
    for i, head in enumerate(("# HELP toner_check_status Latest status of each check: 0 OK, 1 WARN, 2 FAIL, 3 ERROR.\n# TYPE toner_check_status gauge\n",
                              "# HELP toner_check_value Latest numeric value of a check (percent, hours, count...).\n# TYPE toner_check_value gauge\n",
                              "# HELP toner_device_status Worst status across a device's latest checks.\n# TYPE toner_device_status gauge\n")):
        yield head.encode()
        for p in parts:
            yield zlib.decompress(p.packed[i])
    last = max((p.last for p in parts), default="")
    stamp = datetime.strptime(last, _FMT).timestamp() if last else 0
    yield ("# HELP toner_devices Devices in the inventory.\n# TYPE toner_devices gauge\n"
           f"toner_devices {sum(p.devices for p in parts)}\n"
           "# HELP toner_last_run_timestamp_seconds When the newest run started.\n# TYPE toner_last_run_timestamp_seconds gauge\n"
           f"toner_last_run_timestamp_seconds {stamp:.0f}\n"
           "# HELP toner_config_changes_24h Device configurations that changed in the last 24 hours.\n# TYPE toner_config_changes_24h gauge\n"
           f"toner_config_changes_24h {changed}\n").encode()


def text():
    return b"".join(chunks()).decode()
