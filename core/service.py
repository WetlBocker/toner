"""Running Toner without a window: scheduled checks and backups, alerts, and a Prometheus metrics endpoint.
Used by cli.py (for Task Scheduler or a Windows service wrapper); the desktop app has its own timers."""
import http.server
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from core import audit, backup, db, jobs, metrics, notify, orgsummary, platforms, schedreports
from core.runner import run_all
from drivers.base import SEVERITY

_schedule_lock = None
_schedule_guard = threading.Lock()


def owns_schedule():
    """True while this process runs the scheduled checks and backups. Toner's window and its service share the data, so only one
    of them does: the first to ask holds a lock file beside the database until it closes, and the other takes over after that
    (two would check every device twice, and count each failure twice towards an alert)."""
    global _schedule_lock
    with _schedule_guard:                                # a second thread asking at once must not drop the lock held
        if _schedule_lock is None:
            base = db.base_path()
            _schedule_lock = platforms.try_lock(base.with_name(base.name + ".schedule.lock"))
        return _schedule_lock is not None


def release_schedule():
    """Let the schedule lock go (closing the file frees it): Toner is quitting, or resetting itself and about to delete the file."""
    global _schedule_lock
    with _schedule_guard:
        if _schedule_lock is not None:
            try:
                _schedule_lock.close()
            except OSError:
                pass
            _schedule_lock = None


def _groups_alive(groups):
    """Saved groups that still exist; None means they were chosen but all gone (so do nothing)."""
    alive = [g for g in groups if g in db.group_labels()]
    return None if groups and not alive else alive


def own_devices(groups=None):
    """The enabled devices in the groups that the organization being written to owns (its schedule's; Global's are its own and
    the Shared ones, which live in its file)."""
    me = db.target()
    return [d for d in db.list_devices(enabled_only=True) if db.in_groups(d, list(groups or [])) and d.get("org", me) == me]


def _orgs_of(results):
    """The organizations these results were stored in (see db.save_run)."""
    here = db.target()
    return sorted({here if getattr(r, "org", None) is None else r.org for r in results})


def run_checks(groups=None, do_notify=True, scheduled=True, on_result=None, own=False):
    """Check every enabled device in the groups (own: only the organization's own, for its schedule). Saves the run, then alerts
    like the desktop app does. Returns the list of Results (empty when there is nothing to check)."""
    groups = list(groups or [])
    devices = own_devices(groups) if own else [d for d in db.list_devices(enabled_only=True) if db.in_groups(d, groups)]
    if not devices:
        return []
    base, rules = db.get_thresholds(), db.get_setting("threshold_overrides")
    per_device = {d["name"]: db.thresholds_for(d, base, rules) for d in devices}
    results = run_all(devices, lambda d: per_device[d["name"]], on_results=on_result,
                      workers=int(db.get_setting("workers")), opts=db.runtime_options())
    results.sort(key=lambda r: (-SEVERITY[r.status], r.device, r.check))
    db.save_run(results)
    if do_notify:
        notify.process_run(results, [d["name"] for d in devices], scheduled, desktop=None)
    orgsummary.after_run(_orgs_of(results))
    return results


def run_backups(groups=None, do_notify=True, scheduled=True, own=False, on_result=None):
    groups = list(groups or [])
    devices = own_devices(groups) if own else [d for d in db.list_devices(enabled_only=True) if db.in_groups(d, groups)]
    if not devices:
        return []
    results = backup.backup_many(devices, workers=min(5, int(db.get_setting("workers"))), on_result=on_result)
    db.save_run(results)
    audit.log("config backup", f"{len(results)} device(s) (service)", who="service")
    if do_notify:
        notify.process_run(results, [d["name"] for d in devices], scheduled, desktop=None)
    orgsummary.after_run(_orgs_of(results))
    return results


def everywhere(run, groups=None, do_notify=True, orgs=None):
    """`run` (run_checks or run_backups) on each organization's own devices in the groups, as many organizations at once as Settings >
    Checks > Schedule says. Returns (the results in the order of the organizations, [(organization, error)] of those that failed: one
    stops no other). The command line's; orgs: these only."""
    orgs = db.each_org() if orgs is None else list(orgs)

    def one(org):
        with db.within(org):
            return run(groups, do_notify=do_notify, scheduled=False, own=True)
    out, failed = [], []
    pool = ThreadPoolExecutor(max_workers=max(1, min(jobs.MOST, int(db.get_setting("checks_at_once")))))
    try:
        for org, job in [(org, pool.submit(one, org)) for org in orgs]:
            try:
                out += job.result()
            except Exception as e:
                failed.append((org, e))
    finally:
        pool.shutdown(cancel_futures=True)     # (Ctrl+C: those that have not begun do not)
    return out, failed


metrics_text = metrics.text


class MetricsServer:
    """Serves /metrics (and /healthz) from the stored results. Read-only: it never runs a check itself."""

    def __init__(self, port, bind="127.0.0.1"):
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path.split("?")[0] == "/metrics":
                    body, code, kind = b"".join(metrics.chunks()), 200, "text/plain; version=0.0.4; charset=utf-8"
                elif self.path.split("?")[0] == "/healthz":
                    body, code, kind = b"ok\n", 200, "text/plain"
                else:
                    body, code, kind = b"not found\n", 404, "text/plain"
                self.send_response(code)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        self.httpd = http.server.ThreadingHTTPServer((bind, int(port)), H)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class Daemon:
    """The same schedules the desktop app uses (Settings > Checks > Schedule and Config backups), without a window."""

    def __init__(self, log=print):
        self.log = log
        self.stop_event = threading.Event()
        self.did = []
        self.jobs = jobs.Engine(log=log, done=lambda org, kind, results, *_: self.did.append((kind, len(results) if kind != "topology" else org)),
                                topology=True, who="service")

    next_checks = property(lambda self: self.jobs.next_at(db.GLOBAL, "checks"))
    next_backup = property(lambda self: self.jobs.next_at(db.GLOBAL, "backup"))

    REPORTS = 60                                             # seconds between looks at the reports' schedules

    def tick(self, now=None):
        """Run whatever is due, all of it, and return a list of what it did. (The service itself never waits for a job: run.)"""
        now = now or datetime.now()
        self.did = did = []
        self.jobs.step(now)
        self.jobs.drain()
        did += [(label.lower(), path) for label, path in schedreports.run(now, **self._how(now))]      # after the scan, so a report due with it is made from it
        return did

    def _how(self, now=None):
        """A report of the scan waits for one that is due or running."""
        from core import scansched
        return dict(scans=lambda: not scansched.scan_due(now) and not self.jobs.scanning(), said=lambda text: self.log(f"{datetime.now():%Y-%m-%d %H:%M:%S} {text}"), who="service")

    _looked = 0.0

    def _between(self):
        self.did = []
        if time.monotonic() - self._looked >= self.REPORTS:
            self._looked = time.monotonic()
            schedreports.start(**self._how())

    def run(self, poll=jobs.POLL):
        from core import agents
        err = agents.apply()
        if db.get_setting("agent_enabled"):
            self.log(f"Agent receiver: {'could not start: ' + err if err else 'listening on port ' + str(agents.status()['port'])}")
            if not err:
                try:
                    agents.check_cert()
                except Exception as e:
                    self.log(f"agent certificate check failed: {e}")
        from core import demarc
        demarc.apply()                                   # sends to Demarc when it is connected
        on = {k: db.get_setting(f"{k}_enabled") for k in ("schedule", "backup")}
        self.log("Toner service started. "
                 + ("Checks every %s min. " % db.get_setting("schedule_minutes") if on["schedule"] else "Scheduled checks are off (Settings > Checks > Schedule). ")
                 + ("Backups every %s h." % db.get_setting("backup_hours") if on["backup"] else "Scheduled backups are off."))
        self.jobs.run(self.stop_event, poll, after=self._between)

    def stop(self):
        self.stop_event.set()
        self.jobs.stop()
        schedreports.stop()
        from core import agents, demarc
        agents.stop()
        demarc.stop()
