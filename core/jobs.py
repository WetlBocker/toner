"""Checks, backups and scans on a schedule, as one job for one organization. What is due waits in a queue, and a few organizations run at
once (Settings > Checks > Schedule in Global, 10 unless changed; scans two, as the vendors' sites limit how often they can be asked).

The Engine is that queue. The window runs one on a thread (ui/scheduler.py), the service in its loop (service.Daemon); only the process
that owns the schedule (service.owns_schedule) starts anything.

Each organization's file remembers its own jobs in the small table `jobs`, a row for each kind:
    state, owner, started, done, total    the job waiting or running now, which engine has it and how far along it is
    asked                                 somebody asked for one (Check organizations, or a scan round); cleared when it has ended
    last, good                            when the last one that ended had started, and the last one that went well
    since                                 when the schedule was turned on
Times are seconds since 1970, so a clock put back in autumn changes nothing."""
import heapq
import logging
import threading
import time
import uuid
from datetime import datetime

from core import db

log = logging.getLogger(__name__)
KINDS = ("checks", "backup", "scan")
FIELDS = {"state": "", "asked": 0, "owner": "", "started": 0.0, "done": 0, "total": 0, "last": 0.0, "good": 0.0, "since": 0.0, "error": ""}
LANE = {"checks": "checks", "backup": "checks", "scan": "scan", "topology": "topology"}      # what shares its places
SCANS = 2                                                    # organizations scanned at once
MOST = 25                                                    # the highest number at once that Settings offers
LATE = 1.5                                                   # intervals without checks that went well: Overdue
POLL = 5.0                                                   # seconds between looks at the schedules and requests
STATE = {"waiting": 1, "running": 2}


# ---------------------------------------------------------------- one organization's file (the one being written to)
def read():
    """{kind: its row}; zeros for a kind that has none yet."""
    out = {k: dict(FIELDS) for k in KINDS}
    with db.connect() as c:
        for r in c.execute(f"SELECT kind, {', '.join(FIELDS)} FROM jobs"):
            if r["kind"] in out:
                out[r["kind"]] = {f: r[f] for f in FIELDS}
    return out


def put(kind, **fields):
    with db.connect() as c:
        c.execute("INSERT OR IGNORE INTO jobs(kind) VALUES (?)", (kind,))
        c.execute(f"UPDATE jobs SET {', '.join(f + '=?' for f in fields)} WHERE kind=?", (*fields.values(), kind))


def ask(kind):
    """Ask for one: the process that owns the schedule starts it within a few seconds."""
    put(kind, asked=1)


def adopt(owner):
    """Forget what another engine was doing: it has let the schedule go, so its jobs were cut short (they are due again) or never began."""
    with db.connect() as c:
        c.execute("UPDATE jobs SET state='', owner='' WHERE state <> '' AND owner <> ?", (owner,))


def every(kind):
    """The schedule's interval in seconds, or None while it is off."""
    if kind == "checks":
        return max(1, int(db.get_setting("schedule_minutes"))) * 60 if db.get_setting("schedule_enabled") else None
    if kind == "backup":
        return max(1, int(db.get_setting("backup_hours"))) * 3600 if db.get_setting("backup_enabled") else None
    return None


def due_at(row, step, now):
    """When the next one is due; None while the schedule is off. Never more than one interval away, whatever the clock did."""
    return None if step is None else min(max(row["last"], row["since"] or now) + step, now + step)


def late(row, step, now):
    """Overdue: more than one and a half intervals since the last that went well, or since the schedule was turned on."""
    return step is not None and bool(row["since"]) and now > max(row["good"], row["since"]) + LATE * step


def glance(now=None):
    """What Global's list shows of the organization's jobs: {late, kind, state ('', 'waiting' or 'running'), done, total}."""
    rows = read()
    kind = max(KINDS, key=lambda k: (STATE.get(rows[k]["state"], 1 if rows[k]["asked"] else 0), -KINDS.index(k)))
    r = rows[kind]
    state = r["state"] or ("waiting" if r["asked"] else "")
    return {"late": late(rows["checks"], every("checks"), time.time() if now is None else now), "kind": kind if state else "", "state": state,
            "done": r["done"] if state == "running" else 0, "total": r["total"] if state == "running" else 0}


# ---------------------------------------------------------------- the queue
_busy = set()                         # (the data, organization, kind) running in this process, whichever engine started it: one that
_busy_lock = threading.Lock()         # Sign out left behind must not be joined by a second


def _thread(work):
    threading.Thread(target=work, daemon=True, name="toner-job").start()


class Engine:
    """log(text): a line for the log. spawn(work): run it on a thread of its own. here(org, kind, groups): the window runs this one
    itself (it is the organization being looked at) and says ended() after it. done(org, kind, results, names, asked): a job has
    ended, on its thread; asked: somebody asked for it, so it alerts as a run by hand. alerts: send them (the window sends its own, from done). topology: run the discoveries that are due as well.
    hold(): True keeps a scan round from starting. who: the name in the audit log."""

    def __init__(self, log=log.info, spawn=_thread, here=None, done=None, alerts=True, topology=False, hold=lambda: False, who=None):
        self.log, self.spawn, self.here, self.done, self.alerts, self.topology, self.hold, self.who = log, spawn, here, done, alerts, topology, hold, who
        self.owner = uuid.uuid4().hex
        self._change = threading.Condition(threading.RLock())
        self._queue, self._count = [], 0                     # [(0 asked / 1 due, when it was due, number, organization, kind)], a heap
        self._running, self._told = {}, {}                   # (organization, kind) -> [done, total]; what the file says of it
        self._mine = {}                                      # the same for those the window runs itself
        self._over = []                                      # of those, the ended ones still to be written down
        self._lately = set()                                 # what has ended since this look began: it may have read the file before that
        self._next = {}                                      # (organization, kind) -> when the next is due
        self._shift = 0.0                                    # a test's clock, against the real one
        self._ours, self._first, self._looked, self._stopping = False, True, False, False
        self._awake = threading.Event()

    # ------------------------------------------------------------ what others ask
    def next_at(self, org, kind):
        at = self._next.get((org, kind))
        return datetime.fromtimestamp(at) if at else None

    def active(self, *kinds):
        """[(organization, kind)] waiting or running."""
        with self._change:
            keys = [(o, k) for _a, _d, _n, o, k in self._queue] + list(self._running) + list(self._mine)
        return [key for key in keys if not kinds or key[1] in kinds]

    def scanning(self):
        """A scan round is going on (or may be: nothing has been looked at yet), so a report of the scan waits."""
        return not self._looked or bool(self.active("scan"))

    def note(self, org, kind, done, total):
        """How far along a job is."""
        with self._change:
            for jobs in (self._running, self._mine):
                if (org, kind) in jobs:
                    jobs[org, kind] = [done, total]

    def ended(self, org, kind, ok):
        """The window has run this one. ok False: it could not, and waits for the next time; None: it could not, and is still due (the
        next look tries again, not this moment: what is in its way may last)."""
        with self._change:
            if (org, kind) in self._mine:
                self._over.append((org, kind, self._told[org, kind][0], ok))
            self.release(org, kind)
        if ok is not None:
            self.wake()

    def release(self, org, kind):
        """This one is not in the window any more, however it ended."""
        with self._change:
            if self._mine.pop((org, kind), None) is not None:
                self._told.pop((org, kind), None)
                self._lately.add((org, kind))
                with _busy_lock:
                    _busy.discard((db.base_path(), org, kind))

    def in_window(self):
        with self._change:
            return list(self._mine)

    # ------------------------------------------------------------ the loop
    def run(self, stop, poll=POLL, after=None):
        """step() every few seconds until `stop` (an Event) is set; after(): called after each."""
        while not stop.is_set() and not self._stopping:
            self._awake.clear()
            try:
                self.step()
            except Exception as e:                           # one bad look must not end the schedule
                log.exception("the schedule could not be read")
                self.log(f"error: {type(e).__name__}: {e}")
            if after:
                after()
            if not stop.is_set() and not self._stopping:
                self._awake.wait(poll)

    def wake(self):
        """Look again now: a setting changed, something was asked for."""
        self._awake.set()

    def stop(self, seconds=30):
        """Start nothing more, and give the running ones this long. True when none is left. What waits stays due."""
        with self._change:
            self._stopping = True
            self._queue.clear()
        self.wake()
        self._write_over()
        return self.drain(seconds)

    def drain(self, seconds=None):
        with self._change:
            return self._change.wait_for(lambda: not self._queue and not self._running, seconds)

    def _clock(self):
        return time.time() + self._shift

    def step(self, now=None):
        """One look: what is due or asked for joins the queue, and the free places are filled. Returns [(organization, kind)] that joined."""
        from core import scansched, service
        now = now or datetime.now()
        at = now.timestamp()
        self._shift = at - time.time()
        with self._change:
            self._lately.clear()                             # (first: what ends from here on is not started again by this look)
        self._write_over()
        ours = service.owns_schedule()
        orgs = [db.GLOBAL] + [o["id"] for o in db.org_rows() if not o["archived"]]
        if ours and not self._ours:
            for org in [db.GLOBAL] + [o["id"] for o in db.org_rows()]:
                self._in(org, lambda: adopt(self.owner))
        self._ours = ours
        with self._change:                                   # removed or archived while it waited
            self._queue = [q for q in self._queue if q[3] in orgs]
            heapq.heapify(self._queue)
            self._change.notify_all()
        self._next = {k: v for k, v in self._next.items() if k[0] in orgs}
        if ours and not self._stopping:
            try:
                if scansched.scan_due(now) and not self.active("scan") and not self.hold():
                    scansched.begin(now, self.who)
            except Exception as e:
                self.log(f"scan failed: {type(e).__name__}: {e}")
        joined = []
        for org in orgs:
            self._in(org, lambda: joined.extend(self._look(org, at, now, ours)))
        self._first, self._looked = False, True
        self._fill()
        self._tell()
        return joined

    def _in(self, org, work):
        """Do this in the organization's file. One that fails is logged and leaves the others alone; one just removed is nothing at all."""
        try:
            with db.within(org):
                return work()
        except Exception as e:
            if not org or db.org_path(org).exists():
                log.exception("organization %s: its jobs could not be read or kept", org)
                self.log(f"{self._name(org)}error: {type(e).__name__}: {e}")

    @staticmethod
    def _name(org):
        return f"{db.org_name(org)}: " if org else ""

    def _look(self, org, at, now, ours):
        rows, joined = read(), []
        for kind in ("checks", "backup"):
            row, step = rows[kind], every(kind)
            if (step is None) != (not row["since"]):         # turned on or off since the last look
                row["since"] = 0.0 if step is None else at
                put(kind, since=row["since"])
            ahead = {f: at for f in ("last", "good", "since") if row[f] > at}
            if ahead:                                        # the clock was put back: counted from now, or none would run until it catches up
                row.update(ahead)
                put(kind, **ahead)
            due = due_at(row, step, at)
            if due is not None and self._first and db.get_setting("schedule_on_start" if kind == "checks" else "backup_on_start"):
                due = at
            start = due is not None and due <= at
            if step is None and not row["asked"]:            # turned off while it waited
                self._leave(org, kind)
            self._next[org, kind] = at + step if start else due
            if ours and row["asked"]:
                joined += self._join(org, kind, 0, due or at)
            elif ours and start:
                joined += self._join(org, kind, 1, due) if self.here is None or org != db.home() else self._here(org, kind, at)
        if ours and rows["scan"]["asked"]:
            joined += self._join(org, "scan", 1, at)
        if ours and self.topology:
            from core import periods
            if periods.is_due(db.get_setting("topology_schedule"), db.get_setting("topology_schedule_last"), now):
                joined += self._join(org, "topology", 1, at)
        return joined

    def _known(self, key):
        return key in self._running or key in self._mine or key in self._lately or any((o, k) == key for _a, _d, _n, o, k in self._queue)

    def _leave(self, org, kind):
        with self._change:
            left = [q for q in self._queue if q[3:] != (org, kind)]
            if len(left) == len(self._queue):
                return
            self._queue = left
            heapq.heapify(self._queue)
            self._told.pop((org, kind), None)
            self._change.notify_all()
        put(kind, state="", owner="")

    def _join(self, org, kind, first, due):
        with self._change:
            if first == 0 and any(q[0] and q[3:] == (org, kind) for q in self._queue):      # it waits for its schedule: asked for, it goes ahead
                self._queue = [(0, *q[1:]) if q[3:] == (org, kind) else q for q in self._queue]
                heapq.heapify(self._queue)
            if self._stopping or self._known((org, kind)) or (db.base_path(), org, kind) in _busy:
                return []                                    # never twice at once
            self._count += 1
            heapq.heappush(self._queue, (first, due, self._count, org, kind))
        return [(org, kind)]

    def _here(self, org, kind, at):
        """The organization being looked at goes through its section of the window, at once."""
        groups = self._groups(kind)
        with self._change:
            if self._stopping or self._known((org, kind)) or (db.base_path(), org, kind) in _busy:
                return []
            if groups is not None:
                self._mine[org, kind], self._told[org, kind] = [0, 0], (at, 0, 0)
                with _busy_lock:
                    _busy.add((db.base_path(), org, kind))
        if groups is None:
            put(kind, last=at, good=at)
            return []
        try:
            put(kind, state="running", owner=self.owner, started=at, done=0, total=0)
            self.here(org, kind, groups)
        except Exception:                                    # (a full disk, say) it is still due
            self.release(org, kind)
            raise
        return [(org, kind)]

    @staticmethod
    def _groups(kind):
        """The schedule's groups that this organization has; None when it names some and has none of them."""
        from core import service
        return service._groups_alive(db.get_setting("schedule_groups" if kind == "checks" else "backup_groups"))

    def _fill(self):
        """Start what there is a place for."""
        with db.within(db.GLOBAL):
            places = {"checks": max(1, min(MOST, int(db.get_setting("checks_at_once")))), "scan": SCANS, "topology": 1}
        go = []
        with self._change:
            if self._stopping:
                return
            for _o, k in self._running:
                places[LANE[k]] -= 1
            left = []
            while self._queue:
                q = heapq.heappop(self._queue)
                first, _due, _n, org, kind = q
                if places[LANE[kind]] > 0:
                    places[LANE[kind]] -= 1
                    self._running[org, kind] = [0, 0]
                    with _busy_lock:
                        _busy.add((db.base_path(), org, kind))
                    go.append((org, kind, not first))
                else:
                    left.append(q)
            self._queue = left                               # (popped in order, so still a heap)
        for org, kind, asked in go:
            try:
                self.spawn(lambda org=org, kind=kind, asked=asked: self._job(org, kind, asked))
            except Exception as e:                           # no thread to be had: it stays due
                self.log(f"{self._name(org)}{kind} could not start: {type(e).__name__}: {e}")
                self._gone(org, kind)

    def _tell(self):
        """What waits, and how far the running ones are, for the list. A few files each time, only what changed."""
        with self._change:
            waits = [(o, k) for _a, _d, _n, o, k in self._queue if self._told.get((o, k)) != "waiting" and k in KINDS]
            along = [(key, n) for jobs in (self._running, self._mine) for key, n in jobs.items()
                     if isinstance(self._told.get(key), tuple) and self._told[key][1:] != tuple(n)]
            for key in waits:
                self._told[key] = "waiting"
            for key, n in along:
                self._told[key] = (self._told[key][0], *n)
        for org, kind in waits:
            self._in(org, lambda: self._waits(kind))
            with self._change:
                waits_on = any(q[3:] == (org, kind) for q in self._queue)
            if not waits_on:                                 # it began meanwhile, and may even have ended
                self._in(org, lambda: self._waits_not(kind))
        for (org, kind), n in along:
            self._in(org, lambda: self._along(kind, n))

    def _waits_not(self, kind):
        with db.connect() as c:
            c.execute("UPDATE jobs SET state='', owner='' WHERE kind=? AND state='waiting' AND owner=?", (kind, self.owner))

    def _waits(self, kind):
        with db.connect() as c:                              # (it may have begun meanwhile)
            c.execute("INSERT OR IGNORE INTO jobs(kind) VALUES (?)", (kind,))
            c.execute("UPDATE jobs SET state='waiting', owner=? WHERE kind=? AND state=''", (self.owner, kind))

    def _along(self, kind, n):
        with db.connect() as c:
            c.execute("UPDATE jobs SET done=?, total=? WHERE kind=? AND state='running' AND owner=?", (*n, kind, self.owner))

    def _write_over(self):
        with self._change:
            over, self._over = self._over, []
        for org, kind, started, ok in over:
            self._in(org, lambda: put(kind, state="", owner="") if ok is None else self._close(kind, started, ok, "", False))

    # ------------------------------------------------------------ one job, on its own thread
    def _job(self, org, kind, asked):
        started, ok, said, results, names = self._clock(), False, "", [], []
        try:
            with db.within(org):
                if kind in KINDS:
                    asked = asked or bool(read()[kind]["asked"])
                    put(kind, state="running", owner=self.owner, started=started, done=0, total=0)
                    with self._change:
                        self._told[org, kind] = (started, 0, 0)
                results, names = self._do(org, kind, asked, started)
            ok = True
        except Exception as e:
            said = f"{type(e).__name__}: {e}"
            if not org or db.org_path(org).exists():         # (removed while it ran: nothing to say)
                log.exception("organization %s: %s failed", org, kind)
                self.log(f"{self._name(org)}{kind} failed: {said}")
        finally:
            if kind in KINDS:
                self._in(org, lambda: self._close(kind, started, ok, said, asked))
            try:
                if self.done and ok:
                    self.done(org, kind, results, names, asked)
            except Exception:
                log.exception("organization %s: what follows its %s failed", org, kind)
            self._gone(org, kind)
        try:
            self._fill()
        except Exception:
            log.exception("the next job could not start")    # the next look tries again

    def _gone(self, org, kind):
        with self._change:
            self._running.pop((org, kind), None)
            self._told.pop((org, kind), None)
            self._lately.add((org, kind))
            with _busy_lock:
                _busy.discard((db.base_path(), org, kind))
            self._change.notify_all()

    @staticmethod
    def _close(kind, started, ok, said, asked):
        fields = {"state": "", "owner": "", "last": started, "error": said}
        if ok:
            fields["good"] = started
        if asked:                                            # (one asked for while a scheduled one ran is still to come)
            fields["asked"] = 0
        put(kind, **fields)

    def _do(self, org, kind, asked, started):
        """The work itself, in the organization's file. Returns its results and the devices it covered."""
        from core import scansched, service, toposched
        count = [0, 0]

        def one(_rows):
            count[0] += 1
            self.note(org, kind, *count)
        when = f"{datetime.fromtimestamp(started):%Y-%m-%d %H:%M:%S} {self._name(org)}"
        if kind == "topology":
            self.log(f"{when}topology: {toposched.run(org, datetime.fromtimestamp(started))}")
            return [], []
        if kind == "scan":
            devices = scansched.devices()
            count[1] = len(devices)
            self.note(org, kind, *count)
            rows = scansched.scan(devices, one)
            self.log(f"{when}scan: {len(rows)} row(s)")
            return rows, [d["name"] for d in devices]
        groups = [] if asked else self._groups(kind)         # asked for by hand: every device, whatever the schedule names
        if groups is None:
            return [], []
        names = [d["name"] for d in service.own_devices(groups)]
        count[1] = len(names)
        self.note(org, kind, *count)
        run = service.run_checks if kind == "checks" else service.run_backups
        results = run(groups, do_notify=self.alerts, scheduled=not asked, own=True, on_result=one)
        if kind == "checks":
            self.log(f"{when}checks: {len(results)} result(s), {sum(1 for r in results if r.status not in ('OK', 'N/A'))} not OK")
        else:
            self.log(f"{when}backups: {len(results)} device(s), {sum(1 for r in results if r.status == 'WARN')} changed")
        return results, names
