"""The schedules while the window is open: checks, config backups and scans, a job for each organization (core/jobs.py, whose engine runs
here on a thread of its own), and topology discovery.

Each organization has its own schedule for checks and backups (Settings > Checks > Schedule and Config backups; one that does not set its
own follows Global's, as a separate run). Global's covers Global's own and Shared devices; an organization's, its own devices. The
schedule of the organization being looked at runs through the Results and Configs sections, so it shows there; the others run quietly
in the background, are stored in their own files and alert as usual. Archived organizations do not run."""
import logging
import threading

from PySide6.QtCore import QObject, Signal

from core import db, jobs
from core.threads import Thread

log = logging.getLogger(__name__)


def _ours():
    """False while Toner's service runs the schedule (it started first): the window then leaves it alone, and takes over once the
    service stops."""
    from core import service
    return service.owns_schedule()


class TopologyJob(Thread):
    """The topology discoveries that are due (Tools > Topology > Automatically), one organization after the other."""
    current = None

    def __init__(self, orgs, desktop=None):
        super().__init__()
        self.orgs, self.desktop = orgs, desktop

    def run(self):
        from core import toposched
        for org in self.orgs:
            try:
                log.info("topology %s: %s", org, toposched.run(org, desktop=self.desktop))
            except Exception:
                log.exception("scheduled topology discovery failed")


def start_topology(tab, desktop=None):
    """From the window's housekeeping: start the discoveries that are due, when this process owns the schedule and none is running. The map
    shows the new one when it ends."""
    from core import toposched
    if tab.running() or (TopologyJob.current and TopologyJob.current.isRunning()):
        return
    orgs = toposched.due_orgs()
    if orgs and _ours():
        TopologyJob.current = job = TopologyJob(orgs, desktop)
        job.finished.connect(tab.reload)
        job.start()


class _Rest(Thread):
    """Jobs still going when the window has closed, so that Toner knows of them as it ends (core.threads.leave), and so that the next
    sign-in doesn't start the same ones again beside them. sections: [(organization, kind, worker)] of those in a section."""

    def __init__(self, engine, sections):
        super().__init__()
        self.engine, self.sections = engine, sections

    def run(self):
        for org, kind, worker in self.sections:
            worker.wait()
            self.engine.release(org, kind)
        self.engine.drain()


class Schedules(QObject):
    background_done = Signal(int, list, list, bool)   # checks or backups in the background: organization, results, device names, whether
                                                      # they were on schedule (not asked for by hand), for the alerts
    scanned = Signal()                                # an organization's scheduled scan has ended
    asked = Signal(list)                              # these organizations' files now hold a request
    looked = Signal()                                 # the schedules were just read: the next run may be another
    _take = Signal(int, str, list)                    # run this in its section: organization, kind, groups
    DELAY = 2.0                                       # seconds before the first look: the window is drawn first

    def __init__(self, results, configs, scanning):
        super().__init__(results)                     # the section's child: Sign out deletes the window, and this with it
        self.results, self.configs, self.scanning = results, configs, scanning
        self.engine = self.loop = None
        self._sections = {}                           # kind -> (engine, organization, worker) of what runs in a section
        self._take.connect(self._run_here)
        self.looked.connect(self._shown)
        results.progress.connect(self._along)

    def apply(self):
        """Start, or look at the settings again now."""
        if self.engine is not None:
            self.engine.wake()
            return
        self.engine = jobs.Engine(log=log.info, here=self._here, done=self._done, alerts=False, hold=self.scanning.running)
        self.ending = threading.Event()
        self.loop = threading.Thread(target=self._loop, args=(self.engine, self.ending), daemon=True, name="toner-schedule")
        self.loop.start()

    def _loop(self, engine, ending):
        def after():
            if not ending.is_set():
                try:
                    self.looked.emit()
                except RuntimeError:                  # the window has just gone
                    ending.set()
        if not ending.wait(self.DELAY):
            engine.run(ending, after=after)

    def ask(self, orgs, kind="checks"):
        """Check organizations: note it in each one's file, off the window's thread (a hundred files take a moment). Whichever program
        runs the schedules starts them within a few seconds."""
        def work():
            done = []
            for org in orgs:
                try:
                    with db.within(org):
                        jobs.ask(kind)
                    done.append(org)
                except Exception:
                    log.exception("organization %s could not be asked for its %s", org, kind)
            if self.engine is not None:
                self.engine.wake()
                try:
                    self.asked.emit(done)
                except RuntimeError:                  # the window has just gone
                    pass
        threading.Thread(target=work, daemon=True, name="toner-ask").start()

    def next_at(self, kind="checks"):
        """When the organization being looked at runs next, or None."""
        return self.engine.next_at(db.home(), kind) if self.engine is not None else None

    def scanning_now(self):
        """A scheduled scan is running, or may be about to: a report of the scan waits."""
        return self.engine is None or self.engine.scanning()

    def shutdown(self, seconds=30):
        """Start nothing more. The jobs that are running are waited for; those in the queue stay due."""
        if self.engine is None:
            return
        engine, self.engine = self.engine, None
        self.ending.set()
        ended = engine.stop(seconds)
        engine.done = engine.here = None              # one that is still going has no window left to tell
        self.loop.join(5)
        left = [(org, kind, worker) for kind, (_e, org, worker) in self._sections.items() if worker.isRunning()]
        self._sections = {}
        for org, kind in engine.in_window():
            if (org, kind) not in [x[:2] for x in left]:
                engine.release(org, kind)
        if left or not ended:
            _Rest(engine, left).start()
        if TopologyJob.current is not None:
            TopologyJob.current.wait(int(seconds * 1000))

    # ---------------------------------------------------------------- from the engine's threads
    def _here(self, org, kind, groups):
        self._take.emit(org, kind, groups)
        return True

    def _done(self, org, kind, results, names, asked):
        if kind == "scan":
            self.scanned.emit()
        else:
            self.background_done.emit(org, results, names, not asked)

    # ---------------------------------------------------------------- on the window's
    def _run_here(self, org, kind, groups):
        engine, section = self.engine, self.results if kind == "checks" else self.configs
        if engine is None:
            return
        if org != db.home() or section.running():     # another organization was picked just now, or a run by hand is going: a backup is
            engine.ended(org, kind, None if org != db.home() or kind == "backup" else False)      # tried again soon, checks wait for the next time
            return
        try:
            section.start_scheduled(groups)
        except Exception:
            engine.ended(org, kind, False)
            raise
        if not section.running():                     # it has no device to run on
            engine.ended(org, kind, True)
            return
        self._sections[kind] = (engine, org, section.worker)
        section.worker.finished.connect(self._section_ended)      # (after the section's own, which stores the results)
        if section.worker.isFinished():               # so quick that the signal may have gone before
            self._section_ended()

    def _along(self, done, total):
        """The Results section's progress, when what it runs is the schedule's (not a run by hand)."""
        engine, org, worker = self._sections.get("checks", (None, 0, None))
        if engine is not None and worker is self.results.worker:
            engine.note(org, "checks", done, total)

    def _section_ended(self):
        for kind, (engine, org, worker) in list(self._sections.items()):
            if worker.isFinished():
                del self._sections[kind]
                engine.ended(org, kind, True)

    def _shown(self):
        at = self.next_at()
        self.results.schedule_note.setText(f"Next scheduled run: {at:%H:%M}" if at else "")
