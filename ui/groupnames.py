"""The groups offered by the pickers in Settings (vendors, locations, folders and tags). With Global picked they are Global's own at
once, and every organization's as soon as a thread has gathered the names, one organization after another: a group only one of them has
can be picked for Global's schedule. Only the names of groups are gathered, never which devices are in them."""
import logging
import time
import weakref

import shiboken6
from PySide6.QtCore import QObject, Signal
from PySide6.QtWidgets import QDialog

from core import db
from core.threads import Thread

log = logging.getLogger(__name__)
FRESH = 60                                       # seconds the names are good for before they are gathered again


class _Gather(Thread):
    found = Signal(object)                       # {organization: its labels}

    def run(self):
        out = {}
        for org in db.each_org()[1:]:
            if self.isInterruptionRequested():
                return
            try:
                with db.within(org):
                    out[org] = db.own_labels()
            except Exception:
                if db.org_path(org).exists():    # (else removed meanwhile)
                    log.exception("organization %s: its groups could not be read", org)
        self.found.emit(out)


class _Names(QObject):
    ready = Signal()                             # the organizations' names have arrived

    def __init__(self):
        super().__init__()
        self.known, self.at, self.worker, self.pickers = {}, 0.0, None, weakref.WeakSet()

    def ask(self):
        """Gather the names, unless that was done a moment ago or is going on."""
        if self.worker is not None or not db.above_orgs() or time.monotonic() - self.at < FRESH and self.at:
            return
        self.worker = _Gather()
        self.worker.found.connect(self._found)
        self.worker.finished.connect(self._ended)
        self.worker.start()

    def _found(self, known):
        self.known, self.at = known, time.monotonic()
        for p in list(self.pickers):
            if shiboken6.isValid(p):
                _fill(p, p.selected())
        self.ready.emit()

    def _ended(self):
        self.worker = None


_names = None


def names():
    global _names
    if _names is None or not shiboken6.isValid(_names):
        _names = _Names()
    return _names


def shutdown():
    """Toner closes or signs out."""
    n = names()
    if n.worker is not None:
        n.worker.requestInterruption()
        n.worker.wait(3000)
    n.known, n.at = {}, 0.0


def labels():
    """Every group known of now: the picked organization's, and with Global picked every organization's gathered so far."""
    own = db.group_labels()[1:]
    if not db.above_orgs():
        return own
    here = set(db.each_org())
    return db.sort_labels(set(own).union(*(ls for org, ls in names().known.items() if org in here)))


def scopes():
    """What a threshold override can be for: those groups, and the picked organization's own devices by name."""
    return labels() + [f"Device: {d['name']}" for d in db.list_devices()]


def _fill(picker, ticked):
    skip, also = picker.property("skipGroups") or "", getattr(picker, "also_offered", list)()
    offered = ([db.ALL_DEVICES] if picker.property("offerAll") else []) + [l for l in labels() if not (skip and l.startswith(skip))] + also
    if db.above_orgs():                          # not gathered yet, or no device is in it now: it stays ticked, so that saving the page
        offered += [l for l in ticked if l not in offered]      # does not turn "these groups" into "every device" (nor lose a single device)
    if list(picker.boxes) != offered:
        picker.set_labels(offered)
    picker.set_selected(ticked)


def offer(picker, ticked=None, skip="", also=None, every=False):
    """Fill a GroupPicker with the groups there are, and again when the organizations' arrive. ticked: what is picked (None: what is
    picked in it now); skip: leave out the labels that start with this; also(): more to offer, after the groups; every: "All devices" is a choice too."""
    picker.setProperty("skipGroups", skip)
    picker.setProperty("offerAll", every)
    if also is not None:
        picker.also_offered = also
    n = names()
    n.pickers.add(picker)
    if picker.isVisible() or picker.parentWidget() is None or isinstance(picker.window(), QDialog):      # (Settings asks when it is opened)
        n.ask()
    _fill(picker, picker.selected() if ticked is None else list(ticked))
