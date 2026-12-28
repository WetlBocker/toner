"""Organizations, on the Global Overview in place of Network at a glance (a map of every organization's devices is too many dots to
read): one row per organization with its status and how many of its devices are down, failing or warned, the worst first. A row unfolds
to its five worst problems. A click or Enter on a row switches Toner to that organization; a box above finds one by name or code.
Archived organizations are listed last, once Show archived is ticked, and only to look at.

The list reads only the short summary each organization keeps of itself (core/orgsummary.py), on a thread of its own, never the
devices. One that no longer matches its organization's file is shown as it was until that thread has worked it out again. Beside it, the
same file says what the organization's checks, backup or scan are doing (core/jobs.py), whichever program runs them."""
import functools
import logging
import threading
import time

from PySide6.QtCore import QPointF, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFontMetrics, QIcon, QKeySequence, QPainter, QPixmap, QShortcut
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox, QHBoxLayout, QHeaderView, QTreeWidget, QTreeWidgetItem, QVBoxLayout,
                               QWidget)

from core import db, display, jobs, orgs, orgsummary
from core.threads import Thread
from ui import status as st
from ui import theme, viewonly
from ui.finder import SearchBox
from ui.widgets import EmptyHint, StatusDelegate

log = logging.getLogger(__name__)
COLS = ["Organization", "Status", "Down", "Failing", "Warnings", "Devices", "Last run"]
SHOWN = 12                                    # rows on show before the list scrolls
NUMBERS = (2, 3, 4, 5)                        # Down, Failing, Warnings, Devices: as wide as their heading, so the names have the room
RANK = Qt.ItemDataRole.UserRole + 1           # what a column sorts by (worst first in Status; numbers as numbers)
OID = Qt.ItemDataRole.UserRole + 2            # the organization a row stands for (0: Global's own devices)
ARCHIVED = "archived"
COUNTING = "Counting..."                      # its first summary is still being worked out
TRIES = 3                                     # times one is worked out in a row while its organization keeps changing
LOOK_EVERY, LOOK_BUSY = 15_000, 5_000         # ms between looks at what changed (by the queue, the service or the command line); while something runs
ADDED = ("devices", "enabled", "ok", "any_warning", "bad", "both")
DOING = {"checks": "Checking", "backup": "Backing up", "scan": "Scanning"}
WHEN = 6                                      # Last run, which says how far along a job is while there is one


def dot(colour, size=10):
    """An organization's colour as a small square icon, as the switcher shows it."""
    pm = QPixmap(size, size)
    pm.fill(QColor(colour or "#888888"))
    return QIcon(pm)


def mark(status, size=16):
    """A device's status as the small mark the map draws (None: a grey dot)."""
    return _mark(status, size, st.ink(status) if status else "")


@functools.lru_cache(64)
def _mark(status, size, _ink):                       # (its colour is part of what it is kept by: Settings > Appearance can change it)
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    st.mark(p, QPointF(size / 2, size / 2), status, size * 0.75, soft=True)
    p.end()
    return pm


def counts_text(down, failing, warned):
    """'1 down, 2 failing, 3 with a warning', leaving out what is 0."""
    return ", ".join(t for n, t in ((down, f"{down} down"), (failing, f"{failing} failing"), (warned, f"{warned} with a warning")) if n)


def problem_text(p):
    """One of a summary's worst problems in words: 'edge-fw: down for 2 h 5 min', 'core-sw: CPU: 99% (+2 more)'."""
    name = p["device"] + (" (PC)" if p["pc"] else "")
    if p["kind"] == "down":
        since = display.span(p["since"]) if p["since"] else ""
        return f"{name}: down" + (f" for {since}" if since else "")
    return f"{name}: " + display.said(display.check_name(p["check"]), p["message"]) + (f"  (+{p['more']} more)" if p["more"] else "")


def job_text(job):
    """'Waiting', 'Checking 23%' or '': short, so that the names keep their room. The row's tooltip has the numbers."""
    if not job or not job["state"]:
        return ""
    if job["state"] == "waiting":
        return "Waiting"
    return DOING[job["kind"]] + (f" {job['done'] * 100 // job['total']}%" if job["total"] else "")


def job_tip(job):
    """'Checking: 120 of 512 devices', or ''."""
    return f"{DOING[job['kind']]}: {job['done']} of {job['total']} devices" if job and job["state"] == "running" and job["total"] else ""


AFRESH = 60                                   # seconds after which an organization is read again even if its file is as it was: "Overdue"
                                              # and the end of a snooze come with time


def _stamp(org):
    """What an organization's file looks like on disk, and the schedule that makes it Overdue: the same as last time means there is
    nothing to read. Opening a file takes far longer than asking for its times, on Windows above all, and this is done every few seconds."""
    out = []
    p = db.org_path(org)
    for f in (p, p.with_name(p.name + "-wal")):
        try:
            st = f.stat()
            out.append((st.st_mtime_ns, st.st_size))
        except OSError:
            out.append(None)
    with db.within(db.GLOBAL):
        return (*out, db.get_setting("schedule_enabled"), db.get_setting("schedule_minutes"))


class Reader(Thread):
    """Reads the summaries asked for, all of them first, then works out again the ones that no longer match, one at a time. It ends
    when nothing is left (ask() then says no: start another)."""
    summary = Signal(int, object)             # organization, its summary
    job = Signal(int, object)                 # organization, what its jobs are doing (core/jobs.glance)

    def __init__(self, asked, seen=None):
        super().__init__()
        self.seen = {} if seen is None else seen              # organization -> (its _stamp when it was last read, when that was)
        self._lock = threading.Lock()
        self._asked, self._late, self._over = list(asked), [], False

    def ask(self, more):
        with self._lock:
            if self._over:
                return False
            self._asked += [o for o in more if o not in self._asked]
            return True

    def ended(self):
        return self._over

    def _next(self):
        """(organization, whether to work it out), or None when there is nothing left."""
        with self._lock:
            if self._asked and not self.isInterruptionRequested():
                return self._asked.pop(0), False
            if self._late and not self.isInterruptionRequested():
                return self._late.pop(0), True
            self._over = True
            return None

    def run(self):
        tries = {}
        while (step := self._next()) is not None:
            org, redo = step
            if org and not db.org_path(org).exists():         # removed meanwhile
                continue
            try:
                stamp, now = _stamp(org), time.monotonic()    # (before it is read: what changes meanwhile is read next time)
                was = self.seen.get(org)
                if not redo and was and was[0] == stamp and now - was[1] < AFRESH:
                    continue
                with db.within(org):
                    kept, matches = orgsummary.read()
                    if not redo:
                        self.job.emit(org, jobs.glance())
                    if redo and not matches:
                        orgsummary.update()
                        tries[org] = tries.get(org, 0) + 1
                        kept, matches = orgsummary.read()     # (what is kept: another program may have had a newer one)
            except Exception:
                if not self.isInterruptionRequested() and (not org or db.org_path(org).exists()):
                    log.exception("organization %s: its summary could not be read or worked out", org)
                continue
            if kept is not None:
                self.summary.emit(org, kept)
            if matches:
                self.seen[org] = stamp, now
            else:
                self.seen.pop(org, None)
            if not matches and org not in self._late and tries.get(org, 0) < TRIES:
                self._late.append(org)


class _Item(QTreeWidgetItem):
    """An organization's row sorts by its RANK in the column when it has one (a status, a number), else by its text. The problems
    under it stay in their order, whichever way the list is sorted."""
    place = None

    def __lt__(self, other):
        tree = self.treeWidget()
        if self.place is not None:
            up = tree is None or tree.header().sortIndicatorOrder() == Qt.SortOrder.AscendingOrder
            return self.place < other.place if up else self.place > other.place
        c = tree.sortColumn() if tree is not None else 0
        a, b = self.data(c, RANK), other.data(c, RANK)
        return a < b if a is not None and b is not None else self.text(c).lower() < other.text(c).lower()


class OrgBoard(QWidget):
    open_org = Signal(int)                   # a row was clicked or Enter pressed: switch Toner to that organization
    counted = Signal(str)                    # "3 of 52 need attention" or "all 52 OK", for the panel's title row
    totals = Signal(dict)                    # every summary added up (ADDED), the newest "last_run", and how many are "left" to count

    def __init__(self, page=None):
        super().__init__()
        self.find = SearchBox("Search organizations", page=page)
        self.find.setMaximumWidth(16777215)
        self.find.textChanged.connect(self._filter)
        t = self.tree = QTreeWidget()
        t.setAccessibleName("Organizations")
        t.setHeaderLabels(COLS)
        t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        t.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        t.setUniformRowHeights(True)
        t.setIndentation(20)
        t.setExpandsOnDoubleClick(False)                    # (a click has already gone to the organization)
        t.setItemDelegateForColumn(1, StatusDelegate(t))
        t.setTextElideMode(Qt.TextElideMode.ElideRight)
        hh = t.header()
        hh.setStretchLastSection(False)
        hh.setSectionsMovable(False)
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for c in range(1, len(COLS)):
            hh.setSectionResizeMode(c, QHeaderView.ResizeMode.Fixed if c in NUMBERS else QHeaderView.ResizeMode.ResizeToContents)
        hh.setSortIndicatorClearable(True)                  # a third click on a heading: worst first again
        hh.setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
        t.setSortingEnabled(True)
        hh.sortIndicatorChanged.connect(lambda c, _order: self._paint(True) if c < 0 else None)
        t.itemClicked.connect(lambda item, _col: self._open(item))
        t.itemExpanded.connect(lambda item: self._unfold(item, True))
        t.itemCollapsed.connect(lambda item: self._unfold(item, False))
        for key in ("Return", "Enter"):
            QShortcut(QKeySequence(key), t, activated=lambda: self._open(t.currentItem()), context=Qt.ShortcutContext.WidgetShortcut)
        self.hint = EmptyHint(t, "No organizations match", wrap=True)
        self.hint.hide()
        self.old = QCheckBox("Show archived")
        self.old.setToolTip("List archived organizations too. Opening one lets you look at it: nothing in it can be changed or checked")
        self.old.toggled.connect(lambda _on: self.fill())
        self.old.hide()                      # (there are none)
        self.summary = ""
        self.listed = []                     # [(id, name, colour)], Global first
        self.put_away = []                   # the archived ones, while they are shown: no part of the cards or the counts
        self.known = {}                      # organization -> the newest summary read
        self.jobs = {}                       # organization -> what its jobs are doing
        self.seen = {}                       # organization -> how its file was when it was read (Reader)
        self.unfolded = set()
        self._lines = {}                     # organization -> its problems as they are shown
        self._shown = None                   # what the rows were made from, so the same is not drawn again
        self.reader, self._closed = None, False
        self._soon = QTimer(self)            # summaries come in one by one: drawn a moment after the first
        self._soon.setSingleShot(True)
        self._soon.setInterval(150)
        self._soon.timeout.connect(self._paint)
        self._again = QTimer(self)
        self._again.setInterval(LOOK_EVERY)
        self._again.timeout.connect(self._tick)
        self._again.start()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        top = QHBoxLayout()
        top.setSpacing(12)
        top.addWidget(self.find, 1)
        top.addWidget(self.old)
        lay.addLayout(top)
        lay.addWidget(t, 1)

    # ---------------------------------------------------------------- reading
    def fill(self):
        """The organizations there are now, with what is known of each; then every summary is read again."""
        rows = [(o["id"], o["name"] + (f" ({o['code']})" if o.get("code") else ""), o["colour"], bool(o["archived"])) for o in orgs.list_orgs()]
        self.old.setVisible(any(r[3] for r in rows))
        self.listed = [(0, "Global", "")] + [r[:3] for r in rows if not r[3]]
        self.put_away = [r[:3] for r in rows if r[3]] if self.old.isChecked() else []
        ids = [o for o, _n, _c in self.listed + self.put_away]
        self.known, self.jobs = ({o: x for o, x in d.items() if o in ids} for d in (self.known, self.jobs))
        for o in [o for o in list(self.seen) if o not in self.known]:
            self.seen.pop(o, None)
        self._paint()
        self.look(ids)

    def look(self, ids):
        """Read these organizations' summaries, and work out again those that no longer match."""
        if self._closed or (self.reader is not None and self.reader.ask(ids)):
            return
        self.reader = Reader(ids, self.seen)
        self.reader.summary.connect(self._got)
        self.reader.job.connect(self._got_job)
        self.reader.finished.connect(self._done)
        self.reader.start()

    def busy(self):
        """Something is still being read or worked out, or is about to be drawn."""
        return self._soon.isActive() or self.reader is not None

    def _done(self):
        if self.sender() is self.reader:                    # (it comes after the last of its summaries)
            self.reader = None

    def _got(self, org, summary):
        same, self.known[org] = self.known.get(org) == summary, summary
        if not same and not self._soon.isActive():
            self._soon.start()

    def _got_job(self, org, job):
        same, self.jobs[org] = self.jobs.get(org) == job, job
        if not same and not self._soon.isActive():
            self._soon.start()
        pace = LOOK_BUSY if any(j["state"] for j in self.jobs.values()) else LOOK_EVERY
        if self._again.interval() != pace:
            self._again.setInterval(pace)

    def _tick(self):
        if self.isVisible() and self.listed:
            self._paint()
            self.look([o for o, _n, _c in self.listed])

    def shutdown(self):
        """Toner closes or signs out: the one being worked out is finished, the rest is left for the next start."""
        self._closed = True
        self._again.stop()
        if self.reader is not None:
            self.reader.requestInterruption()
            self.reader.wait(3000)

    def resume(self):
        """It did not close after all."""
        self._closed = False
        self._again.start()

    # ---------------------------------------------------------------- drawing
    def _rows(self):
        """[(id, name, colour, summary or None, "12 min ago", [(text, status for its mark, quiet)])], worst first."""
        out = []
        for oid, name, colour in self.listed:
            s, job = self.known.get(oid), self.jobs.get(oid) or {}
            if s and job.get("late") and orgsummary.RANK[s["status"]] < orgsummary.RANK["Overdue"]:
                s = {**s, "status": "Overdue"}
            if oid == 0 and not (s and s["devices"]):
                continue                                               # Global has no devices of its own
            lines = [(problem_text(p), None if p["kind"] == "down" and not p["red"] else {"down": "ERROR", "failing": "FAIL"}.get(p["kind"], "WARN"),
                      p["kind"] == "down" and not p["red"]) for p in (s or {}).get("problems", [])]
            when = job_text(job) or (display.ago(s["last_run"]) if s and s["last_run"] else "never" if s else "")
            out.append((oid, name, colour, s, when, lines))
        out.sort(key=lambda r: (-orgsummary.RANK[r[3]["status"]], -r[3]["down"], -r[3]["failing"], -r[3]["warned"], r[1].lower()) if r[3] else (2, 0, 0, 0, r[1].lower()))
        for oid, name, colour in sorted(self.put_away, key=lambda o: o[1].lower()):       # under all the others, whatever they need
            s = self.known.get(oid)
            out.append((oid, name, colour, {**(s or dict.fromkeys(("devices", "last_run"), "")), "status": ARCHIVED},
                        display.ago(s["last_run"]) if s and s["last_run"] else "", []))
        return out

    def _paint(self, anyway=False):
        if not anyway and QApplication.mouseButtons() != Qt.MouseButton.NoButton:
            self._soon.start()                              # a button is down: the row under it stays until it is let go
            return
        rows = self._rows()
        look = theme.current() or {}
        now = ([(*r[:4], r[5]) for r in rows], look.get("muted"), look.get("surface"))
        if now == self._shown and not anyway:                          # only the times and how far the jobs are
            whens = {r[0]: r[4] for r in rows}
            for i in range(self.tree.topLevelItemCount()):
                item = self.tree.topLevelItem(i)
                oid = item.data(0, OID)
                if item.text(WHEN) != whens[oid]:
                    item.setText(WHEN, whens[oid])
                item.setToolTip(WHEN, job_tip(self.jobs.get(oid)) or item.toolTip(0))
            return
        self._shown = now
        self._lines = {r[0]: r[5] for r in rows}
        muted, t = QColor(look.get("muted", "#888888")), self.tree
        at, order = t.header().sortIndicatorSection(), t.header().sortIndicatorOrder()
        current, scrolled = t.currentItem(), t.verticalScrollBar().value()
        keep = (current.data(0, OID), current.place) if current is not None else None
        t.blockSignals(True)
        t.setSortingEnabled(False)
        t.clear()
        for oid, name, colour, s, when, lines in rows:
            old = s is not None and s["status"] == ARCHIVED
            rank = -3 if old else orgsummary.RANK[s["status"]] if s else -2
            quiet = rank <= 1                                          # warnings only, OK or never checked: quiet
            cells = [(name, None), (s["status"] if s else COUNTING, rank)] + [(str(s[k]), s[k]) if s and s.get(k, "") != "" and not (old and k != "devices") else ("", -2 if old else -1)
                                                                                      for k in ("down", "failing", "warned", "devices")]
            cells.append((when, s["last_run"] if s else ""))
            item = _Item([text for text, _key in cells])
            tip = f"Look at {name}. {viewonly.TIP}" if old else f"Switch Toner to {name}" if oid else name
            for j, (_text, key) in enumerate(cells):
                item.setData(j, RANK, key)
                item.setToolTip(j, tip)
                if j >= 2:
                    item.setTextAlignment(j, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                if quiet and (j != 1 or rank < 0):                     # (a status word with a chip has its own colours)
                    item.setForeground(j, muted)
            if s and s["status"] == "Overdue":                         # (about Toner's own work, so not one of the chips)
                item.setForeground(1, QColor(st.ink("WARN")))
                f = item.font(1)
                f.setBold(True)
                item.setFont(1, f)
                item.setToolTip(1, "Its scheduled checks are more than half an interval late")
            item.setData(0, OID, oid)
            item.setToolTip(WHEN, job_tip(self.jobs.get(oid)) or tip)
            item.setIcon(0, dot(colour))
            f = item.font(0)
            f.setBold(not quiet)
            item.setFont(0, f)
            t.addTopLevelItem(item)
            if lines:
                item.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)
                if oid in self.unfolded:
                    self._add_lines(item)
                    item.setExpanded(True)
            if keep and keep[0] == oid:
                t.setCurrentItem(item if keep[1] is None or keep[1] >= item.childCount() else item.child(keep[1]))
        t.header().setSortIndicator(at, order)
        t.setSortingEnabled(True)
        t.blockSignals(False)
        self._fit_numbers()
        self._filter()
        t.verticalScrollBar().setValue(scrolled)
        rows = [r for r in rows if not (r[3] and r[3]["status"] == ARCHIVED)]
        known = [r[3] for r in rows if r[3]]
        need = sum(1 for s in known if orgsummary.RANK[s["status"]] > 0)
        parts = [f"{need} of {len(rows)} need attention"] if need else []
        if len(known) < len(rows):
            parts.append(f"counting, {len(rows) - len(known)} to go")
        elif rows and not need:
            parts = [f"all {len(rows)} OK"] if all(s["status"] == "OK" for s in known) else [f"0 of {len(rows)} need attention"]
        self.summary = ", ".join(parts)
        self.counted.emit(self.summary)
        self.add_up()

    def add_up(self):
        """Tell the cards over the list."""
        known = [self.known[o] for o, _n, _c in self.listed if o in self.known]
        self.totals.emit({**{k: sum(s[k] for s in known) for k in ADDED}, "last_run": max((s["last_run"] for s in known), default=""),
                          "left": len(self.listed) - len(known)})

    def sort_by(self, what=""):
        """The most first in a column ("devices", "failing", "warned"); "": worst first, as the list is by itself. A card was clicked."""
        c = {"failing": 3, "warned": 4, "devices": 5}.get(what, -1)
        self.tree.header().setSortIndicator(c, Qt.SortOrder.DescendingOrder if c >= 0 else Qt.SortOrder.AscendingOrder)
        self.tree.scrollToTop()

    def _add_lines(self, item):
        """The problems under a row, made when it is first unfolded (five for each of a hundred organizations take a while to draw)."""
        oid, muted = item.data(0, OID), QColor((theme.current() or {}).get("muted", "#888888"))
        for n, (text, status, faint) in enumerate(self._lines.get(oid, [])):
            line = _Item([text])
            line.place = n
            line.setData(0, OID, oid)
            line.setIcon(0, QIcon(mark(status)))
            line.setToolTip(0, text)
            if faint:
                line.setForeground(0, muted)
            item.addChild(line)
            line.setFirstColumnSpanned(True)

    def _unfold(self, item, on):
        if on and not item.childCount():
            self._add_lines(item)
        (self.unfolded.add if on else self.unfolded.discard)(item.data(0, OID))
        self._fit()

    def _fit(self):
        """As high as its rows, up to SHOWN of them."""
        t, rows = self.tree, 0
        for i in range(t.topLevelItemCount()):
            item = t.topLevelItem(i)
            if not item.isHidden():
                rows += 1 + (item.childCount() if item.isExpanded() else 0)
        high = t.sizeHintForIndex(t.model().index(0, 0)).height() if t.topLevelItemCount() else 28
        t.setFixedHeight(t.header().sizeHint().height() + high * max(1, min(rows, SHOWN)) + 2 * t.frameWidth() + 2)

    def _fit_numbers(self):
        """The number columns as wide as their bold heading and its padding (Qt leaves room for a sort arrow besides)."""
        hh = self.tree.header()
        f = hh.font()
        f.setBold(True)
        fm = QFontMetrics(f)
        pad = (theme.current() or {}).get("pad_header", "6px 8px").split()
        side = int(pad[-1][:-2]) if pad and pad[-1].endswith("px") else 8
        for c in NUMBERS:
            text = max([COLS[c]] + [self.tree.topLevelItem(r).text(c) for r in range(self.tree.topLevelItemCount())], key=fm.horizontalAdvance)
            hh.resizeSection(c, fm.horizontalAdvance(text) + 2 * side + 6)

    def _filter(self, *_):
        words = self.find.text().strip().lower()
        shown = 0
        for i in range(self.tree.topLevelItemCount()):
            item = self.tree.topLevelItem(i)
            hit = not words or words in item.text(0).lower()
            item.setHidden(not hit)
            shown += hit
        self.hint.setVisible(bool(words) and not shown)
        self._fit()

    def _open(self, item):
        if item is not None and item.data(0, OID):
            self.open_org.emit(int(item.data(0, OID)))
