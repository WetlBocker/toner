"""History: every check result in a time range, charts of any checks over time, and the reports (CSV, HTML, PDF of the rows shown,
and the trend report), which used to be a section of their own."""
import bisect
import math
import os
import re
from datetime import datetime, timedelta

import pyqtgraph as pg
from PySide6.QtCore import QAbstractItemModel, QModelIndex, QPoint, Qt, QTimer, QUrl
from PySide6.QtGui import QColor, QDesktopServices, QFont, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import (QAbstractItemView, QComboBox, QDialog, QFileDialog, QFrame, QGridLayout, QLabel, QPushButton, QScrollArea, QSizePolicy,
                               QSplitter, QTabWidget, QTableWidget, QTreeView, QTableWidgetItem, QToolButton, QVBoxLayout, QWidget)
from core import backup, brand, db, display, heatgrid, reports, scope, trends
from core.chartkinds import across_kind, over_time_kind, shown_name, stored_names
from core.firmware import human_size
from core.reports import COLORS, fg_for
from drivers.base import SEVERITY, Result, is_problem
from ui import theme
from ui.detaillist import DetailList
from ui.toast import toast
from ui.kit import CommandBar
from ui.theme import SPACE
from ui.widgets import EmptyHint, FlowLayout, GroupPicker, StatusDelegate, flow, remember_sizes
from ui.finder import FilterButton, SearchBox, device_sections, listed_devices, shown_devices, wants_archived
from ui import chartspec
from ui.timerange import TimeRange
from ui.webchart import ChartView, fit_text
from ui import status as st

PCT_CHECKS = ("cpu", "memory")
ACROSS_SWITCH = (("Latest", 0), ("7-day average", 7), ("30-day average", 30), ("90-day average", 90))
RING_SEGMENTS = (("Up", "OK"), ("Err-disabled", "WARN"), ("Down", "FAIL"))
WORST = {"FAIL": 0, "ERROR": 0, "WARN": 1, "OK": 2}                     # worst first
DISK_CHECKS = ("disk", "disks", "storage", "flash", "log disk", "pool space", "datasets")      # their marks are the "disk" thresholds
PCT_GAUGES = DISK_CHECKS + ("cpu", "memory", "utilization", "sessions", "channel_util", "wan usage")


SERIES_COLORS = ["#f59e0b", "#10b981", "#ef4444", "#8b5cf6", "#06b6d4", "#ec4899", "#84cc16", "#f97316"]


def is_percent(check):
    return check.split(" (")[0] in PCT_CHECKS + ("sessions", "wan usage") or check.startswith("channel util")


def fmt_value(check, v):
    """A measured value the way a person would read it."""
    base = check.split(" (")[0]
    plain = lambda x, nd: f"{x:,.{nd}f}".rstrip("0").rstrip(".") if "." in f"{x:,.{nd}f}" else f"{x:,.{nd}f}"
    if is_percent(check):
        return plain(v, 1) + "%"
    if base == "temperature":
        return plain(v, 1) + " \u00b0C"
    if base == "uptime":
        return display.uptime(v)
    return plain(v, 2)


def is_uptime(check):
    return check.split(" (")[0] == "uptime"


def uptime_axis(peak_hours):
    """Grid lines for an uptime chart at round numbers of hours or days: [(hours, label)], the last one at or above the peak."""
    steps = (1, 2, 3, 6, 12, 24, 48, 72, 168, 336, 720, 1440, 2160, 4320, 8760)      # an hour up to a year
    want = max(float(peak_hours) * 1.05, 1.0)
    step = next((s for s in steps if want / s <= 5), math.ceil(want / 5 / 8760) * 8760)
    top = math.ceil(want / step) * step
    label = (lambda h: f"{h:g} h") if step < 24 else (lambda h: f"{h / 24:g} d")
    return float(top), [(k * step, label(k * step)) for k in range(int(round(top / step)) + 1)]


def nice_axis(peak):
    """Grid lines at round numbers (0, 20, 40 ... or 0, 250, 500 ...) with the last at or above the peak: (top, [(value, label)])."""
    peak = float(peak) if peak and peak > 0 else 1.0
    magnitude = 10 ** math.floor(math.log10(peak / 4))
    step = next(m * magnitude for m in (1, 2, 2.5, 5, 10) if peak * 1.04 / (m * magnitude) <= 5)
    top = math.ceil(peak * 1.04 / step - 1e-9) * step
    n = int(round(top / step))
    decimals = next(d for d in range(0, 6) if abs(round(step, d) - step) < 1e-9 or d == 5)
    fmt = lambda v: f"{v:,.{decimals}f}"
    return float(top), [(round(k * step, 9), fmt(k * step)) for k in range(n + 1)]


def restarts(points):
    """The times a device restarted: where its uptime fell from one run to the next. [(time, uptime before, uptime after)]."""
    out = []
    for (_, before), (stamp, after) in zip(points, points[1:]):
        if after < before - 0.02:                         # more than a minute less than last time
            out.append((stamp, before, after))
    return out


def uptime_caption(points):
    """'Up for 27:12:03:45, since 2026-09-14 08:12. Restarted 2 times in this period.' for one device's uptime."""
    if not points:
        return ""
    stamp, hours = points[-1]
    text = f"Up for {display.uptime(hours)}"
    try:
        text += ", since " + (datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S") - timedelta(hours=hours, seconds=-30)).strftime("%Y-%m-%d %H:%M")
    except ValueError:
        pass
    n = len(restarts(points))
    return text + (f".  Restarted {n} time{'s' if n != 1 else ''} in this period." if n else ".  No restarts in this period.")


def scale_key(check, points):
    """Checks that can share one vertical axis: all the percentages, then plain numbers by order of magnitude."""
    if is_percent(check):
        return (0, 0)
    if is_uptime(check):
        return (2, 0)                                      # uptime is a time, not a count: its own chart, in days
    peak = max((abs(v) for _, v in points), default=0)
    return (1, int(math.floor(math.log10(peak))) if peak >= 1 else 0)


def scale_title(key):
    if key[0] == 0:
        return "Percent"
    if key[0] == 2:
        return "Uptime (days:hours:minutes:seconds)"
    lo = 10 ** key[1]
    return "Values up to 10" if key[1] == 0 else f"Values {lo:,} to {lo * 10:,}"


class RunAxis(pg.AxisItem):
    """The time axis: runs are evenly spaced (one step each), labelled with when they ran."""

    def __init__(self, chart):
        super().__init__("bottom")
        self.chart = chart

    def tickValues(self, minVal, maxVal, size):
        n = len(self.chart.stamps)
        if not n:
            return []
        lo, hi = max(0, math.ceil(minVal)), min(n - 1, math.floor(maxVal))
        if hi < lo:
            return []
        room = max(1, int(size // 110))                      # about one label per 110 pixels
        step = max(1, math.ceil((hi - lo + 1) / room))
        return [(step, list(range(lo, hi + 1, step)))]

    def tickStrings(self, values, scale, spacing):
        out = []
        for v in values:
            i = int(round(v))
            stamp = self.chart.stamps[i] if 0 <= i < len(self.chart.stamps) else ""
            out.append(stamp[5:16] if len(stamp) >= 16 and stamp[4] == "-" else stamp)      # 'MM-DD HH:MM'
        return out


class TrendChart(QFrame):
    """One chart: one or more checks that share a vertical axis, drawn with pyqtgraph. Hover to read the measured values; drag
    across it to zoom in on a stretch of time and double-click to zoom back out; click a name above it to hide that check."""

    def __init__(self, title=""):
        super().__init__()
        self.title = title
        self.series, self.th, self.marks = [], None, []    # series: [(check name, [(time, value)], colour)]; marks: [(time, value)] in red
        self.hover = None                          # index of the run under the mouse
        self.stamps, self.curves = [], {}
        self.setMinimumSize(260, 230)
        self.setObjectName("trendChart")
        self.caption = QLabel()
        self.caption.setProperty("muted", True)
        self.legend = QWidget()
        self.legend_lay = FlowLayout(12, 2)
        self.legend.setLayout(self.legend_lay)
        self.empty = QLabel("Select one or more checks")
        self.empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty.setProperty("muted", True)
        self.axis = RunAxis(self)
        self.plot = pg.PlotWidget(axisItems={"bottom": self.axis})
        self.plot.setMenuEnabled(False)                         # pyqtgraph's own menu and "A" button are not part of Toner
        self.plot.hideButtons()
        # its size hint (the scene, up to 2/3 of the screen) made a panel's chart taller than the panel, so it scrolled inside it
        self.plot.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Ignored)
        self.plot.setMouseEnabled(x=True, y=False)              # zoom in time only; the scale stays put
        self.vb = self.plot.getViewBox()
        self.vb.setMouseMode(pg.ViewBox.RectMode)               # drag across a stretch of time to zoom in on it
        self.plot.scene().sigMouseMoved.connect(self._moved)
        self.plot.scene().sigMouseClicked.connect(self._clicked)
        self.guide = pg.InfiniteLine(angle=90, movable=False)
        self.readout = pg.TextItem(anchor=(0, 0))
        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 10, 12, 8)
        lay.setSpacing(4)
        for w in (self.caption, self.legend, self.empty, self.plot):
            lay.addWidget(w)
        lay.setStretch(3, 1)
        self.set_series([])

    def set_series(self, series, th=None, title=None, marks=()):
        if title is not None:
            self.title = title
        self.series = [s for s in series if s[1]]
        self.marks = list(marks)
        self.th = th if len(self.series) == 1 else None      # thresholds only make sense for one check
        self.hover = None
        self.draw()

    # ---------- drawing ----------
    def draw(self):
        tk = theme.current() or {}
        col = lambda k, d: QColor(tk.get(k, d))
        surface, border, muted, text = col("surface", "#ffffff"), col("border", "#dddddd"), col("muted", "#777777"), col("text", "#222222")
        self.setStyleSheet(f"QFrame#trendChart {{ background: {surface.name()}; border: 1px solid {border.name()}; "
                           f"border-radius: {tk.get('r_card', 8)}px; }}")          # the look's corners, as the cards round it have
        self.plot.setBackground(surface)
        for name in ("left", "bottom"):
            ax = self.plot.getAxis(name)
            ax.setPen(pg.mkPen(border))
            ax.setTextPen(pg.mkPen(muted))
        self.plot.clear()
        self.curves = {}
        self.plot.addItem(self.guide, ignoreBounds=True)
        self.plot.addItem(self.readout, ignoreBounds=True)
        self.guide.setPen(pg.mkPen(muted, width=1, style=Qt.PenStyle.DashLine))
        self.guide.hide()
        self.readout.hide()
        while self.legend_lay.count():
            w = self.legend_lay.takeAt(0).widget()
            if w:
                w.deleteLater()
        self.caption.setText(self.title)
        self.caption.setVisible(bool(self.title))
        has = bool(self.series or self.marks)               # red marks alone (a device that never answered) still draw
        self.empty.setVisible(not has)
        self.plot.setVisible(has)
        many = len(self.series) > 1
        named = has and (many or bool(self.title))           # names above the chart: several checks, or a captioned one
        self.legend.setVisible(named)
        if not has:
            self.stamps = []
            return
        self.stamps = sorted({s for _, pts, _ in self.series for s, _ in pts} | {s for s, _ in self.marks})     # runs, evenly spaced in time order
        pos = {s: i for i, s in enumerate(self.stamps)}
        allpct = bool(self.series) and all(is_percent(c) for c, _, _ in self.series)
        peak = max((v for _, pts, _ in self.series for _, v in pts), default=0)
        only_uptime = bool(self.series) and all(is_uptime(c) for c, _, _ in self.series)
        if only_uptime:
            hi, grid = uptime_axis(peak)                         # round days, so the lines read as 7 d, 14 d, 21 d
        elif allpct:
            hi, grid = 100.0, [(v, f"{v:.0f}") for v in (0, 25, 50, 75, 100)]
        else:
            hi, grid = nice_axis(peak)
        left = self.plot.getAxis("left")
        left.setTicks([grid])
        self.plot.showGrid(x=False, y=True, alpha=0.35)
        self.vb.setLimits(xMin=-0.5, xMax=max(0.5, len(self.stamps) - 0.5), minXRange=1)
        self.plot.setYRange(0, hi, padding=0.02)
        self._full()
        if only_uptime:                                           # a drop in uptime is a restart: mark where, behind the lines
            red = st.qink("FAIL")
            red.setAlpha(150)
            for _c, points, _color in self.series:
                for stamp, _before, _after in restarts(points):
                    self.plot.addItem(pg.InfiniteLine(pos=pos[stamp], angle=90, pen=pg.mkPen(red, width=1.4, style=Qt.PenStyle.DashLine)))
                    if not many:
                        label = pg.TextItem("restart", color=st.qink("FAIL"), anchor=(0, 0))
                        label.setPos(pos[stamp], hi)
                        self.plot.addItem(label)
        if self.th and allpct:
            for key, c in (("warn", st.ink("WARN")), ("fail", st.ink("FAIL"))):
                self.plot.addItem(pg.InfiniteLine(pos=self.th[key], angle=0, pen=pg.mkPen(QColor(c), width=1.2, style=Qt.PenStyle.DashLine)))
        for c, points, color in self.series:
            xs, ys = [pos[s] for s, _ in points], [v for _, v in points]
            fill = None
            if not many:                                          # a soft fill under a single line
                soft = QColor(color)
                soft.setAlpha(45)
                fill = pg.mkBrush(soft)
            curve = self.plot.plot(xs, ys, pen=pg.mkPen(color, width=2.2), symbol="o", symbolSize=6, symbolBrush=color,
                                   symbolPen=pg.mkPen(surface, width=1.2), fillLevel=0 if fill else None, brush=fill)
            self.curves[c] = curve
            if named:
                self.legend_lay.addWidget(self._legend_button(c, color, text))
        if self.marks:                                            # checks with no answer (reachability): red points
            self.plot.plot([pos[s] for s, _ in self.marks], [v for _, v in self.marks], pen=None, symbol="o", symbolSize=9,
                           symbolBrush=st.qink("FAIL"), symbolPen=pg.mkPen(surface, width=1.2))

    def _legend_button(self, check, color, text):
        b = QToolButton()
        b.setText(display.check_name(check))
        b.setCheckable(True)
        b.setChecked(True)
        b.setAutoRaise(True)
        b.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        dot = QPixmap(10, 10)
        dot.fill(Qt.GlobalColor.transparent)
        p = QPainter(dot)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(color))
        p.drawEllipse(0, 0, 10, 10)
        p.end()
        b.setIcon(QIcon(dot))
        b.setProperty("check", check)
        b.toggled.connect(lambda on, c=check: self._show(c, on))
        return b

    def view_state(self):
        """What the person changed here: (the stretch of time zoomed in on, or None for all of it; the names hidden). The stretch is
        (first stamp, how far left of it, last stamp, how far right of it), so it is found again when readings are added."""
        n = len(self.stamps)
        (x0, x1), _y = self.vb.viewRange()
        hidden = [c for c, curve in self.curves.items() if not curve.isVisible()]
        if n < 2 or (x0 <= -0.2 and x1 >= n - 0.8):
            return None, hidden
        lo, hi = max(0, min(n - 1, round(x0))), max(0, min(n - 1, round(x1)))
        return (self.stamps[lo], x0 - lo, self.stamps[hi], x1 - hi), hidden

    def restore(self, state):
        """Put back what view_state() gave, on the chart drawn again."""
        span, hidden = state
        for i in range(self.legend_lay.count()):
            b = self.legend_lay.itemAt(i).widget()
            if b is not None and b.property("check") in hidden:
                b.setChecked(False)
        if span:
            lo, hi = bisect.bisect_left(self.stamps, span[0]), bisect.bisect_right(self.stamps, span[2]) - 1
            if 0 <= lo <= hi < len(self.stamps):                    # (readings that left the time range take the zoom with them)
                self.plot.setXRange(lo + span[1], hi + span[3], padding=0)

    def _show(self, check, on):
        """Hide or show one check (its name above the chart was clicked)."""
        if check in self.curves:
            self.curves[check].setVisible(on)

    def _full(self):
        self.plot.setXRange(-0.25, max(0.25, len(self.stamps) - 0.75), padding=0)

    # ---------- the mouse ----------
    def _clicked(self, ev):
        if ev.double():
            self._full()                                          # double-click: the whole stretch of time again

    def _moved(self, scene_pos):
        if not self.stamps or not self.plot.sceneBoundingRect().contains(scene_pos):
            self._leave()
            return
        x = self.vb.mapSceneToView(scene_pos).x()
        i = max(0, min(len(self.stamps) - 1, int(round(x))))
        self.hover = i
        rows = self.hover_rows()
        if not rows:
            self._leave()
            return
        tk = theme.current() or {}
        self.guide.setPos(i)
        self.guide.show()
        lines = [self.stamps[i]] + [f"{name}  {val}" for name, val, _c in rows]
        self.readout.setText("\n".join(lines), color=QColor(tk.get("text", "#222222")))
        self.readout.fill = pg.mkBrush(QColor(tk.get("surface2", "#f1f3f6")))
        self.readout.border = pg.mkPen(QColor(tk.get("border", "#dddddd")))
        (x0, x1), (y0, y1) = self.vb.viewRange()
        right = i > x0 + (x1 - x0) * 0.6                          # keep the readout inside: left of the line near the right edge
        self.readout.setAnchor((1, 0) if right else (0, 0))
        self.readout.setPos(i, y1)
        self.readout.show()

    def _leave(self):
        self.hover = None
        self.guide.hide()
        self.readout.hide()

    def leaveEvent(self, e):
        self._leave()
        super().leaveEvent(e)

    def hover_rows(self):
        """[(check name, measured value as text, colour)] for the run under the mouse."""
        if self.hover is None or not self.stamps:
            return []
        stamp = self.stamps[self.hover]
        rows = [(display.check_name(c), fmt_value(c, dict(pts)[stamp]), color)
                for c, pts, color in self.series if stamp in dict(pts) and (c not in self.curves or self.curves[c].isVisible())]
        for c, pts, _color in self.series:                         # say so when the device restarted since the previous run
            if is_uptime(c) and any(s == stamp for s, _b, _a in restarts(pts)):
                rows.append(("Restarted", "since the run before", st.qink("FAIL")))
        return rows


class ChartStack(QScrollArea):
    """The chart area: one TrendChart per scale, so values of very different size are not squashed together.
    All percentages share one chart; other checks are grouped by order of magnitude."""

    def __init__(self):
        super().__init__()
        self.setWidgetResizable(True)
        self.setFrameShape(QScrollArea.Shape.NoFrame)
        self.body = QWidget()
        self.lay = QVBoxLayout(self.body)
        self.lay.setContentsMargins(0, 0, 0, 0)
        self.lay.setSpacing(12)
        self.setWidget(self.body)
        self.charts, self.series, self.th, self.requested = [], [], None, 0
        self.set_series([])

    def set_series(self, series, th=None, marks=()):
        """series: [(check, [(time, value)])] in the order they were ticked; marks: [(time, value)] drawn as red points."""
        self.requested = len(series)
        have = [(c, pts) for c, pts in series if pts]
        self.series = have
        coloured = {c: (QColor(theme.current().get("accent", "#2563eb")) if i == 0 else QColor(SERIES_COLORS[(i - 1) % len(SERIES_COLORS)]))
                    for i, (c, _) in enumerate(have)}                   # a check keeps its colour in every chart
        groups = {}
        for c, pts in have:
            groups.setdefault(scale_key(c, pts), []).append((c, pts, coloured[c]))
        while self.lay.count():
            w = self.lay.takeAt(0).widget()
            if w:
                w.hide()                      # gone at once, not at the next event-loop turn
                w.setParent(None)
                w.deleteLater()
        self.charts = []
        self.hint = None
        if have:
            self.hint = QLabel("Drag across a graph to zoom in. Double-click to zoom back out. Click a name in the legend to hide it.")
            self.hint.setProperty("muted", True)
            self.hint.setWordWrap(True)
            self.lay.addWidget(self.hint)
        for key in sorted(groups) or [None]:
            ch = TrendChart()
            members = groups.get(key, [])
            title = scale_title(key) if key is not None and len(groups) > 1 else ""
            if key == (2, 0) and len(members) == 1:                # one device's uptime: say how long, since when, and how often it restarted
                title = uptime_caption(members[0][1])
            ch.set_series(members, th if len(have) == 1 else None, title=title, marks=marks)
            self.lay.addWidget(ch, 1)
            self.charts.append(ch)
        self.th = self.charts[0].th if self.charts else None

    def set_data(self, points, check, th):                    # single-check form
        self.set_series([(check, points)], th)



def _table(cols):
    t = QTableWidget(0, len(cols))
    t.setHorizontalHeaderLabels(cols)
    return _plain(t)


def _plain(t):
    t.horizontalHeader().setStretchLastSection(True)
    t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.verticalHeader().setVisible(False)
    t.setShowGrid(False)
    return t


class RowsModel(QAbstractItemModel):
    """The checks table, by device: a row per device (its checks counted, its worst status, its first problem), under it a row per
    check showing that check's newest result in the time range, and under that the check's earlier results. The rows are turned into
    text once, so tens of thousands stay quick; it sorts itself (one Python sort per level) and keeps that order when new rows come.
    `rows` and `cells` are every result, in the order the tree lists them (the reports and the Assistant take them so)."""
    COLS = ["Device", "Check", "Time", "Status", "Value", "Message"]
    CELL = (1, 2, 0, 3, 4, 5)                                  # column -> place in a row's cells (t, device, check, status, value, message)
    ROOT = 0

    def __init__(self):
        super().__init__()
        self.rows, self.cells, self.key = [], [], (2, Qt.SortOrder.DescendingOrder)
        self.devs = []                                          # [{"key", "label", "checks": [{"label", "rows": [i, ...] newest first}]}]
        self._pid = [("root",)]                                 # an index's internalId: which row it hangs under

    @staticmethod
    def cells_of(rows):
        return [(r["t"], db.label_org(r["device"]), display.check_name(r["check_name"]), r["status"], display.value(r["value"]) or "",
                 r["message"] or "") for r in rows]

    # ---------- building and ordering
    def set_rows(self, rows, cells=None):
        cells = self.cells_of(rows) if cells is None else cells
        groups = {}
        for i, r in enumerate(rows):
            base, _sep, part = (r["device"] or "").partition(" / ")       # a UniFi or TrueNAS part goes under its device
            label = f"{part}: {cells[i][2]}" if part else cells[i][2]
            groups.setdefault(base, {}).setdefault((part, r["check_name"]), {"label": label, "rows": []})["rows"].append(i)
        self.beginResetModel()
        self._all_rows, self._all_cells = rows, cells
        self.devs = [{"key": base, "label": db.label_org(base), "checks": list(checks.values())} for base, checks in groups.items()]
        for d in self.devs:
            for c in d["checks"]:
                c["rows"].sort(key=lambda i: cells[i][0], reverse=True)    # the check's row is its newest result
        self._order()
        self.endResetModel()

    def _sev(self, i):
        return SEVERITY.get(self._all_cells[i][3], 0)

    def _value(self, i, col):
        """Row i's cell under column col, as it sorts (Status by severity, Value by its number: 9% before 100%)."""
        if col == 3:
            return self._sev(i)
        text = self._all_cells[i][self.CELL[col]]
        if col != 4:
            return text
        n = self._all_rows[i]["numeric"]
        return (n is None, n or 0, text)

    def _order(self):
        col, order = self.key
        down = order == Qt.SortOrder.DescendingOrder
        for d in self.devs:
            newest = [c["rows"][0] for c in d["checks"]]
            d["worst"] = max(newest, key=lambda i: (self._sev(i), self._all_cells[i][3] != "N/A"))
            d["newest"] = max(self._all_cells[i][0] for i in newest)
            d["checks"].sort(key=lambda c: c["label"].lower())
            if col not in (0, 1):                                            # the check's own name is the order for Device and Check
                d["checks"].sort(key=lambda c: self._value(c["rows"][0], col), reverse=down)
            elif down:
                d["checks"].reverse()
            for c in d["checks"]:
                c["rows"][1:] = sorted(c["rows"][1:], key=lambda i: self._value(i, col), reverse=down)
            d["summary"] = self._summary(d)
        by = {0: lambda d: d["label"].lower(), 1: lambda d: len(d["checks"]), 2: lambda d: d["newest"], 3: lambda d: self._sev(d["worst"]),
              4: lambda d: d["label"].lower(), 5: lambda d: d["summary"].lower()}[col]
        self.devs.sort(key=lambda d: d["label"].lower())
        self.devs.sort(key=by, reverse=down)                                 # stable: equal devices stay by name
        self._pid = [("root",)] + [("dev", n) for n in range(len(self.devs))]
        self._chk_id = {}
        for n, d in enumerate(self.devs):
            for m in range(len(d["checks"])):
                self._chk_id[(n, m)] = len(self._pid)
                self._pid.append(("chk", n, m))
        flat = [i for d in self.devs for c in d["checks"] for i in c["rows"]]
        self.rows, self.cells = [self._all_rows[i] for i in flat], [self._all_cells[i] for i in flat]

    def _summary(self, d):
        """What a closed device row says: its first problem (and how many more), or that all is OK, as the Results page says it."""
        bad = [c for c in d["checks"] if is_problem(self._all_cells[c["rows"][0]][3])]
        bad.sort(key=lambda c: -self._sev(c["rows"][0]))
        if not bad:
            return "all OK"
        first = self._all_cells[bad[0]["rows"][0]]
        return display.said(bad[0]["label"], first[5] or first[4]) + (f"   (+{len(bad) - 1} more)" if len(bad) > 1 else "")

    def sort(self, column, order=Qt.SortOrder.AscendingOrder):
        if not hasattr(self, "_all_cells"):
            self.key = (column, order)
            return
        self.beginResetModel()                                  # HistoryTab puts the open devices and the chosen row back (modelReset)
        self.key = (column, order)
        self._order()
        self.endResetModel()

    # ---------- the tree
    def node(self, index):
        """('dev', d), ('chk', d, c) or ('res', d, c, k) for an index; k counts the check's earlier results (its newest is the check row)."""
        p = self._pid[index.internalId()]
        if p[0] == "root":
            return ("dev", index.row())
        if p[0] == "dev":
            return ("chk", p[1], index.row())
        return ("res", p[1], p[2], index.row())

    def row_of(self, index):
        """The stored result an index shows (a check row: its newest), or None for a device row."""
        n = self.node(index)
        if n[0] == "dev":
            return None
        rows = self.devs[n[1]]["checks"][n[2]]["rows"]
        return self._all_rows[rows[0] if n[0] == "chk" else rows[n[3] + 1]]

    def ident(self, index):
        """What an index stands for, unchanged by sorting or a new read: the device key, (device, check label), or the result's identity."""
        n = self.node(index)
        d = self.devs[n[1]]
        if n[0] == "dev":
            return d["key"]
        if n[0] == "chk":
            return (d["key"], d["checks"][n[2]]["label"])
        r = self.row_of(index)
        return (d["key"], d["checks"][n[2]]["label"], r["t"])

    def find(self, ident):
        """The index of what ident() named, or an invalid index when it is gone."""
        key = ident if isinstance(ident, str) else ident[0]
        n = next((n for n, d in enumerate(self.devs) if d["key"] == key), None)
        if n is None:
            return QModelIndex()
        top = self.index(n, 0)
        if isinstance(ident, str):
            return top
        m = next((m for m, c in enumerate(self.devs[n]["checks"]) if c["label"] == ident[1]), None)
        if m is None:
            return QModelIndex()
        chk = self.index(m, 0, top)
        if len(ident) == 2:
            return chk
        rows = self.devs[n]["checks"][m]["rows"]
        k = next((k for k, i in enumerate(rows[1:]) if self._all_rows[i]["t"] == ident[2]), None)
        return chk if k is None else self.index(k, 0, chk)

    def index(self, row, column, parent=QModelIndex()):
        if not self.hasIndex(row, column, parent):
            return QModelIndex()
        if not parent.isValid():
            return self.createIndex(row, column, self.ROOT)
        n = self.node(parent)
        return self.createIndex(row, column, 1 + n[1] if n[0] == "dev" else self._chk_id[(n[1], n[2])])

    def parent(self, index=QModelIndex()):
        if not index.isValid():
            return QModelIndex()
        p = self._pid[index.internalId()]
        if p[0] == "root":
            return QModelIndex()
        if p[0] == "dev":
            return self.createIndex(p[1], 0, self.ROOT)
        return self.createIndex(p[2], 0, 1 + p[1])

    def rowCount(self, parent=QModelIndex()):
        if not parent.isValid():
            return len(self.devs)
        if parent.column() != 0:
            return 0
        n = self.node(parent)
        if n[0] == "dev":
            return len(self.devs[n[1]]["checks"])
        if n[0] == "chk":
            return len(self.devs[n[1]]["checks"][n[2]]["rows"]) - 1
        return 0

    def columnCount(self, parent=QModelIndex()):
        return len(self.COLS)

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        n = self.node(index)
        if role == Qt.ItemDataRole.FontRole and n[0] == "dev" and index.column() == 0:      # the device's name, as in Results
            f = QFont()
            f.setBold(True)
            return f
        if role != Qt.ItemDataRole.DisplayRole:
            return None
        col = index.column()
        d = self.devs[n[1]]
        if n[0] == "dev":
            k = len(d["checks"])
            return (d["label"], f"{k} check{'s' if k != 1 else ''}", d["newest"], self._all_cells[d["worst"]][3], "", d["summary"])[col]
        if col == 0:
            return ""
        if col == 1:
            return d["checks"][n[2]]["label"] if n[0] == "chk" else ""
        rows = d["checks"][n[2]]["rows"]
        return self._all_cells[rows[0] if n[0] == "chk" else rows[n[3] + 1]][self.CELL[col]]

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self.COLS[section]
        return None


class LazyChart(QWidget):
    """A chart's place in Across devices' grid: its web view is made only when it first scrolls into view (see LazyArea), so a fleet of
    hundreds does not build hundreds of browser views on every redraw."""

    def __init__(self, width, height, name, builder, clicked=None):
        super().__init__()
        self.setFixedSize(width, height)
        self.name, self.builder, self.on_click, self.view = name, builder, clicked, None
        self.lay = QVBoxLayout(self)
        self.lay.setContentsMargins(0, 0, 0, 0)

    def draw(self):
        self.view = ChartView(min_height=self.height())
        self.view.setAccessibleName(self.name)
        self.view.draw(self.builder)
        if self.on_click:
            self.view.clicked.connect(self.on_click)
        self.lay.addWidget(self.view)


class LazyArea(QScrollArea):
    """Across devices' page: draws its LazyCharts as they come into view, as the Over time panels are (ui.overtime.CheckPanels)."""

    def __init__(self):
        super().__init__()
        self.setWidgetResizable(True)
        self.setFrameShape(QScrollArea.Shape.NoFrame)
        bar = self.verticalScrollBar()
        bar.valueChanged.connect(self.reveal)
        bar.rangeChanged.connect(self.reveal)

    def reveal(self, *_):
        body = self.widget()
        if body is None or not self.isVisible():
            return
        body.layout().activate()                                  # place the charts now, as the scroll area would at its next turn
        body.resize(self.viewport().width(), max(self.viewport().height(), body.heightForWidth(self.viewport().width()), body.minimumSizeHint().height()))
        vp = self.viewport()
        for s in body.findChildren(LazyChart):
            if s.view is None:
                y = s.mapTo(vp, QPoint(0, 0)).y()
                if y < vp.height() and y + s.height() > 0:
                    s.draw()

    def showEvent(self, e):
        super().showEvent(e)
        self.reveal()

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self.reveal()


class HistoryTab(QWidget):
    def __init__(self):
        super().__init__()
        self.range = TimeRange()                                            # one range for the table, the exports and Over time
        self._read = None                                                   # (archived too?, the range's rows, their cells) from the last read
        self._stale = False                                                 # a re-read was asked for while the page was hidden
        self._no_runs, self._drawn = False, None                            # nothing stored at all; the (device, checks) Over time shows
        self.range.changed.connect(self._range_changed)
        self.model = RowsModel()
        self.detail = QTreeView()                                           # a row per device, closed; its checks under it, their runs under those
        self.detail.fit_keep = (0, 2)                                       # beside the charts it is narrow: the device's name is read first (ui.tablefit)
        self.detail.setAccessibleName("Checks by device")
        self.detail.setModel(self.model)
        self.detail.setUniformRowHeights(True)
        self.detail.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.detail.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.detail.setAllColumnsShowFocus(True)
        self.detail.header().setStretchLastSection(True)
        self.detail.setSortingEnabled(True)
        self.detail.sortByColumn(2, Qt.SortOrder.DescendingOrder)            # newest first
        self.detail.setItemDelegateForColumn(3, StatusDelegate(self.detail))
        self._kept = (set(), None)                                          # what was open and chosen, put back after a new read or a sort
        self.model.modelAboutToBeReset.connect(self._keep_open)
        self.model.modelReset.connect(self._reopen)
        self.expand_btn, self.collapse_btn = QPushButton("Expand all"), QPushButton("Collapse all")
        self.expand_btn.clicked.connect(self.detail.expandAll)
        self.collapse_btn.clicked.connect(self.detail.collapseAll)
        self.dev = QComboBox()
        self.chk = GroupPicker(all_text="Select checks", noun="checks", clear_text="Clear selection")
        self.check_keys = {}                     # label -> shown name (core.chartkinds.shown_name)
        self.find = SearchBox("Search devices", "Type part of a name, address, vendor, location, tag or detail. Several words must all match.",
                              page=self)
        self.funnel = FilterButton(lambda: device_sections(listed_devices(self.funnel)))
        self.find.textChanged.connect(lambda _t: self.group_changed())
        self.funnel.changed.connect(self.group_changed)
        from ui.overtime import CheckPanels                     # (ui.overtime draws with this module's charts)
        self.panels = CheckPanels()
        self.dev.currentIndexChanged.connect(lambda _i: self.fill_checks(self.dev.currentData()))
        self.chk.changed.connect(self.draw)
        self.detail.selectionModel().selectionChanged.connect(self._pick_from_row)      # a check's row puts that device and check on the chart
        # the reports: of the rows shown, and the trend report over a period
        self.csv_btn, self.html_btn, self.pdf_btn = QPushButton("Export CSV"), QPushButton("HTML report"), QPushButton("PDF report")
        for b, fn in ((self.csv_btn, self.export_csv), (self.html_btn, self.export_html), (self.pdf_btn, self.export_pdf)):
            b.clicked.connect(fn)
        self.trend_period = QComboBox()
        for label, days in trends.PERIODS:
            self.trend_period.addItem(label, days)
        self.trend_btn = QPushButton("Trend report")
        self.trend_btn.setToolTip("How the whole period went compared with the one before: availability, worst offenders, what keeps failing, "
                                  "what is still wrong, changes, and the Windows computers.")
        self.trend_btn.clicked.connect(self.export_trend)
        self.report_label = QLabel("Report")
        self.report_label.setProperty("muted", True)
        reports_bar = CommandBar().add(self.report_label, self.csv_btn, self.html_btn, self.pdf_btn, self.trend_period, self.trend_btn)
        low = QWidget()
        lowl = QVBoxLayout(low)
        lowl.setContentsMargins(0, 0, 0, 0)
        self.capped = QLabel()
        self.capped.setProperty("muted", True)
        self.capped.setWordWrap(True)
        self.capped.hide()
        lowl.addWidget(self.capped)
        lowl.addWidget(self.detail, 1)
        self.empty = EmptyHint(self.detail, "No runs yet", "Press Run checks (Results tab) to start the history", wrap=True)

        over_time = QWidget()
        rl = QVBoxLayout(over_time)
        rl.setContentsMargins(0, SPACE["gap"], 0, 0)
        picks = QGridLayout()                        # one under the other, their boxes in line and as wide as the pane
        rl.addLayout(picks)
        picks.setHorizontalSpacing(SPACE["row"])
        picks.setVerticalSpacing(SPACE["control"])
        picks.setColumnStretch(1, 1)
        for n, (words, w) in enumerate((("Device", self.dev), ("Check", self.chk))):
            w.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
            picks.addWidget(QLabel(words), n, 0)
            picks.addWidget(w, n, 1)
        rl.addWidget(self.panels, 1)                                        # a panel per ticked check, each drawn as its kind
        # Across devices: each device's latest reading of the check picked here (or its average), drawn as the check's kind; not the range
        self.compare_check = QComboBox()
        self.compare_check.setToolTip("The check to chart")
        self.compare_check.currentIndexChanged.connect(lambda _i: self.draw_compare())
        self.compare_switch = QComboBox()
        for label, days in ACROSS_SWITCH:
            self.compare_switch.addItem(label, days)
        self.compare_switch.currentIndexChanged.connect(lambda _i: self.draw_compare())
        self.compare_area = LazyArea()
        self.compare_names, self.compare_gauges, self.compare_rings, self.compare_table, self.compare_detail = [], [], [], None, None
        across = QWidget()
        al = QVBoxLayout(across)
        al.setContentsMargins(0, SPACE["gap"], 0, 0)
        al.addLayout(flow("Check", self.compare_check, self.compare_switch))
        al.addWidget(self.compare_area, 1)
        # Failures: when problems happen (weekday by hour) and where (the devices with most), over the trend period
        self.fail_period = QComboBox()
        for label, days in trends.PERIODS:
            self.fail_period.addItem(label, days)
        self.fail_period.currentIndexChanged.connect(lambda _i: self.draw_failures())
        self.fail_when = ChartView(min_height=200)
        self.fail_when.setAccessibleName("Failures by weekday and hour")
        self.fail_where = ChartView(min_height=200)
        self.fail_where.setAccessibleName("Failures by device")
        self.fail_when.clicked.connect(self._fail_cell)                    # a cell or a bar: the rows it counts
        self.fail_where.clicked.connect(self._fail_bar)
        self._fail_rows, self._fail_worst = [], []
        fails = QWidget()
        fl = QVBoxLayout(fails)
        fl.setContentsMargins(0, SPACE["gap"], 0, 0)
        fl.addLayout(flow("Period", self.fail_period))
        fl.addWidget(self.fail_when, 1)
        fl.addWidget(self.fail_where, 1)
        fails_page = QScrollArea()                                         # 30 days is 31 rows of dates: the page scrolls, the window stays its size
        fails_page.setWidgetResizable(True)
        fails_page.setFrameShape(QScrollArea.Shape.NoFrame)
        fails_page.setWidget(fails)
        self.chart_tabs = QTabWidget()
        self.chart_tabs.addTab(over_time, "Over time")
        self.chart_tabs.addTab(across, "Across devices")
        self.chart_tabs.addTab(fails_page, "Failures")
        self.chart_tabs.currentChanged.connect(self._chart_tab_shown)
        right = self.chart_tabs
        split = QSplitter()
        split.addWidget(low)
        split.addWidget(right)
        split.setSizes([645, 305])
        remember_sizes(split, "history")
        self.bar = CommandBar().add(self.range, self.expand_btn, self.collapse_btn).add_right(self.find, self.funnel)
        lay = QVBoxLayout(self)
        lay.addWidget(self.bar)
        lay.addWidget(split, 1)                 # the page takes all the height: without the stretch the header drifts down the window
        lay.addWidget(reports_bar)
        self.refresh()

    def _group_names(self):
        """The devices the search box and the funnel leave (within the client being looked at), or None for every device."""
        if not self.find.words() and not self.funnel.active():
            return scope.names()
        return {d["key"] for d in shown_devices(listed_devices(self.funnel), self.find, self.funnel)}

    @staticmethod
    def _base(device):
        """UniFi rows are labelled 'controller / device'; the inventory name is the first part."""
        return (device or "").split(" / ")[0]

    def group_changed(self, *_):
        """The search box or the funnel changed: the device list and the table's rows follow."""
        self.refresh(reload_groups=False)

    def refresh(self, reload_groups=True):
        names = self._group_names()
        with db.including_archived(wants_archived(self.funnel)):
            checks = db.device_all_checks()
            self.devs = {d["key"]: d for d in db.list_devices()}                 # for the charts' vendors and limits, read once here
        self.vendors = {k: d["vendor"] for k, d in self.devs.items()}
        self.map = {d: c for d, c in checks.items() if names is None or self._base(d) in names}
        self._fill_compare()
        cur = self.dev.currentData()
        self.dev.blockSignals(True)
        self.dev.clear()
        for key in self.map:
            self.dev.addItem(db.label_org(key), key)
        if cur in self.map:
            self.dev.setCurrentIndex(self.dev.findData(cur))
        self.dev.blockSignals(False)
        self.fill_checks(self.dev.currentData(), fresh=reload_groups)       # a search or funnel change leaves the same panels alone
        self.show_rows(reread=reload_groups)                                # a search or funnel change only filters what was read
        if self.chart_tabs.currentIndex() == 2:                             # Failures, while it is shown, counts the same devices
            self.draw_failures()

    def showEvent(self, e):
        super().showEvent(e)
        if self._stale:
            self.show_rows()

    def _range_changed(self):
        self.show_rows()
        self.draw()

    def show_rows(self, reread=True):
        """The checks table: every stored row in the time range, newest first, for the devices the search box and the funnel leave.
        The range is read again only when asked (a refresh, a new range) or when the funnel turns archived organizations on or off."""
        archived = wants_archived(self.funnel)
        if reread and self._read is not None and not self.isVisible():
            self._stale = True                                  # read once when the page is shown again (showEvent)
            return
        if reread or self._read is None or self._read[0] != archived:
            with db.including_archived(archived):
                rows = db.results_between(*self.range.span(), limit=db.HISTORY_CAP + 1)
                none_at_all = not rows and db.last_run() is None
            self.capped.setText(f"Showing the newest {db.HISTORY_CAP:,} results. Narrow the time range to see older ones.")
            self.capped.setVisible(len(rows) > db.HISTORY_CAP)
            self._no_runs = none_at_all
            rows = rows[:db.HISTORY_CAP]
            self._read = (archived, rows, RowsModel.cells_of(rows))
            self._stale = False
        names = self._group_names()
        _a, rows, cells = self._read
        keep = [i for i, r in enumerate(rows) if names is None or self._base(r["device"]) in names]
        self.model.set_rows([rows[i] for i in keep], [cells[i] for i in keep])
        self.empty.set_text(*(("No runs yet", "Press Run checks (Results tab) to start the history") if self._no_runs else
                              ("No results in this time range", "Choose a longer range to see older results") if not rows else
                              ("Nothing matches", "Clear the search box or the filter to see every device")))    # as Inventory says it
        self.empty.setVisible(not keep)

    # ---------- the charts beside the table
    def _chart_tab_shown(self, i):
        """A chart tab came into view: draw it from what is stored (the Failures tab reads a period, so only when looked at)."""
        if i == 1:
            self.draw_compare()
        elif i == 2:
            self.draw_failures()

    def restyle(self):
        for c in self.compare_area.findChildren(ChartView) + [self.fail_when, self.fail_where]:
            c.restyle()
        self.panels.restyle()

    def _fill_compare(self):
        """Across devices' checks: every check the devices shown have stored (not only in the time range), each once under its shown
        name, less those Across devices never draws; the pick is kept when it still applies."""
        self.compare_names = sorted({c for cs in self.map.values() for c in cs})
        shown = {shown_name(c) for c in self.compare_names if across_kind(c) != "hidden"}
        cur = self.compare_check.currentData()
        self.compare_check.blockSignals(True)
        self.compare_check.clear()
        for key in sorted(shown, key=lambda s: display.check_name(s).lower()):
            self.compare_check.addItem(display.check_name(key), key)
        if cur in shown:
            self.compare_check.setCurrentIndex(self.compare_check.findData(cur))
        self.compare_check.blockSignals(False)
        if self.chart_tabs.currentIndex() == 1:
            self.draw_compare()

    def draw_compare(self):
        """Each device's latest reading of the picked check, drawn as its kind (a device's vendor can change it: TrueNAS disks are
        SMART health), into a fresh page under the pickers. Read as the checks list was: with archived organizations when the funnel
        asks for them."""
        shown = self.compare_check.currentData()
        stored = stored_names(shown, self.compare_names) if shown else []
        names = self._group_names()
        mine = lambda d: names is None or self._base(d) in names
        body = QWidget()
        lay = QVBoxLayout(body)
        lay.setContentsMargins(0, 0, 0, 0)
        self.compare_gauges, self.compare_rings, self.compare_table, self.compare_detail = [], [], None, None
        with db.including_archived(wants_archived(self.funnel)):
            rows = [r for r in db.latest_per_device(stored) if mine(r["device"])] if stored else []
            kinds = {}
            for r in rows:
                kinds.setdefault(across_kind(r["check_name"], rows, self._vendor(r["device"])), []).append(r)
            if shown and across_kind(shown) == "firmware":
                kinds.setdefault("firmware", [])                     # devices that only have a version read (software_of)
            for kind in ("gauges", "rings", "certs", "environment", "firmware", "table", "health"):
                if kind in kinds:
                    getattr(self, "_across_" + kind)(lay, shown, stored, kinds[kind], mine)
        if not (self.compare_gauges or self.compare_rings or self.compare_table):
            view = ChartView(min_height=240)
            view.setAccessibleName("Values across devices")
            view.draw(lambda p: chartspec.empty("Nothing to show yet"))
            lay.addWidget(view)
        lay.addStretch(1)
        self.compare_switch.setVisible("gauges" in kinds)
        self.compare_area.setWidget(body)                            # the previous page goes with it
        self.compare_area.reveal()

    def _vendor(self, key):
        """A device key's vendor as the catalog names it ('truenas')."""
        return (self.vendors.get(self._base(key)) or "").lower()

    def _limits(self, key, check, cache):
        """The warn and fail marks for a device's check from its own thresholds (its organization's, with its overrides)."""
        if key not in cache:
            dev = self.devs.get(self._base(key))
            if dev:                                                   # Global lists another organization's device without its folder
                dev = {**dev, "folder_id": dev.get("_folder_id", dev.get("folder_id"))}
            with db.within(db.split_key(key)[1]):
                cache[key] = db.thresholds_for(dev) if dev else db.get_thresholds()
        base = check.split(" (")[0]
        # a limit is keyed with underscores: "wan usage" -> "wan_usage"
        return cache[key].get(base.replace(" ", "_")) or (cache[key].get("disk") if base in DISK_CHECKS else None) or {}

    def _across_gauges(self, lay, shown, stored, rows, mine):
        """A gauge per device, worst first; datasets and TrueNAS drive temperatures a gauge per item, labelled 'device / item' (the
        latest items name them; an average is of each item's own numbers)."""
        days = self.compare_switch.currentData()
        avg = db.average_per_device(stored, days) if days else {}
        cache, dials = {}, []                                         # (label, value, status, limits, check, value text)

        def low(check):                                              # uptime, battery, signal, toner: the lower reading is the worse one
            return check.split(" (")[0].replace(" ", "_") in db.LOWER_IS_WORSE

        def band(v, lim, check):
            past = (lambda limit: v <= limit) if low(check) else (lambda limit: v >= limit)
            return "FAIL" if lim.get("fail") and past(lim["fail"]) else "WARN" if lim.get("warn") and past(lim["warn"]) else "OK"

        def per_item(device, check, items, averages):
            lim, name = self._limits(device, check, cache), db.label_org(device)
            for it in items or []:
                v = averages.get((device, it["name"])) if days else it["numeric"]
                if v is not None:
                    d = it["data"] or {}
                    size = f"\n{human_size(d['used'])} of {human_size(d['total'])}" if d.get("used") is not None and d.get("total") else ""
                    dials.append((f"{name} / {it['name']}{size}", v, band(v, lim, check), lim, check, ""))
            return bool(items)

        itemized = shown == "datasets"
        latest = db.latest_items_per_device(stored) if itemized else {}
        item_avg = db.average_items_per_device(stored, days) if itemized and days else {}
        for r in rows:
            if itemized and per_item(r["device"], r["check_name"], latest.get((r["device"], r["check_name"]), (None, None))[1], item_avg):
                continue
            lim = self._limits(r["device"], r["check_name"], cache)
            v = avg.get(r["device"]) if days else r["numeric"]
            if v is not None:
                dials.append((db.label_org(r["device"]), v, band(v, lim, r["check_name"]) if days else r["status"], lim, r["check_name"], r["value"] or ""))
        if shown == "temperature":                                    # TrueNAS drives: their "disks" items are temperatures
            drives = {k: v for k, v in db.latest_items_per_device(["disks"]).items() if self._vendor(k[0]) == "truenas" and mine(k[0])}
            drive_avg = db.average_items_per_device(["disks"], days) if days and drives else {}
            for (device, _c), (_t, items) in drives.items():
                per_item(device, "temperature", items, drive_avg)
        dials.sort(key=lambda d: (WORST.get(d[2], 3), d[1] if low(d[4]) else -d[1]))
        box = QWidget()
        grid = FlowLayout(8, 8)
        box.setLayout(grid)
        for label, value, _status, lim, check, text in dials:         # sized as the device page's dials are
            base = check.split(" (")[0]
            pct = "%" in text or base in PCT_GAUGES
            top = 100 if pct else max(value * 1.25, float(lim.get("fail") or 0) * 1.1, 1)
            m = re.search(r"\d\s*([%a-zA-Z/]+)\s*$", text)               # a measurement's own unit: '12 ms'
            unit = "%" if pct else " °C" if base == "temperature" else f" {m.group(1)}" if m and len(m.group(1)) <= 4 else ""
            g = LazyChart(210, 170, f"{label} dial", lambda p, v=value, w=lim.get("warn"), f=lim.get("fail"), t=label, u=unit, m=top, lo=low(check):
                          chartspec.gauge(p, v, warn=w or None, fail=f or None, title=fit_text(t, 198), unit=u, maximum=m, lower_is_worse=lo, tip=t))
            grid.addWidget(g)
            self.compare_gauges.append(g)
        lay.addWidget(box)

    def _across_rings(self, lay, _shown, stored, rows, _mine):
        """A ring per device: its interfaces up, err-disabled and down, the total in the middle; a segment lists those underneath."""
        from ui.overtime import DETAIL                               # (ui.overtime imports this module)
        latest = db.latest_items_per_device(stored)
        box = QWidget()
        grid = FlowLayout(8, 8)
        box.setLayout(grid)
        for r in sorted(rows, key=lambda r: (WORST.get(r["status"], 3), db.label_org(r["device"]).lower())):
            _t, items = latest.get((r["device"], r["check_name"]), (None, None))
            label = db.label_org(r["device"])
            if items is None:                                         # stored before each interface was kept: the row's 'up/counted'
                m = re.match(r"\s*(\d+)\s*/\s*(\d+)", r["value"] or "")
                if not m:
                    continue
                up, total = int(m.group(1)), int(m.group(2))
                counts = {"OK": up, "FAIL" if r["status"] == "FAIL" else "WARN": total - up}     # shortcut: a FAIL row's err-disabled count as down
                listed = {s: [{"t": r["t"], "device": label, "status": r["status"], "value": display.value(r["value"]), "message": r["message"] or ""}]
                          for s in counts}
            else:
                total = len(items)
                counts = {s: sum(1 for i in items if i["status"] == s) for _n, s in RING_SEGMENTS}
                listed = {s: [{"t": r["t"], "device": label, "status": i["status"], "value": i["name"], "message": i["text"] or ""}
                              for i in items if i["status"] == s] for _n, s in RING_SEGMENTS}
            ring = LazyChart(240, 220, label, lambda p, c=counts, n=total, t=label: chartspec.ring(
                p, [(name, c.get(s, 0), chartspec.status_color(p, s)) for name, s in RING_SEGMENTS], n, title=fit_text(t, 228, 13, True), tip=t),
                clicked=lambda hit, rows_=listed: self._ring_segment(rows_, hit, DETAIL))
            grid.addWidget(ring)
            self.compare_rings.append(ring)
        lay.addWidget(box)
        self.compare_detail = DetailList()
        self.compare_detail.setMinimumHeight(160)
        self.compare_detail.hide()
        lay.addWidget(self.compare_detail)

    def _ring_segment(self, listed, hit, columns):
        status = dict(RING_SEGMENTS).get(hit.get("name")) if hit.get("kind") == "series" else None
        if status is None:
            return
        self.compare_detail.show_rows(listed.get(status, []), columns)
        self.compare_detail.show()
        shown = self.compare_detail                       # under many rings it opens below the fold: once laid out, scroll to it
        QTimer.singleShot(0, lambda: shown is self.compare_detail and self.compare_area.ensureWidgetVisible(shown))

    def _across_list(self, lay, rows, columns):
        self.compare_table = DetailList()
        self.compare_table.setMinimumHeight(200)
        self.compare_table.show_rows(rows, columns)
        lay.addWidget(self.compare_table, 1)

    def _across_certs(self, lay, _shown, stored, _rows, mine):
        """Every certificate of every device, from each certificate check's newest row, fewest days left first."""
        from ui.overtime import CERTS, cert_rows                    # (ui.overtime imports this module)
        out = []
        for (device, c), (_t, items) in db.latest_items_per_device(stored).items():
            if mine(device):
                last = db.check_rows(device, c, 1)[-1] if items is None else None      # stored before each certificate was kept: its own row
                out += [{"device": db.label_org(device), **x} for x in cert_rows(c, last, items)]
        out.sort(key=lambda x: (x["days"] is None, x["days"] or 0))
        self._across_list(lay, out, [("device", "Device")] + CERTS)

    def _across_environment(self, lay, _shown, stored, rows, _mine):
        latest = db.latest_items_per_device(stored)
        out = []
        for r in rows:
            _t, items = latest.get((r["device"], r["check_name"]), (None, None))
            if items is None:                                         # stored before each component was kept: the row itself
                out.append({"device": db.label_org(r["device"]), "component": display.check_name(r["check_name"]), "state": display.value(r["value"])})
            out += [{"device": db.label_org(r["device"]), "component": it["name"], "state": it["text"] or it["status"] or ""} for it in items or []]
        self._across_list(lay, out, [("device", "Device"), ("component", "Component"), ("state", "State")])

    def _across_firmware(self, lay, _shown, _stored, rows, mine):
        """Each device's firmware row, and every other device whose version Toner has read (a Cisco ASA has no firmware row)."""
        found = {r["device"]: display.value(r["value"]) for r in rows}
        for key, dev in self.devs.items():
            version = db.software_of(dev)["version"]
            if version and key not in found and mine(key):
                found[key] = version
        out = sorted(({"device": db.label_org(k), "version": v} for k, v in found.items()), key=lambda x: x["device"].lower())
        self._across_list(lay, out, [("device", "Device"), ("version", "Version")])

    def _across_table(self, lay, _shown, _stored, rows, _mine):
        out = sorted(({"device": db.label_org(r["device"]), "value": display.value(r["value"]), "t": r["t"]} for r in rows), key=lambda x: x["device"].lower())
        self._across_list(lay, out, [("device", "Device"), ("value", "Value"), ("t", "Checked")])

    def _across_health(self, lay, _shown, _stored, rows, _mine):
        out = [{"device": db.label_org(r["device"]), "status": r["status"], "value": display.value(r["value"]), "message": r["message"] or "",
                "t": r["t"]} for r in sorted(rows, key=lambda r: (WORST.get(r["status"], 3), db.label_org(r["device"]).lower()))]
        self._across_list(lay, out, [("device", "Device"), ("status", "Status"), ("value", "Value"), ("message", "Message"), ("t", "Checked")])

    def draw_failures(self):
        days = int(self.fail_period.currentData() or 7)
        with db.including_archived(wants_archived(self.funnel)):
            rows = db.problems(days)
        names = self._group_names()
        if names is not None:
            rows = [r for r in rows if self._base(r["device"]) in names]
        self._fail_rows, self._fail_worst = [], []
        if not rows:
            self.fail_when.setMinimumHeight(200)
            self.fail_when.draw(lambda p: chartspec.empty(f"No failures or errors in the last {days} days"))
            self.fail_where.draw(lambda p: chartspec.empty(""))
            return
        now = datetime.now()
        self._fail_grid = grid = heatgrid.layout(now - timedelta(days=days), now)
        cells = {}
        per_device = {}
        for r in rows:
            try:
                t = datetime.strptime(str(r["t"])[:16], "%Y-%m-%d %H:%M")
            except ValueError:
                continue
            xy = grid.cell(t)
            if xy is None:
                continue
            cells[xy] = cells.get(xy, 0) + 1
            self._fail_rows.append((t, r))
            per_device[r["device"]] = per_device.get(r["device"], 0) + 1
        squares = [(x, y, n) for (x, y), n in cells.items()]
        self.fail_when.setMinimumHeight(max(200, 90 + 16 * len(grid.rows)))         # every date row tall enough to be labelled, as Over time's are
        self.fail_when.draw(lambda p: chartspec.heatmap(p, grid.cols, grid.rows, squares, title=f"When: FAIL and ERROR rows, last {days} days"))
        worst = sorted(per_device.items(), key=lambda kv: (-kv[1], kv[0].lower()))[:12]
        self._fail_worst = [d for d, _n in worst]
        self.fail_where.draw(lambda p: chartspec.bars(p, [db.label_org(d) for d, _n in worst], [n for _d, n in worst], title="Where: devices with most",
                                                      horizontal=True, colors=[chartspec.status_color(p, "FAIL")] * len(worst)))

    def _fail_cell(self, hit):
        """A heatmap square (an hour of a date, or a date) was clicked: the FAIL and ERROR rows it counts."""
        v = hit.get("value") if hit.get("kind") == "series" else None
        if not (isinstance(v, list) and len(v) >= 2):
            return
        grid = self._fail_grid
        try:
            a, b = grid.slot(int(v[0]), int(v[1]))
        except IndexError:
            return
        rows = [(t, r) for t, r in self._fail_rows if a <= t < b]
        self._show_failures(f"Failures: {heatgrid.label(a)}" + (f" {a:%H}:00" if grid.hourly else ""), rows)     # the square's own date

    def _fail_bar(self, hit):
        """A device's bar was clicked: its FAIL and ERROR rows."""
        i = hit.get("dataIndex")
        if hit.get("kind") != "series" or not isinstance(i, int) or not 0 <= i < len(self._fail_worst):
            return
        device = self._fail_worst[i]
        self._show_failures(f"Failures: {db.label_org(device)}", [(t, r) for t, r in self._fail_rows if r["device"] == device])

    def _show_failures(self, title, rows):
        """The rows behind a cell or a bar, newest first, in a window of their own (none for an empty cell)."""
        if not rows:
            return
        dlg = QDialog(self)
        dlg.setWindowTitle(title)
        dlg.resize(820, 460)
        lay = QVBoxLayout(dlg)
        dlg.table = _table(["Time", "Device", "Check", "Status", "Message"])
        dlg.table.setItemDelegateForColumn(3, StatusDelegate(dlg.table))
        for t, r in sorted(rows, key=lambda tr: tr[0], reverse=True):
            i = dlg.table.rowCount()
            dlg.table.insertRow(i)
            for j, v in enumerate([t.strftime("%Y-%m-%d %H:%M"), db.label_org(r["device"]), display.check_name(r["check"]), r["status"],
                                   r.get("message") or ""]):
                dlg.table.setItem(i, j, QTableWidgetItem(str(v)))
        dlg.table.resizeColumnsToContents()
        lay.addWidget(dlg.table)
        self._fail_list = dlg
        dlg.show()

    def _keep_open(self):
        """Before the table is rebuilt (a new read, the search, a sort): note the open devices and checks, and the chosen row."""
        m, opened = self.model, set()
        for n in range(m.rowCount()):
            top = m.index(n, 0)
            if self.detail.isExpanded(top):
                opened.add(m.ident(top))
                opened |= {m.ident(m.index(k, 0, top)) for k in range(m.rowCount(top)) if self.detail.isExpanded(m.index(k, 0, top))}
        cur = self.detail.currentIndex()
        self._kept = (opened, m.ident(cur) if cur.isValid() else None)

    def _reopen(self):
        """...and after it: what was open opens again, and the chosen row is chosen again, wherever the new order puts them."""
        opened, cur = self._kept
        for ident in sorted(opened, key=lambda i: isinstance(i, tuple)):          # devices before their checks
            ix = self.model.find(ident)
            if ix.isValid():
                self.detail.expand(ix)
        if cur is not None:
            ix = self.model.find(cur)
            if ix.isValid():
                self.detail.selectionModel().blockSignals(True)                   # the chart already shows it
                self.detail.setCurrentIndex(ix)
                self.detail.selectionModel().select(ix, self.detail.selectionModel().SelectionFlag.ClearAndSelect
                                                    | self.detail.selectionModel().SelectionFlag.Rows)
                self.detail.selectionModel().blockSignals(False)
                self.detail.viewport().update()

    def _pick_from_row(self, *_):
        """A check's row was chosen in the table: that device and that check go on the chart (a check with no numbers
        to chart leaves the device's usual pick)."""
        ix = self.detail.currentIndex()
        r = self.model.row_of(ix) if ix.isValid() else None          # a device's own row names no check
        if r is None:
            return
        device, check = self._base(r["device"]), r["check_name"]
        i = self.dev.findData(device)
        if i < 0:
            return
        self.dev.setCurrentIndex(i)                               # fills the checks and ticks the first
        label = display.check_name(shown_name(check))
        if label in self.check_keys and self.chk.selected() != [label]:
            self.chk.set_selected([label])
            self.draw()

    # ---------- reports
    def report_rows(self):
        """Every result the checks table holds, device by device in its order, as the report writers take them (Global: another organization's device
        named with it), each with the time of its run (`at`): a range holds many runs."""
        out = [Result(db.label_org(r["device"]), r["check_name"], r["status"], r["value"] or "", r["message"] or "") for r in self.model.rows]
        for r, row in zip(out, self.model.rows):
            r.at = row["t"]
        return out

    def report_date(self):
        return self.range.describe()

    def scope_text(self):
        parts = [self.funnel.describe()] if self.funnel.active() else []
        if self.find.words():
            parts.append(f"search: {self.find.text().strip()}")
        return ", ".join(p for p in parts if p)

    def report_scope(self):
        """What a report of the rows shown says it covers: the time range, that it is only the newest rows when the table stopped
        at its cap, then the filter and the search."""
        capped = "" if self.capped.isHidden() else f"newest {db.HISTORY_CAP:,} results only"
        return ", ".join(p for p in (self.range.describe(), capped, self.scope_text()) if p)

    def _export(self, title, pattern, fn, open_after=False):
        rows = self.report_rows()
        if not rows:
            toast(self, "No results to export.")
            return
        ext = pattern.split("*")[-1].rstrip(")")
        folder = db.get_setting("report_folder")
        start = os.path.join(folder, f"{brand.file_word()}-{datetime.now():%Y-%m-%d_%H%M}{ext}") if folder and os.path.isdir(folder) else ""
        path, _ = QFileDialog.getSaveFileName(self, title, start, pattern)
        if path:
            fn(rows, path, scope=self.report_scope(), when=None)     # dated when made
            if open_after:
                QDesktopServices.openUrl(QUrl.fromLocalFile(path))

    def export_csv(self):
        self._export("Export CSV", "CSV (*.csv)", reports.to_csv)

    def export_html(self):
        self._export("HTML report", "HTML (*.html)", reports.save_html, True)

    def export_pdf(self):
        self._export("PDF report", "PDF (*.pdf)", reports.save_pdf, True)

    def export_trend(self):
        data = trends.compute(self.trend_period.currentData())
        if not data["runs"]:
            toast(self, "There are no runs in that period yet. Run the checks first.")
            return
        folder = db.get_setting("report_folder")
        start = os.path.join(folder, f"{brand.file_word()}-trend-{datetime.now():%Y-%m-%d}") if folder and os.path.isdir(folder) else ""
        path, _chosen = QFileDialog.getSaveFileName(self, "Trend report", start, "PDF (*.pdf);;HTML (*.html);;CSV (*.csv)")
        if not path:
            return
        low = path.lower()
        (trends.to_csv if low.endswith(".csv") else trends.save_html if low.endswith(".html") else trends.save_pdf)(data, path)
        if not low.endswith(".csv"):
            QDesktopServices.openUrl(QUrl.fromLocalFile(path))

    def fill_checks(self, device, fresh=True):
        """List this device's checks, each once under its shown name, less those Over time never draws. Ticks that still apply are
        kept; a first visit ticks the first check."""
        checks = self.map.get(device or "", [])
        vendor = self.vendors.get(self._base(device), "") if device else ""
        self.check_keys = {display.check_name(s): s for s in dict.fromkeys(shown_name(c) for c in checks if over_time_kind(c, vendor) != "hidden")}
        keep = self.chk.selected()
        self.chk.set_labels(list(self.check_keys))
        keep = [k for k in keep if k in self.check_keys]
        if not keep and self.check_keys:
            keep = [next(iter(self.check_keys))]
        self.chk.set_selected(keep)
        self.draw(fresh=fresh)

    def draw(self, *_, fresh=True):
        """The Over time panels for the device and checks picked. Not `fresh` (a search or funnel change), or with nothing new stored
        since they were drawn: panels already showing them are kept as they are. Drawn again, they keep what was zoomed, hidden,
        selected and scrolled to (ui.overtime)."""
        d = self.dev.currentData()
        stored = self.map.get(d or "", [])
        picked = [c for k in self.chk.selected() if k in self.check_keys for c in stored_names(self.check_keys[k], stored)]
        if not fresh and self._drawn and (d, picked) == self._drawn[:2]:
            return
        with db.within(db.split_key(d or "")[1]):                         # that organization's limits
            th = db.get_thresholds()
        vendor = self.vendors.get(self._base(d), "") if d else ""
        run = db.last_run() or {}
        copies = len(backup.list_backups(d)) if d and "config backup" in picked else 0
        drawn = (d, picked, self.range.describe(), run.get("id"), run.get("started_at"), copies, repr(th), vendor)
        if drawn == self._drawn:                                          # a refresh with nothing new stored (an Inventory change, a playbook)
            return
        self._drawn = drawn
        self.panels.show_checks(d or "", vendor, picked if d else [], *self.range.span(), th)

    def screen_context(self):
        """What the Assistant is told about this page: the time range and the rows shown, and the device and checks on the chart."""
        keys = ("time", "device", "check", "status", "value", "message")
        out = {"page": "History", "time_range": self.range.describe(),
               "rows": [dict(zip(keys, c)) for c in self.model.cells[:400]]}
        if self.dev.currentData():
            out["chart"] = {"device": db.label(self.dev.currentData()), "checks": self.chk.selected()}
        return out
