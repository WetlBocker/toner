"""Settings > Scanning > Rules: the hardening rules, one row per vendor that opens to its rules. The vendors that have devices come first.
A vendor's tick switches all of its rules; the search box and the menu beside it find rules across vendors, and what they leave can be
switched on or off together. The chosen rule's reason, fix and pages at its vendor are under the list."""
from html import escape

from PySide6.QtCore import QSignalBlocker, Qt, QTimer, Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import QAbstractItemView, QComboBox, QHeaderView, QLabel, QPushButton, QScrollArea, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget

from core import display, hardening, livesettings, rulepack
from ui import groupnames
from ui.finder import SearchBox
from ui.kit import CommandBar, StatusText
from ui.widgets import StatusDelegate

KEY = Qt.ItemDataRole.UserRole
ON, OFF, SOME = Qt.CheckState.Checked, Qt.CheckState.Unchecked, Qt.CheckState.PartiallyChecked
SHOW = (("all", "All rules"), ("off", "Switched off"), ("FAIL", "FAIL rules"), ("WARN", "WARN rules"), ("new", "New rules"))
ROWS = 14                                    # rows on show before the list scrolls


class RuleList(QWidget):
    changed = Signal()

    def __init__(self):
        super().__init__()
        self.setProperty("notSetting", True)                     # what is searched for is no setting; the page says which rules are on (describe)
        self.find = SearchBox("Search rules")
        self.find.setPlaceholderText("Search rules")             # (Ctrl+F in Settings looks for a page)
        self.show_ = QComboBox()
        self.show_.setAccessibleName("Rules to show")
        for kind, text in SHOW:
            self.show_.addItem(text, kind)
        self.all_on, self.all_off = QPushButton("Switch on"), QPushButton("Switch off")
        self.all_on.clicked.connect(lambda: self._set_shown(ON))
        self.all_off.clicked.connect(lambda: self._set_shown(OFF))
        self.tree = QTreeWidget()
        self.tree.setAccessibleName("Hardening rules")
        self.tree.setHeaderHidden(True)
        self.tree.setColumnCount(2)
        self.tree.setUniformRowHeights(True)
        self.tree.setExpandsOnDoubleClick(True)
        self.tree.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.tree.setItemDelegateForColumn(1, StatusDelegate(self.tree))
        head = self.tree.header()
        head.setStretchLastSection(False)
        head.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        head.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.count = StatusText()
        self.about = QLabel()
        self.about.setWordWrap(True)
        self.about.setTextFormat(Qt.TextFormat.RichText)
        self.about.setTextInteractionFlags(Qt.TextInteractionFlag.TextBrowserInteraction | Qt.TextInteractionFlag.TextSelectableByKeyboard)
        self.about.setOpenExternalLinks(True)
        self.about.hide()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(CommandBar().add(self.find, self.show_, self.all_on, self.all_off))
        lay.addWidget(self.tree)
        lay.addWidget(self.count)
        lay.addWidget(self.about)
        self._keep = []                                          # switched-off keys this Toner has no rule for: they stay as they are
        self._late = set()                                       # rules that came with an update since the page was loaded
        self._opened = set()                                     # vendors opened by hand, put back when the search is cleared
        self._fill()
        self.find.textChanged.connect(self._filter)
        self.show_.currentIndexChanged.connect(self._filter)
        self.tree.itemChanged.connect(self._ticked)
        self.tree.currentItemChanged.connect(self._chosen)
        self.tree.itemExpanded.connect(lambda it: self._folded(it, True))
        self.tree.itemCollapsed.connect(lambda it: self._folded(it, False))
        groupnames.names().ready.connect(self.order)             # with organizations, their vendors arrive a moment later

    def _fill(self):
        self._pack, self._rules = rulepack.current().sequence, {r.id: r for r in hardening.rules()}
        bold = QFont()
        bold.setBold(True)
        for vendor in hardening.vendors():
            top = QTreeWidgetItem([vendor.name, ""])
            top.setData(0, KEY, vendor.id)
            top.setFont(0, bold)
            self.tree.addTopLevelItem(top)
            for rule in vendor.rules:
                it = QTreeWidgetItem(top, [rule.name, rule.severity])
                it.setData(0, KEY, rule.id)
                if rulepack.is_new(rule):
                    it.setText(0, f"{rule.name} (new)")
                it.setFlags(it.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                it.setCheckState(0, ON)

    # ---------- what is in it
    def vendors(self):
        return [self.tree.topLevelItem(i) for i in range(self.tree.topLevelItemCount())]

    def rules(self, top=None):
        return [t.child(i) for t in ([top] if top else self.vendors()) for i in range(t.childCount())]

    def off(self):
        """The switched-off rules' keys, in the order the rules are kept in."""
        now = {it.data(0, KEY) for it in self.rules() if it.checkState(0) != ON}
        return [r.id for r in hardening.rules() if r.id in now] + self._keep

    def reread(self):
        """The rules were updated: list the ones there are now, with the ticks as they stood."""
        if self._pack == rulepack.current().sequence:
            return
        had, off = set(self._rules), self.off()
        late = self._late
        with QSignalBlocker(self.tree):
            self.tree.clear()
            self._fill()
        self.load(off)
        self._late = late | set(self._rules) - had
        self._chosen()

    def load(self, off):
        self._late = set()
        known = {it.data(0, KEY) for it in self.rules()}
        self._keep = [k for k in off if k not in known]
        with QSignalBlocker(self.tree):
            for it in self.rules():
                it.setCheckState(0, OFF if it.data(0, KEY) in off else ON)
        self.order()

    def describe(self):
        """[(vendor: rule, on or off)], for Save to notice and list what was changed; always in the same order, however it is shown. A rule
        that an update brought meanwhile is on by itself, which is nobody's change."""
        return sorted((f"{it.parent().text(0)}: {self._rules[it.data(0, KEY)].name}", "on" if it.checkState(0) == ON else "off") for it in self.rules()
                      if it.data(0, KEY) not in self._late or it.checkState(0) != ON)

    def order(self):
        """The vendors that have devices first, each part in the order the rules are kept in."""
        have = {l.partition(": ")[2] for l in groupnames.labels() if l.startswith("Vendor: ")}
        place = {v.id: i for i, v in enumerate(hardening.vendors())}
        self._none = {v for v in place if not have & {display.vendor_name(x) for x in (v, *(k for k, of in livesettings.VENDORS.items() if of == v))}}
        with QSignalBlocker(self.tree):
            tops = [self.tree.takeTopLevelItem(0) for _ in range(self.tree.topLevelItemCount())]
            self.tree.addTopLevelItems(sorted(tops, key=lambda t: (t.data(0, KEY) in self._none, place[t.data(0, KEY)])))
        self._filter()

    # ---------- narrowing it
    def narrowed(self):
        return bool(self.find.words()) or self.show_.currentData() != "all"

    def _filter(self, *_):
        kind, narrowed = self.show_.currentData(), self.narrowed()
        with QSignalBlocker(self.tree):
            for top in self.vendors():
                some = False
                for it in self.rules(top):
                    show = self.find.matches(top.text(0), it.text(0)) and (kind == "all" or kind == it.text(1) or kind == "off" and it.checkState(0) != ON
                                                                                         or kind == "new" and rulepack.is_new(self._rules[it.data(0, KEY)]))
                    it.setHidden(not show)
                    some = some or show
                top.setHidden(not some)
                top.setExpanded(narrowed or top.data(0, KEY) in self._opened)
                # its tick stands for every rule of the vendor, so it is only there while they all show
                top.setFlags(top.flags() & ~Qt.ItemFlag.ItemIsUserCheckable if narrowed else top.flags() | Qt.ItemFlag.ItemIsUserCheckable)
        self.all_on.setVisible(narrowed)
        self.all_off.setVisible(narrowed)
        self._sums()
        self._fit()

    def _shown(self):
        return [it for it in self.rules() if not it.isHidden()]

    def _set_shown(self, state):
        with QSignalBlocker(self.tree):
            for it in self._shown():
                it.setCheckState(0, state)
        self._sums()
        self.changed.emit()

    def _ticked(self, it, col):
        if col:
            return
        with QSignalBlocker(self.tree):
            for rule in self.rules(it) if it.parent() is None else ():
                rule.setCheckState(0, it.checkState(0))
        self._sums()
        self.changed.emit()

    def _sums(self):
        """Each vendor's tick and count, and the line under the list."""
        with QSignalBlocker(self.tree):
            for top in self.vendors():
                every = self.rules(top)
                on = sum(it.checkState(0) == ON for it in every)
                top.setText(1, ("All on" if on == len(every) else "All off" if not on else f"{len(every) - on} off") + f" of {len(every)}" * (0 < on < len(every))
                            + (", no devices" if top.data(0, KEY) in self._none else ""))
                top.setData(0, Qt.ItemDataRole.CheckStateRole, None if self.narrowed() else ON if on == len(every) else SOME if on else OFF)
        every, shown = self.rules(), self._shown()
        off = sum(it.checkState(0) != ON for it in every)
        said = f"{len(every)} rules, {off or 'none'} switched off."
        self.count.setText(said if not self.narrowed() else f"{len(shown)} of {said}" if shown else f"No rule matches. {said}")
        on = sum(it.checkState(0) == ON for it in shown)
        self.all_on.setText(f"Switch on {len(shown) - on}" if len(shown) - on else "Switch on")
        self.all_off.setText(f"Switch off {on}" if on else "Switch off")
        self.all_on.setEnabled(on < len(shown))
        self.all_off.setEnabled(on > 0)
        self.tree.viewport().update()

    # ---------- the chosen rule
    def _chosen(self, *_):
        it = self.tree.currentItem()
        rule = self._rules.get(it.data(0, KEY)) if it is not None and it.parent() is not None else None
        self.about.setVisible(rule is not None)
        if rule is not None:
            pages = " · ".join(f'<a href="{escape(url)}">{escape(title)}</a>' for title, url in rule.links)
            self.about.setText(f"<b>{escape(rule.name)}</b><br>{escape(rule.why)}<br><b>Fix:</b> {escape(rule.fix)}<br><b>From the vendor:</b> {pages}"
                               + (f"<br>Added in version {escape(rule.added)}." if rule.added else ""))
            QTimer.singleShot(0, self, self._show_about)         # once it has its height

    def _show_about(self):
        page = self.parentWidget()
        while page is not None and not isinstance(page, QScrollArea):
            page = page.parentWidget()
        if page is not None and self.about.isVisible():
            page.ensureWidgetVisible(self.about, 0, 12)

    # ---------- its size
    def _folded(self, it, open_):
        if not self.narrowed():
            (self._opened.add if open_ else self._opened.discard)(it.data(0, KEY))
        self._fit()

    def _fit(self):
        """As tall as its rows, up to ROWS of them: a list in a page that scrolls should not scroll itself while it need not."""
        rows = sum(1 + (sum(not c.isHidden() for c in self.rules(t)) if t.isExpanded() else 0) for t in self.vendors() if not t.isHidden())
        self.tree.setFixedHeight(max(1, min(rows, ROWS)) * max(self.tree.sizeHintForRow(0), self.tree.fontMetrics().height() + 8) + 2 * self.tree.frameWidth() + 2)
