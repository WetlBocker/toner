"""The Inventory section: the devices in their folders, the selected one beside them, and the computers that report through an agent."""
from core.sqldb import sqlite3
from PySide6.QtCore import QTimer, Qt, Signal
from PySide6.QtGui import QColor, QFont, QIcon, QKeySequence, QShortcut
from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QInputDialog, QLabel, QLineEdit, QMenu, QMessageBox, QPushButton,
                               QSplitter, QStackedWidget, QToolButton, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget, QWidgetAction)
from core import agents, audit, bulk, db, display, orgs, perms, profiles, scope, unifikids, vendors
from ui import icons, motion, status as st, theme
from ui.agentfleet import AgentFleet
from ui.columns import ColumnChooser
from ui.devicedialog import BulkEditDialog, DeviceDialog
from ui.devicepane import DetailsPane
from ui.inventoryfiles import InventoryFiles
from ui.kit import CommandBar, ViewSwitch
from ui.orgfield import GLOBAL_ONLY_CHOICE
from ui.orgpick import OrgPicker
from ui.pingpop import ping_popup
from ui.toast import toast
from ui.widgets import add_tools_menu, can_connect

ROLE = Qt.ItemDataRole.UserRole
EMPTY_STRIP = 18            # the empty space the device list keeps under its last row (drop a device there to move it to the top level)


class DeviceTree(QTreeWidget):
    """The inventory tree. Dropping on a folder moves the dragged devices and folders into it."""
    moved = Signal(list, object)          # [("device"|"folder", id), ...], target folder id (None = top level)

    def __init__(self, owner):
        super().__init__()
        self.setAccessibleName("Devices and folders")
        self.owner = owner

    def mousePressEvent(self, e):
        if not self.indexAt(e.position().toPoint()).isValid():     # click on empty space deselects
            self.clearSelection()
            self.setCurrentItem(None)
        super().mousePressEvent(e)

    def dropEvent(self, e):
        # Qt would move the tree items itself; we move the data instead and rebuild from it.
        target = self.itemAt(e.position().toPoint())
        tid, where = None, db.target()
        if target is not None:
            kind, ident = self.owner.kind_of(target)
            where = self.owner.org_of(target)
            if kind == "folder":
                tid = ident
            elif kind == "device":
                tid = self.owner.payload[target.data(0, ROLE)].get("folder_id")
            elif kind != "org":
                e.ignore()
                return
        items = [i for i in self.selectedItems() if self.owner.kind_of(i)[0] in ("device", "folder")]
        e.setDropAction(Qt.DropAction.IgnoreAction)
        e.accept()
        if any(self.owner.org_of(i) != where for i in items) or not self.owner.editable(where):
            toast(self.owner, "Use Move to organization to move devices between organizations." if self.owner.editable(where)
                  else "Shared and archived devices are changed from Global.")
            return
        moves = [self.owner.kind_of(i) for i in items]
        if moves:
            self.moved.emit(moves, (where, tid))




class InventoryTab(InventoryFiles, QWidget):
    changed = Signal()
    open_agent_settings = Signal()
    open_ssh = Signal(dict)
    open_rdp_tab = Signal(dict)
    scan_requested = Signal()                    # the empty inventory's "Scan the network": the discovery tool
    open_details = Signal(dict)
    run_checks = Signal(list)                    # right-click > Run Checks: these devices (their keys), now
    scan_vulns = Signal(list)                    # right-click > Scan for vulnerabilities: these devices (their keys), on the Scanning section
    tool_requested = Signal(str, dict)           # right-click > Open in Tools: 'ping' | 'mtr' | 'tls' | 'snmp', the device
    sessions_imported = Signal()                 # sessions from MobaXterm, PuTTY or SecureCRT were added (the Sessions list reloads)
    orgs_created = Signal()                      # an import made organizations from its folders (the switcher reloads)
    COLS = ["Name", "Vendor", "Platform", "Version", "Location", "Host", "Site", "Details", "Tags", "Status", "Last checked", "Organization"]
    VERSION = 3                                  # the software the device runs, as the checks last read it (db.software_of)
    STATUS = 9
    CHECKED = 10
    ORG = 11

    def __init__(self):
        super().__init__()
        self.payload = {}                       # item key -> device dict / folder id / group name
        self._building = False
        self.expanded = set()                   # the folders open now: every folder starts closed when Toner opens (what you open stays open while it runs)
        self.vendor_sel, self.location_sel, self.tag_sel = set(), set(), set()    # empty = all; location "" = none
        self.org_sel = set()                    # Global: the organizations ticked in the filter (empty = all active ones)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search devices  (Ctrl+F)")
        self.search.setClearButtonEnabled(True)
        self.search.setToolTip("Type part of a name, address, vendor, location, tag or detail. Several words must all match.")
        self.health = {}                        # device name -> latest state, for the dot beside it
        self.filter_btn = QToolButton()
        self.filter_btn.setIcon(self._filter_icon())
        self.filter_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self.filter_btn.setProperty("funnel", True)
        self.filter_btn.setAccessibleName("Filter")
        self.filter_menu = QMenu(self.filter_btn)
        self.filter_menu.aboutToShow.connect(self._build_filter_menu)
        self.filter_btn.setMenu(self.filter_menu)
        self._update_filter_btn()

        self.table = DeviceTree(self)           # (named 'table' for older callers)
        self.table.fit_keep = (0, self.STATUS)  # ten headings would leave a narrow window no room for the names (ui.tablefit)
        self.table.setColumnCount(len(self.COLS))
        self.table.setHeaderLabels(self.COLS)
        self.table.header().setStretchLastSection(True)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setUniformRowHeights(True)
        self.table.setDragDropMode(QAbstractItemView.DragDropMode.InternalMove)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.show_menu)
        self.table.itemSelectionChanged.connect(self.update_buttons)
        self.table.itemDoubleClicked.connect(self.double_clicked)
        from ui.widgets import remember_sizes, StatusDelegate
        self.table.setItemDelegateForColumn(self.STATUS, StatusDelegate(self.table))      # the same pill as Results and the Overview
        self.columns = ColumnChooser(self.table, self.table.header(), "inventory_columns", self.COLS, locked=(0,), auto=self._empty_columns,
                                     org_col=self.ORG)
        self.table.itemExpanded.connect(lambda it: (self._fill_kids(it), self.remember(it, True), self._autosize()))
        self.table.itemCollapsed.connect(lambda it: (self.remember(it, False), self._autosize()))
        self.table.moved.connect(self.handle_moves)
        here = Qt.ShortcutContext.WidgetWithChildrenShortcut    # only while the list has the focus, not in the search box
        for key in ("Return", "Enter"):                          # Enter opens the selected device, as a double-click does
            QShortcut(QKeySequence(key), self.table, activated=self._enter, context=here)
        QShortcut(QKeySequence("F2"), self.table, activated=self.rename_folder, context=here)
        QShortcut(QKeySequence("Delete"), self.table, activated=self.delete, context=here)

        bar = CommandBar()
        self.buttons = {}
        for text, fn in (("Add", self.add), ("Edit", self.edit), ("Details", self.show_details), ("Delete", self.delete),
                         ("New folder", self.new_folder)):
            b = QPushButton(text)
            b.clicked.connect(lambda _=False, fn=fn: fn())
            bar.add(b, main=text == "Add")
            self.buttons[text] = b
        self.more = QPushButton("More")                  # what is used now and then, so the row never outgrows a narrow window
        more_menu = QMenu(self.more)
        self.more_actions = {}
        for text, fn in (("Import...", self.import_file), ("Import PuTTY sessions on this computer...", self.import_putty_here),
                         ("Export...", self.export_file), (None, None),
                         ("Expand all", self.expand_all), ("Collapse all", self.collapse_all)):
            if text is None:
                more_menu.addSeparator()
            else:
                self.more_actions[text] = more_menu.addAction(text, fn)
        self.more.setMenu(more_menu)
        bar.add(self.more)
        self.search.setMinimumWidth(96)                 # (Linux fonts are wider: the row still fits a 900-pixel window)
        self.search.setMaximumWidth(280)
        bar.add_right(self.search, self.filter_btn)
        self.search.textChanged.connect(lambda _: self._search_timer.start())
        self._search_timer = QTimer(self)               # wait for a pause in typing, then rebuild once
        self._search_timer.setSingleShot(True)
        self._search_timer.setInterval(180)
        self._search_timer.timeout.connect(self.refresh)
        QShortcut(QKeySequence("Ctrl+F"), self, activated=self._focus_search)
        self.fleet = AgentFleet()
        self.fleet.changed.connect(self._fleet_changed)
        self.fleet.open_device.connect(self._open_named)
        self.fleet.open_settings.connect(self.open_agent_settings)
        self.stack = QStackedWidget()
        self.stack.addWidget(self.table)
        self.stack.addWidget(self.fleet)
        self.view_devices, self.view_agents = QPushButton("Devices"), QPushButton("Agents")
        self.views_w = ViewSwitch(self.view_devices, self.view_agents)
        self.view_devices.setChecked(True)
        self.view_devices.clicked.connect(lambda: self.show_view("devices"))
        self.view_agents.clicked.connect(lambda: self.show_view("agents"))
        self.bar_w = bar
        self.no_vendor = QLabel()                        # how many devices the checks skip because they have no vendor yet
        self.no_vendor.setProperty("muted", True)
        self.no_vendor.setWordWrap(True)
        self.no_vendor.hide()
        self.pane = DetailsPane()                        # the selected device's facts, latest checks and actions, beside the list
        self.pane.closed.connect(self._pane_closed)
        self.pane.run_checks.connect(lambda d: self.run_checks.emit([d.get("key") or d["name"]]))
        self.pane.connect_requested.connect(lambda d: self.open_rdp_tab.emit(d) if d["vendor"] == "windows" else self.open_ssh.emit(d))
        self.pane.details_requested.connect(self.open_details)
        self.pane.edit_requested.connect(lambda _d: self.edit())
        self.pane.run_all.connect(self.run_checks)
        self.pane.edit_all.connect(self.bulk_edit)
        self.split = QSplitter(Qt.Orientation.Horizontal)
        self.split.setChildrenCollapsible(False)
        self.split.setHandleWidth(1)
        self.split.addWidget(self.stack)
        self.split.addWidget(self.pane)
        self.split.setStretchFactor(0, 1)
        self.split.setStretchFactor(1, 0)
        remember_sizes(self.split, "inventory_details")
        self._pane_auto_hidden = False
        self.table.itemSelectionChanged.connect(self._show_details)
        lay = QVBoxLayout(self)
        lay.addWidget(self.views_w)
        lay.addWidget(self.bar_w)
        lay.addWidget(self.no_vendor)
        lay.addWidget(self.split, 1)
        self.refresh()
        self._show_details()

    # ---------- the details pane ----------
    PANE_BELOW = 1100                   # a window narrower than this hides the pane (the list needs the room); it comes back with the width

    def _pane_wanted(self):
        return not db.get_setting("inventory_details_hidden") and self.stack.currentWidget() is self.table

    def _show_details(self):
        """The pane follows the selection: one device shows its details, several how many they are and what can be done with all of them."""
        self.pane.set_device(self.selected())
        if self.pane.dev is None:
            org = self.selected_org()
            self.pane.set_many(self.selected_devices(), org is not None and self.editable(org))
        self._place_pane()

    def _place_pane(self):
        self._pane_auto_hidden = self.width() < self.PANE_BELOW
        self.pane.setVisible(self._pane_wanted() and not self._pane_auto_hidden)

    def _pane_closed(self):
        db.set_setting("inventory_details_hidden", True)
        self._place_pane()

    def show_details_pane(self):
        """Bring the pane back after Close (the Details button also opens the device's own window)."""
        db.set_setting("inventory_details_hidden", False)
        self._place_pane()

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self._place_pane()

    # ---------- Devices | Agents ----------
    def show_view(self, which):
        """The device tree, or the computers that report through an agent. The Agents button only appears once there are some."""
        agents_view = which == "agents" and self.view_agents.isVisibleTo(self)
        self.stack.setCurrentWidget(self.fleet if agents_view else self.table)
        self.view_agents.setChecked(agents_view)
        self.view_devices.setChecked(not agents_view)
        self.bar_w.setVisible(not agents_view)
        self._place_pane()
        if agents_view:
            self.fleet.refresh()

    def _update_views(self):
        n = self.fleet.count()
        silent = self.fleet.silent_count()
        show = bool(n) or bool(db.get_setting("agent_enabled"))
        self.view_agents.setText(f"Agents ({n})" + (f"  -  {silent} silent" if silent else "") if n else "Agents")
        self.views_w.setVisible(show)
        if not show and self.stack.currentWidget() is self.fleet:
            self.show_view("devices")

    def _fleet_changed(self):
        self.refresh()
        self.changed.emit()

    def _open_named(self, name):
        d = db.find_device(name)
        if d:
            self.open_details.emit(d)

    # ---------- building the tree ----------
    def _icon(self, name, accent=False):
        t = theme.current()
        if not t:
            return QIcon()
        key = (name, t["accent"] if accent else t.get("icon", t["muted"]))
        cache = self.__dict__.setdefault("_icons", {})
        if key not in cache:
            cache[key] = icons.icon(name, key[1])
        return cache[key]

    SHAPES = {"OK": "circle", "WARN": "triangle", "FAIL": "square", "ERROR": "diamond"}

    def _device_icon(self, status):
        """The device icon with a dot for how its latest checks went (the words are in the tooltip, not only the colour)."""
        t = theme.current()
        if not t:
            return QIcon()
        ink = st.ink(status)
        key = ("dot", status, t.get("icon", t["muted"]), ink)
        cache = self.__dict__.setdefault("_icons", {})
        if key not in cache:
            cache[key] = icons.icon_with_dot("device", t.get("icon", t["muted"]), ink, shape=self.SHAPES.get(status, "circle"))
        return cache[key]

    @staticmethod
    def _filter_icon():
        from ui.widgets import filter_icon
        return filter_icon()

    def _build_filter_menu(self):
        """Vendor and Location only filter the folder tree; they never regroup it.
        Several values can be ticked: any of the ticked vendors AND any of the ticked locations."""
        m = self.filter_menu
        m.clear()
        devs = self._listed()
        if db.everything() and orgs.list_orgs():
            sub = m.addMenu("Organization")
            for text, val in [("Global", db.GLOBAL)] + [(o["name"] + ("  (archived)" if o["archived"] else ""), o["id"]) for o in orgs.list_orgs()]:
                box = QCheckBox(text)
                box.setChecked(val in self.org_sel)
                box.toggled.connect(lambda on, val=val: self.toggle_filter("org_sel", val, on))
                act = QWidgetAction(sub)
                act.setDefaultWidget(box)
                sub.addAction(act)
        for title, attr, values, shown in (
                ("Vendor", "vendor_sel", {vendors.family(d["vendor"]) for d in devs}, display.vendor_name),
                ("Location", "location_sel", {d["location"] for d in devs if d.get("location")}, str),
                ("Tag", "tag_sel", {t for d in devs for t in db.split_tags(d.get("tags"))}, str)):
            sub = m.addMenu(title)
            opts = [(shown(v), v) for v in sorted(values, key=lambda v: shown(v).lower())]
            if attr == "location_sel" and any(not d.get("location") for d in devs):
                opts.append(("(none)", ""))
            for text, val in opts:
                box = QCheckBox(text)                 # a widget action keeps the menu open while ticking
                box.setChecked(val in getattr(self, attr))
                box.toggled.connect(lambda on, attr=attr, val=val: self.toggle_filter(attr, val, on))
                act = QWidgetAction(sub)
                act.setDefaultWidget(box)
                sub.addAction(act)
        m.addSeparator()
        m.addAction("Clear filter", lambda: self.set_filter(None, None)).setEnabled(self.filtering())

    def toggle_filter(self, attr, val, on):
        sel = getattr(self, attr)
        (sel.add if on else sel.discard)(val)
        self._update_filter_btn()
        self.refresh()

    def set_filter(self, attr, val):
        """Replace one filter with a single value (None = all), or clear both with attr=None."""
        if attr is None:
            self.vendor_sel, self.location_sel, self.tag_sel, self.org_sel = set(), set(), set(), set()
        else:
            setattr(self, attr, set() if val is None else {val})
        self._update_filter_btn()
        self.refresh()

    def _update_filter_btn(self):
        parts = [db.org_name(o) for o in sorted(self.org_sel)] + [display.vendor_name(v) for v in sorted(self.vendor_sel)] + \
                [loc or "(no location)" for loc in sorted(self.location_sel)] + sorted(self.tag_sel)
        self.filter_btn.setToolTip("Filter: " + ", ".join(parts) if parts else "Filter by vendor or location")
        self.filter_btn.setText(f" {len(parts)}" if parts else "")
        self.filter_btn.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon if parts
                                           else Qt.ToolButtonStyle.ToolButtonIconOnly)

    def expand_all(self):
        self.table.expandAll()
        self._autosize()

    def collapse_all(self):
        self.table.collapseAll()

    def _focus_search(self):
        if self.bar_w.isVisibleTo(self):
            self.search.setFocus()
            self.search.selectAll()

    def _words(self):
        return self.search.text().lower().split()

    @staticmethod
    def _haystack(d):
        org = db.org_name(d["org"]) if db.everything() and d.get("org") is not None else ""
        return " ".join(str(x) for x in (d["name"], d["host"], display.vendor_name(d["vendor"]), d.get("location"), d.get("details"),
                                         d.get("tags"), d.get("site"), d.get("platform"), org)
                        if x).lower()

    def _listed(self):
        """The devices of the view; in Global, archived organizations too when the filter ticks one."""
        with db.including_archived(db.everything() and bool(self.org_sel & db.archived_ids())):
            return db.list_devices()

    def _visible(self, devs):
        v, loc, tg = self.vendor_sel, self.location_sel, {x.lower() for x in self.tag_sel}
        words = self._words()
        og = self.org_sel if db.everything() else set()
        return [d for d in devs if (not og or d.get("org", db.GLOBAL) in og)
                and (not v or vendors.family(d["vendor"]) in v) and (not loc or (d.get("location") or "") in loc)
                and (not tg or tg & {x.lower() for x in db.split_tags(d.get("tags"))})
                and (not words or all(w in self._haystack(d) for w in words) or self._kid_hits(d))]

    def _kid_hits(self, d):
        """The search words all match one of the console's devices (and not the console itself): it is listed, opened on that device."""
        words = self._words()
        if not words or d.get("vendor") not in unifikids.KINDS or all(w in self._haystack(d) for w in words):
            return False
        return any(all(w in label.lower() for w in words) for label in unifikids.labels(d))

    def kind_of(self, item):
        """('device', id), ('folder', id), ('org', organization) or ('group', text). Keys of items from another organization's file
        than the one being written to carry it: 'device:3:12' (see org_of)."""
        key = item.data(0, ROLE) or ""
        kind, _, ident = key.partition(":")
        if kind in ("folder", "device"):
            return kind, int(ident.rpartition(":")[2])
        if kind == "org":
            return "org", int(ident)
        if kind == "kid":                                # a UniFi console's device (a view, see _fill_kids)
            return "kid", ident
        return "group", ident

    def org_of(self, item):
        """The organization whose file a tree item belongs to."""
        key = item.data(0, ROLE) or ""
        kind, _, ident = key.partition(":")
        if kind == "kid":                                    # a console's device: its console's ('kid:<console key>/<id>')
            kind, _, ident = ident.partition("/")[0].partition(":")
        if kind == "org":
            return int(ident)
        if kind in ("folder", "device") and ":" in ident:
            return int(ident.partition(":")[0])
        return db.target()

    def _key(self, kind, org, ident):
        return f"{kind}:{ident}" if org == db.target() else f"{kind}:{org}:{ident}"

    def _ek(self, org, fid):
        """How an open folder is remembered: its id in the file being written to, 'org:id' for another organization's."""
        return fid if org == db.target() else f"{org}:{fid}"

    def _keep_open(self):
        db.set_setting("inventory_expanded", sorted(self.expanded, key=str))

    def editable(self, org):
        """Items of the organization being looked at can be changed here; Shared ones (from an organization) and archived ones cannot."""
        if org in db.archived_ids():
            return False
        return db.everything() or org == db.home()

    def _device_values(self, d):
        site = d["site"] if vendors.get(d["vendor"]).get("site") else ""              # blank where it does not apply, not "N/A"
        platform = vendors.mode_label(d["vendor"]) or (display.platform_name(d.get("platform") or vendors.default_platform(d["vendor"]))
                                                       if vendors.platform_keys(d["vendor"]) else "")
        state = self.health.get(d.get("key", d["name"])) if d["enabled"] else None
        org = db.org_name(d.get("org")) + (" (Shared)" if d.get("shared") else "")
        return [d["name"], display.vendor_name(d["vendor"]), platform, d.get("sw_version") or "", d.get("location") or "", d["host"], site,
                d.get("details") or "", d.get("tags") or "", self._status_word(d), display.ago(state["at"]) if state else "", org]

    def _status_word(self, d):
        """What the Status column says, in words as well as colour: OK, WARN, FAIL, ERROR, Not checked, or Disabled."""
        if not d["enabled"]:
            return "Disabled"
        state = self.health.get(d.get("key", d["name"]))
        return state["status"] if state else "Not checked"

    def _empty_columns(self):
        """Columns that say nothing for the devices shown: Platform, Version, Site, Details and Tags that are blank everywhere."""
        devs = [d for k, d in self.payload.items() if k.startswith("device:")]
        if not devs:
            return set()
        vals = [self._device_values(d) for d in devs]
        return {i for i in (2, self.VERSION, 6, 7, 8) if all(v[i] == "" for v in vals)}

    def update_values(self):
        """After a check run or a backup: the Version, Status and Last checked cells and the status dot of the rows on screen, from
        the stored devices. The list is not redrawn, which would drop the selection."""
        from PySide6.QtWidgets import QTreeWidgetItemIterator
        try:
            self.health = db.device_health()
        except Exception:
            self.health = {}
        fresh = {self._key("device", d.get("org", db.target()), d["id"]): d for d in self._listed()}
        stale = []
        found = QTreeWidgetItemIterator(self.table)
        while found.value():
            item = found.value()
            d = fresh.get(item.data(0, ROLE))
            if d is not None:
                new = self._device_item(d)                  # a throwaway row drawn as refresh() would (it also renews the payload)
                for col in (0, self.VERSION, self.STATUS, self.CHECKED):
                    item.setText(col, new.text(col))
                    item.setToolTip(col, new.toolTip(col))
                item.setIcon(0, new.icon(0))
                item.setChildIndicatorPolicy(new.childIndicatorPolicy())
                if item.childCount():                       # a console's devices: built again when it is next opened
                    stale.append(item)
            found += 1
        for item in stale:
            item.takeChildren()
            if item.isExpanded():
                self._fill_kids(item)
        self.columns.apply()                                # a Version column hidden while blank everywhere shows once one is read
        if self.pane.dev is not None:                       # the details pane shows the new status, version and checks too
            key = self._key("device", self.pane.dev.get("org", db.target()), self.pane.dev["id"])
            if key in fresh:
                self.pane.set_device(fresh[key])
        if hasattr(self, "fleet") and self.stack.currentWidget() is self.fleet:
            self.fleet.refresh()

    def _device_item(self, d):
        it = QTreeWidgetItem(self._device_values(d))
        key = self._key("device", d.get("org", db.target()), d["id"])
        it.setData(0, ROLE, key)
        self.payload[key] = d
        state = self.health.get(d.get("key", d["name"]))
        it.setIcon(0, self._device_icon(state["status"]) if state and d["enabled"] else self._icon("device"))
        if state and d["enabled"]:
            bad = state["problems"]
            lines = [f"{state['status']} as of {state['at']}"] + ["  " + display.said(c, m) for c, _s, m in bad[:6]]
            if len(bad) > 6:
                lines.append(f"  ... and {len(bad) - 6} more")
            it.setToolTip(0, "\n".join(lines))
        elif not d["enabled"]:
            it.setToolTip(0, "Disabled: left out of runs")
        if db.normalize_checkopts(d.get("checkopts")):
            it.setToolTip(0, (it.toolTip(0) + "\n" if it.toolTip(0) else "") + "Has its own checks or thresholds (Edit > Checks)")
        it.setFlags((it.flags() | Qt.ItemFlag.ItemIsDragEnabled) & ~Qt.ItemFlag.ItemIsDropEnabled)
        if not d["enabled"]:                                      # left out of runs: the whole row is dimmed
            muted = QColor((theme.current() or {}).get("muted", "#888888"))
            for col in range(len(self.COLS)):
                it.setForeground(col, muted)
        if state and d["enabled"]:
            it.setToolTip(self.CHECKED, state["at"])
        if unifikids.has_children(d):                        # its devices are listed when it is opened (_fill_kids)
            it.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)
        sw = display.software_line(db.software_of(d))        # "17.09.04a, INSTALL mode, image cat9k_iosxe.17.09.04a.SPA.bin. Read 26 Oct 2026 at 14:02."
        if sw:
            it.setToolTip(self.VERSION, sw)
        return it

    def _fill_kids(self, item):
        """A UniFi console's devices under its row, built the first time it is opened. They are views of its results: they open a page
        of their own and can be removed once the console no longer reports them, nothing else."""
        d = self.payload.get(item.data(0, ROLE))
        if self.kind_of(item)[0] != "device" or not d or item.childCount() or d.get("vendor") not in unifikids.KINDS:
            return
        vendor, muted = display.vendor_name(d["vendor"]), QColor((theme.current() or {}).get("muted", "#888888"))
        items, words = [], self._words() if self._kid_hits(d) else []
        for k in unifikids.children(d):
            if not all(w in k["name"].lower() for w in words):
                continue                                  # found by a search on its devices: only those that match
            it = QTreeWidgetItem([unifikids.shown_name(k), vendor, k["model"]] + [""] * (len(self.COLS) - 3))
            it.setText(self.STATUS, "" if k["gone"] else k["status"])
            it.setText(self.CHECKED, display.ago(k["last_seen"]))
            it.setToolTip(self.CHECKED, k["last_seen"])
            key = f"kid:{item.data(0, ROLE)}/{k['key']}"
            it.setData(0, ROLE, key)
            self.payload[key] = {"kid": k, "parent": d}
            it.setIcon(0, self._icon("device") if k["gone"] or not k["status"] else self._device_icon(k["status"]))
            it.setFlags(Qt.ItemFlag.ItemIsSelectable | Qt.ItemFlag.ItemIsEnabled)
            if k["gone"]:
                for col in range(len(self.COLS)):
                    it.setForeground(col, muted)
            items.append(it)
        item.addChildren(items)

    def _kid_dev(self, item):
        """What a console's device's page is opened with: the console's record (its limits, organization, vendor) named after the device,
        so its history is found, with the device in 'kid'."""
        p = self.payload[item.data(0, ROLE)]
        parent, kid = p["parent"], p["kid"]
        base = parent.get("key") or parent["name"]
        return {**parent, "id": None, "name": f"{parent['name']} / {kid['name']}", "key": f"{base} / {kid['name']}",
                "kid": {**kid, "parent": {"name": parent["name"], "org": parent.get("org"), "vendor": parent["vendor"]}}}

    def remove_kid(self, item):
        """Remove: forget a device the console no longer reports. Its history stays."""
        p = self.payload.get(item.data(0, ROLE))
        if p:
            unifikids.forget(p["parent"], p["kid"]["key"])
            with db.within(p["parent"].get("org")):
                audit.log("UniFi device removed", f"{p['parent']['name']} / {p['kid']['name']}")
            (item.parent() or self.table.invisibleRootItem()).removeChild(item)

    def _enter(self):
        if self.selected() is not None or self._kid_selected() is not None:
            self.show_details()

    def folders_mode(self):
        return True

    def filtering(self):
        return bool(self.vendor_sel or self.location_sel or self.tag_sel or self._words() or (db.everything() and self.org_sel))

    def _empty_hint(self):
        """'No devices yet' with the three ways to start, or 'nothing matches' when a search or filter hides everything."""
        from ui.widgets import EmptyHint
        if getattr(self, "hint", None) is None:
            self.hint = EmptyHint(self.table, "No devices yet", "Add them one by one, import a list, or let Toner find them on the network")
        if scope.keep(db.list_devices()) or (db.list_devices() and scope.current() is None):
            self.hint.set_text("Nothing matches", "Clear the search box or the filter to see every device")
            self.hint.set_actions([])
        else:
            self.hint.set_text("No devices yet", "Add them one by one, import a list (CSV, JSON or YAML), or let Toner find them on the network")
            self.hint.set_actions([("Add device", self.add), ("Import...", self.import_file), ("Scan the network", self.scan_requested.emit)])
        return self.hint

    def org_switched(self):
        """Another organization was picked: its folders closed, a clean search box, and its devices. The list is drawn here:
        the `changed` signal that follows tells the other sections, not the inventory itself (1.6.10: a switch used to leave
        the old organization's devices on screen until a filter was touched)."""
        self.expanded = set()
        self.org_sel = set()
        self._update_filter_btn()
        self.search.blockSignals(True)                 # clearing would draw the list once for the search, once more below
        self.search.clear()
        self.search.blockSignals(False)
        self.refresh()

    def refresh(self):
        devs = scope.keep(self._visible(self._listed()))
        try:
            self.health = db.device_health()
        except Exception:
            self.health = {}
        self.pane.show_icons()
        self._building = True
        self.table.blockSignals(True)            # clearing announces 'selection changed' for rows being deleted
        self.table.clear()
        self.payload = {}
        self.table.setDragEnabled(True)
        self.table.setAcceptDrops(True)
        bold = QFont()
        bold.setBold(True)
        self._build_folders(devs, bold)
        if self._words():                                    # a console found by one of its devices: opened on it
            for it in self._all_items():
                d = self.payload.get(it.data(0, ROLE))
                if self.kind_of(it)[0] == "device" and d and self._kid_hits(d):
                    self._fill_kids(it)
                    it.setExpanded(True)
        for i in range(len(self.COLS)):
            self.table.resizeColumnToContents(i)
        self.columns.apply()
        self._building = False
        self.table.clearSelection()
        self.table.setCurrentItem(None)
        self.table.blockSignals(False)
        self.update_buttons()
        self._empty_hint().setVisible(self.table.topLevelItemCount() == 0)
        self._fit_tree()
        n = sum(1 for d in self._listed() if not d.get("vendor"))
        self.no_vendor.setText(f"{n} devices have no vendor yet, so the checks skip them. Choose a vendor to start checking them: "
                               "Bulk edit, or More > Detect vendors." if n else "")
        self.no_vendor.setVisible(bool(n))
        if hasattr(self, "fleet"):
            self._update_views()
            if self.stack.currentWidget() is self.fleet:
                self.fleet.refresh()

    def _build_folders(self, devs, bold):
        """The folder tree. In Global each organization is a branch of its own (Global's own and Shared devices under Global); in an
        organization, Global's Shared devices are in a Shared branch at the end."""
        me = db.target()
        if db.several():
            files = [db.GLOBAL] + [o["id"] for o in orgs.list_orgs() if not o["archived"] or o["id"] in self.org_sel]
            if self.org_sel:
                files = [o for o in files if o in self.org_sel]
            for org in files:
                mine = [d for d in devs if d.get("org", me) == org]
                if self.filtering() and not mine:
                    continue
                node = QTreeWidgetItem([f"{db.org_name(org)}  ({len(mine)})"])
                key = f"org:{org}"
                node.setData(0, ROLE, key)
                self.payload[key] = {"org": org}
                node.setFont(0, bold)
                node.setIcon(0, self._icon("folder", True))
                node.setFlags((node.flags() | Qt.ItemFlag.ItemIsDropEnabled) & ~Qt.ItemFlag.ItemIsDragEnabled)
                if org in db.archived_ids():
                    node.setText(0, node.text(0) + "  (archived)")
                self.table.addTopLevelItem(node)
                with db.within(org):
                    folders = db.list_folders()
                self._fill_tree(node, folders, mine, org, bold)
                node.setExpanded(key in self.expanded or self.filtering() or len(files) == 1)
            return
        own = [d for d in devs if d.get("org", me) == me]
        self._fill_tree(None, db.list_folders(), own, me, bold)
        shared = [d for d in devs if d.get("org", me) != me]
        if shared:
            node = QTreeWidgetItem([f"Shared  ({len(shared)})"])
            node.setData(0, ROLE, f"org:{db.GLOBAL}")
            self.payload[f"org:{db.GLOBAL}"] = {"org": db.GLOBAL}
            node.setFont(0, bold)
            node.setIcon(0, self._icon("folder", True))
            node.setToolTip(0, "Devices Global shares with every organization. They are changed from Global.")
            node.setFlags(node.flags() & ~Qt.ItemFlag.ItemIsDragEnabled & ~Qt.ItemFlag.ItemIsDropEnabled)
            self.table.addTopLevelItem(node)
            for d in sorted(shared, key=lambda d: d["name"].lower()):
                node.addChild(self._device_item(d))
            node.setExpanded(f"org:{db.GLOBAL}" in self.expanded or self.filtering())

    def _fill_tree(self, top, folders, devs, org, bold):
        """One organization's folders and devices, under `top` (None: at the top of the tree)."""
        known = {f["id"] for f in folders}
        kids, by_folder = {}, {}
        for f in folders:
            kids.setdefault(f["parent_id"] if f["parent_id"] in known else None, []).append(f)
        for d in devs:
            fid = d.get("folder_id")
            by_folder.setdefault(fid if fid in known else None, []).append(d)

        def count(fid):
            return len(by_folder.get(fid, [])) + sum(count(c["id"]) for c in kids.get(fid, []))

        def roll(fid):
            """{status: devices} for the enabled devices in a folder and the ones under it (what the folder's row says when it is closed)."""
            out = {}
            for d in by_folder.get(fid, []):
                state = self.health.get(d.get("key", d["name"])) if d["enabled"] else None
                if state and state["status"] != "OK":
                    out[state["status"]] = out.get(state["status"], 0) + 1
            for c in kids.get(fid, []):
                for k, v in roll(c["id"]).items():
                    out[k] = out.get(k, 0) + v
            return out

        def fill(parent_item, fid):
            for f in sorted(kids.get(fid, []), key=lambda f: f["name"].lower()):
                if self.filtering() and not count(f["id"]):
                    continue                      # while filtering, hide folders with nothing to show
                item = QTreeWidgetItem([f"{f['name']}  ({count(f['id'])})"])
                key = self._key("folder", org, f["id"])
                item.setData(0, ROLE, key)
                self.payload[key] = {**f, "org": org}
                item.setFont(0, bold)
                bad = roll(f["id"])
                if bad:                               # a closed folder still shows that something inside it is wrong
                    worst = next(k for k in ("ERROR", "FAIL", "WARN") if k in bad)
                    item.setText(self.STATUS, "  ".join(f"{bad[k]} {k}" for k in ("ERROR", "FAIL", "WARN") if k in bad))
                    item.setForeground(self.STATUS, st.qink(worst))
                    item.setFont(self.STATUS, bold)
                    item.setToolTip(self.STATUS, "Devices in this folder, and the folders in it, that are not OK")
                item.setIcon(0, self._icon("folder", True))
                item.setFlags(item.flags() | Qt.ItemFlag.ItemIsDragEnabled | Qt.ItemFlag.ItemIsDropEnabled)
                (parent_item.addChild if parent_item else self.table.addTopLevelItem)(item)
                fill(item, f["id"])
                item.setExpanded(self._ek(org, f["id"]) in self.expanded or self.filtering())
            for d in sorted(by_folder.get(fid, []), key=lambda d: d["name"].lower()):
                (parent_item.addChild if parent_item else self.table.addTopLevelItem)(self._device_item(d))

        fill(top, None)

    def _autosize(self):
        """Keep every column wide enough for what is showing, so opening a folder never leaves text cut off."""
        if not self._building:
            for i in range(len(self.COLS) - 1):
                self.table.resizeColumnToContents(i)
            self._fit_tree()

    def entered(self):
        """The Inventory came into view: the device rows fly up and fade in."""
        if self.stack.currentWidget() is self.table:
            motion.reveal(self.table)

    def _fit_tree(self):
        """The list ends under its last row, as the Overview's panels do; with more rows than the page has room for it scrolls as before.
        An empty list keeps its height for the hint."""
        if self._building:
            return
        from ui.panels import fit_rows
        fit_rows(self.table, EMPTY_STRIP)                              # the strip under the last row: a drop there means "to the top level"

    def remember(self, item, open_):
        """Keep which folders are open, across restarts."""
        if self._building:
            return
        kind, ident = self.kind_of(item)
        if kind in ("folder", "org"):
            key = self._ek(self.org_of(item), ident) if kind == "folder" else f"org:{ident}"
            (self.expanded.add if open_ else self.expanded.discard)(key)
            self._keep_open()

    def expand_folder(self, fid):
        """Open a folder and the ones above it."""
        for item in self._all_items():
            if self.kind_of(item) == ("folder", fid):
                while item is not None:
                    item.setExpanded(True)
                    item = item.parent()
                return

    def _all_items(self):
        out, todo = [], [self.table.topLevelItem(i) for i in range(self.table.topLevelItemCount())]
        while todo:
            it = todo.pop()
            out.append(it)
            todo.extend(it.child(i) for i in range(it.childCount()))
        return out

    def select_device(self, dev_id, org=None):
        for it in self._all_items():
            if self.kind_of(it) == ("device", dev_id) and (org is None or self.org_of(it) == org):
                p = it.parent()
                while p is not None:
                    p.setExpanded(True)
                    p = p.parent()
                self.table.setCurrentItem(it)
                it.setSelected(True)
                return

    # ---------- selection ----------
    def selected_devices(self):
        return [self.payload[i.data(0, ROLE)] for i in self.table.selectedItems()
                if self.kind_of(i)[0] == "device" and i.data(0, ROLE) in self.payload]

    def selected_folders(self):
        return [self.kind_of(i)[1] for i in self.table.selectedItems() if self.kind_of(i)[0] == "folder"]

    def selected_org(self):
        """The organization of everything selected (the only one), else the one being written to; None when they differ."""
        found = {self.org_of(i) for i in self.table.selectedItems()}
        if len(found) > 1:
            return None
        return found.pop() if found else db.target()

    def selected(self):
        """The one selected device, or None (no selection, several, or a folder)."""
        items = self.table.selectedItems()
        devs = self.selected_devices()
        return devs[0] if len(items) == 1 and len(devs) == 1 else None

    def selected_keys(self):
        """The keys of every device the selection covers: the devices picked, those in the picked folders (and their subfolders),
        and every device of a picked organization's branch."""
        out = [d.get("key") or d["name"] for d in self.selected_devices()]
        devs = self._listed()
        for it in self.table.selectedItems():
            kind, ident = self.kind_of(it)
            org = self.org_of(it)
            if kind == "folder":
                with db.within(org):
                    below = db.folder_descendants(ident)
                out += [d.get("key") or d["name"] for d in devs if d.get("org", db.GLOBAL) == org and d.get("folder_id") in below]
            elif kind == "org":
                out += [d.get("key") or d["name"] for d in devs if d.get("org", db.GLOBAL) == ident]
        return list(dict.fromkeys(out))

    def current_folder(self):
        """Where a new folder or device should go: the selected folder, or the selected device's folder."""
        folders, devs = self.selected_folders(), self.selected_devices()
        if len(folders) == 1 and not devs:
            return folders[0]
        if len(devs) == 1 and not folders:
            return devs[0].get("folder_id")
        return None

    def update_buttons(self):
        org = self.selected_org()
        can = org is not None and self.editable(org)
        self.buttons["Edit"].setEnabled(self.selected() is not None and can)
        self.buttons["Details"].setEnabled(self.selected() is not None or self._kid_selected() is not None)
        self.buttons["Delete"].setEnabled(can and (bool(self.selected_devices()) or len(self.selected_folders()) == 1))
        self.buttons["New folder"].setEnabled(can)
        tip = "" if can or org is None else ("Archived organizations can only be viewed." if org in db.archived_ids()
                                             else "Shared devices are changed from Global.")
        for b in ("Edit", "Delete"):
            self.buttons[b].setToolTip(tip)

    def double_clicked(self, item, _col):
        if self.kind_of(item)[0] == "kid":
            self.open_details.emit(self._kid_dev(item))
        elif self.kind_of(item)[0] == "device":
            self.edit() if self.editable(self.org_of(item)) else self.show_details()

    # ---------- devices ----------
    def _save(self, dev, secret, old_name=None, extra_secrets=None, link=None, drop=False):
        org = dev.get("org")
        try:
            db.save_device(dev)
        except db.NameTaken as e:
            QMessageBox.warning(self, "Duplicate", str(e))
            return False
        except sqlite3.IntegrityError:
            QMessageBox.warning(self, "Duplicate", f"A device named '{dev['name']}' already exists.")
            return False
        with db.within(org):                                      # its passwords are kept under its own organization's names
            if old_name and old_name != dev["name"]:
                db.move_device_secrets(old_name, dev["name"])          # password, token and SNMP secrets follow the name
                agents.rename(old_name, dev["name"])
                unifikids.rename(old_name, dev["name"])
            if secret:
                db.set_secret(db.secret_name(dev["name"]), secret)
            elif drop:                                                 # a stale key or password of another kind (DeviceDialog.drops_secret)
                db.delete_secret(db.secret_name(dev["name"]))
            for kind, value in (extra_secrets or {}).items():
                if value:
                    db.set_secret(db.secret_name(dev["name"], kind), value)
            if link is not None:
                link.apply(db.secret_name(dev["name"]))              # Link... / Unlink, chosen in the window
            audit.log("device " + ("edited" if old_name else "added"), dev["name"])
        if dev.get("folder_id"):
            self.expanded.add(self._ek(org if org is not None else db.target(), dev["folder_id"]))
        if org is not None and org != db.target():
            self.expanded.add(f"org:{org}")
        self.refresh()
        self.changed.emit()
        return True

    def add(self, prefill=None):
        """Add device; `prefill` ({'name', 'host', 'vendor'}, from the topology map) fills the boxes in first."""
        org = self.selected_org() if db.everything() and self.table.selectedItems() else None
        pre = None if org is None else (GLOBAL_ONLY_CHOICE if org == db.GLOBAL else org)
        dlg = DeviceDialog(parent=self, folder_id=self.current_folder() if self.folders_mode() else None, org=pre)
        if prefill:
            dlg.name.setText(prefill.get("name") or "")
            dlg.host.setText(prefill.get("host") or "")
            if dlg.vendor.findData(prefill.get("vendor") or "") >= 0:
                dlg.vendor.setCurrentIndex(dlg.vendor.findData(prefill["vendor"]))
        if dlg.exec():
            if dlg.ticked_sites():
                self._add_sites(dlg)
                return
            self._save(dlg.values(), dlg.secret.text(), extra_secrets={**dlg.snmp_secrets(), **dlg.proxy_secrets(), **dlg.ssh_secrets()},
                       link=dlg.link_row)

    def _add_sites(self, dlg):
        """Site Manager: an entry for each ticked site, scoped to it (its id in Site), named '<name> - <site>'. They share the account's
        one API key: it is kept once, in a credential profile named after the account, which every entry uses."""
        v, key = dlg.values(), dlg.secret.text()
        pid = v["profile_id"]
        if key:
            try:
                profiles.clean_name(v["name"])                  # before anything is saved: the profile is named after the account
            except ValueError as e:
                QMessageBox.warning(self, "Profile", str(e))
                return
            with db.within(v["org"]):
                taken = profiles.by_name(v["name"])
            if taken:
                QMessageBox.warning(self, "Duplicate", f"A profile named '{taken['name']}' already exists.")
                return
        for name, sid in dlg.ticked_sites():
            dev = {**v, "name": f"{v['name']} - {name}", "site": sid, "profile_id": pid}
            if not self._save(dev, "", extra_secrets=dlg.proxy_secrets()) or not key or pid != v["profile_id"]:
                continue
            with db.within(v["org"]):                    # the first entry is saved: now the account's key, once, for every entry
                try:
                    pid = profiles.save({"name": v["name"]}, {"main": key})
                except ValueError as e:
                    QMessageBox.warning(self, "Profile", str(e))
                    break
                audit.log("profile created", v["name"])
                first = next(x for x in db.list_devices() if x["name"] == dev["name"])
                db.save_device({**first, "profile_id": pid})
        if pid != v["profile_id"]:
            self.refresh()

    def edit(self):
        d = self.selected()
        if d:
            self.edit_device(d)

    def edit_device(self, d):
        if not self.editable(d.get("org", db.target())):
            self.open_details.emit(d)
            return
        dlg = DeviceDialog(d, self)
        if dlg.exec():
            vals = dlg.values()
            dest = vals["org"]
            here = d.get("org", db.target())
            if dest is not None and dest != here:                    # Global: the Organization field changed
                vals.update(org=here, shared=0)
                if not self._save(vals, dlg.secret.text(), old_name=d["name"], extra_secrets={**dlg.snmp_secrets(), **dlg.proxy_secrets(), **dlg.ssh_secrets()},
                                  drop=dlg.drops_secret()):
                    return
                moved = db.get_device(d["id"], here)
                if moved:
                    self.move_to_org([moved], dest, shared=dlg.values()["shared"])
                return
            self._save(vals, dlg.secret.text(), old_name=d["name"], extra_secrets={**dlg.snmp_secrets(), **dlg.proxy_secrets(), **dlg.ssh_secrets()},
                       link=dlg.link_row, drop=dlg.drops_secret())

    def _kid_selected(self):
        """The one selected row, when it is a console's device."""
        items = self.table.selectedItems()
        return items[0] if len(items) == 1 and self.kind_of(items[0])[0] == "kid" else None

    def show_details(self):
        d, kid = self.selected(), self._kid_selected()
        if d:
            self.open_details.emit(d)
        elif kid is not None:
            self.open_details.emit(self._kid_dev(kid))

    def act_on(self, action, key):
        """A device action asked for elsewhere (the topology map's tile menu), run as the right-click here runs it: the device is
        selected first, so the same code works on it."""
        d = db.find_device(key)
        if not d:
            return
        self.select_device(d["id"], d.get("org"))
        if self.selected() is None or (self.selected().get("key") or self.selected()["name"]) != (d.get("key") or d["name"]):
            return                                           # not shown here now (another organization's view): nothing to act on
        {"edit": self.edit, "scan": lambda: self.scan_vulns.emit(self.selected_keys()), "tags": self.bulk_edit, "delete": self.delete,
         "details": self.show_details}.get(action, lambda: None)()

    def delete(self):
        """Delete the selected devices, or the selected folder (its contents move up, nothing else is lost)."""
        devs = self.selected_devices()
        if devs:
            what = f"{len(devs)} devices" if len(devs) > 1 else devs[0]["name"]
            if QMessageBox.question(self, "Delete", f"Delete {what}?") != QMessageBox.StandardButton.Yes:
                return
            for d in devs:
                with db.within(d.get("org")):
                    db.delete_device(d["id"])
                    db.delete_device_secrets(d["name"])
                    agents.forget(d["name"])
                    unifikids.forget(d)
                    audit.log("device deleted", d["name"])
            self.refresh()
            self.changed.emit()
        elif len(self.selected_folders()) == 1:
            self.delete_folder()

    def open_in_ssh(self):
        d = self.selected()
        if d:
            self.open_ssh.emit(d)

    def open_rdp(self):
        d = self.selected()
        if d:
            self.open_rdp_tab.emit(d)

    # ---------- folders ----------
    def _ask_name(self, title, label, text=""):
        name, ok = QInputDialog.getText(self, title, label, text=text)
        return name.strip() if ok else None

    def new_folder(self, parent_id=None, use_selection=True):
        if not self.folders_mode():
            return
        parent = self.current_folder() if use_selection and parent_id is None else parent_id
        org = self.selected_org() if self.table.selectedItems() else db.target()
        if org is None or not self.editable(org):
            return
        name = self._ask_name("New folder", "Folder name:")
        if not name:
            return
        try:
            with db.within(org):
                fid = db.create_folder(name, parent)
        except ValueError as e:
            QMessageBox.warning(self, "New folder", str(e))
            return
        self.expanded.update({self._ek(org, fid)} | ({self._ek(org, parent)} if parent else set()) | ({f"org:{org}"} if db.everything() else set()))
        self._keep_open()
        self.refresh()
        self.changed.emit()

    def rename_folder(self):
        folders = self.selected_folders()
        if len(folders) != 1 or self.selected_devices():
            return
        fid, org = folders[0], self.selected_org()
        if org is None or not self.editable(org):
            return
        name = self._ask_name("Rename folder", "New name:", self.payload[self._key("folder", org, fid)]["name"])
        if not name:
            return
        try:
            with db.within(org):
                db.rename_folder(fid, name)
        except ValueError as e:
            QMessageBox.warning(self, "Rename folder", str(e))
            return
        self.refresh()
        self.changed.emit()

    def delete_folder(self):
        folders = self.selected_folders()
        if len(folders) != 1:
            return
        fid, org = folders[0], self.selected_org()
        if org is None or not self.editable(org):
            return
        f = self.payload[self._key("folder", org, fid)]
        with db.within(org):
            kids = sum(1 for x in db.list_folders() if x["parent_id"] == fid)
            devs = sum(1 for d in db.list_devices() if d.get("folder_id") == fid and d["org"] == org)
            where = db.folder_paths().get(f["parent_id"], "") or "the top level"
        if QMessageBox.question(self, "Delete folder", f"Delete the folder '{f['name']}'?\n\nIts {devs} device(s) and "
                                f"{kids} subfolder(s) move up to {where}. No device is deleted.") \
                != QMessageBox.StandardButton.Yes:
            return
        try:
            with db.within(org):
                db.delete_folder(fid)
        except ValueError as e:
            QMessageBox.warning(self, "Delete folder", str(e))
            return
        self.expanded.discard(self._ek(org, fid))
        self.refresh()
        self.changed.emit()

    def move_selected_to(self, target_id):
        moves = [("device", d["id"]) for d in self.selected_devices()] + [("folder", i) for i in self.selected_folders()]
        self.handle_moves(moves, target_id)

    def handle_moves(self, moves, target_id):
        """Move devices and folders into a folder (None = top level) of their own organization, reporting anything that cannot move.
        target_id can be (organization, folder id), from a drop."""
        org, target_id = target_id if isinstance(target_id, tuple) else (self.selected_org(), target_id)
        if org is None or not self.editable(org):
            return
        problems, dev_ids = [], []
        with db.within(org):
            for kind, ident in moves:
                if kind == "device":
                    dev_ids.append(ident)
                else:
                    try:
                        db.move_folder(ident, target_id)
                    except ValueError as e:
                        problems.append(str(e))
            db.move_devices(dev_ids, target_id)
        if target_id is not None:
            self.expanded.add(self._ek(org, target_id))
            self._keep_open()
        self.refresh()
        self.changed.emit()
        if problems:
            QMessageBox.warning(self, "Move", "\n".join(sorted(set(problems))))

    # ---------- right-click menu ----------
    def show_menu(self, pos):
        item = self.table.itemAt(pos)
        if item is not None and not item.isSelected():
            self.table.clearSelection()
            item.setSelected(True)
        if item is not None and self.kind_of(item)[0] == "kid":         # a console's device: its page, and Remove once it is gone
            menu = QMenu(self)
            menu.addAction("Details...", lambda: self.open_details.emit(self._kid_dev(item)))
            p = self.payload[item.data(0, ROLE)]
            if p["kid"]["gone"] and self.editable(p["parent"].get("org", db.target())):
                menu.addAction("Remove", lambda: self.remove_kid(item))
            menu.exec(self.table.viewport().mapToGlobal(pos))
            return
        devs, folders = self.selected_devices(), self.selected_folders()
        org = self.selected_org()
        can = org is not None and self.editable(org)
        menu = QMenu(self)
        if not devs and len(folders) <= 1 and can:          # an organization's branch, a folder, or empty space: a device goes there
            menu.addAction("Add Device", self.add)
        if not devs and not folders and any(self.kind_of(i)[0] == "org" for i in self.table.selectedItems()):
            menu.addAction("Scan for vulnerabilities", lambda: self.scan_vulns.emit(self.selected_keys()))     # an organization's branch
        if devs or folders:
            if len(devs) == 1 and not folders:
                menu.addAction("Details...", self.show_details)
                if can:
                    menu.addAction("Edit...", self.edit)
                if devs[0]["vendor"] == "windows":
                    if can_connect("rdp"):
                        menu.addAction("Open Remote Desktop", self.open_rdp)
                elif can_connect("ssh"):
                    menu.addAction("Open SSH session", self.open_in_ssh)
            if devs and not folders:
                menu.addAction("Run Checks", lambda: self.run_checks.emit([d.get("key") or d["name"] for d in self.selected_devices()]))
            if len(devs) == 1 and not folders and devs[0].get("host"):
                if perms.allowed("tool:ping"):
                    menu.addAction("Ping", lambda d=devs[0]: ping_popup(self, d["name"], d["host"]))
                add_tools_menu(menu, devs[0], self.tool_requested.emit)     # each entry follows its own tool
            if devs and can:
                menu.addAction("Edit selected..." if len(devs) > 1 else "Edit tags, folder, profile...", self.bulk_edit)
                menu.addAction("Detect vendors for selected...", self.detect_vendors)
            if len(folders) == 1 and not devs and can:
                menu.addAction("New subfolder...", lambda: self.new_folder(folders[0], use_selection=False))
                menu.addAction("Rename...", self.rename_folder)
            menu.addAction("Scan for vulnerabilities", lambda: self.scan_vulns.emit(self.selected_keys()))
            if self.folders_mode() and can:
                move = menu.addMenu("Move to folder")
                with db.within(org):
                    banned = set().union(*(db.folder_descendants(f) for f in folders)) if folders else set()
                    paths = db.folder_paths()
                move.addAction("(top level)", lambda: self.move_selected_to(None))
                for fid, path in sorted(paths.items(), key=lambda kv: kv[1].lower()):
                    if fid not in banned:
                        move.addAction(path, lambda fid=fid: self.move_selected_to(fid))
            if devs and not folders and db.everything() and all(d.get("org") not in db.archived_ids() for d in devs):
                menu.addAction("Move to organization...", lambda: self.pick_org(self.selected_devices()))
            if can:
                menu.addSeparator()
                menu.addAction("Delete folder..." if folders and not devs else "Delete...", self.delete)
        else:
            if self.folders_mode():
                menu.addAction("New folder...", lambda: self.new_folder(None, use_selection=False))
        menu.addSeparator()
        menu.addAction("Expand all", self.expand_all)
        menu.addAction("Collapse all", self.collapse_all)
        menu.exec(self.table.viewport().mapToGlobal(pos))

    # ---------- moving devices between organizations (Global) ----------
    def pick_org(self, devs):
        """Move to organization...: pick the organization from a list that scrolls and can be searched, then move."""
        if not devs:
            return
        dlg = OrgPicker(devs, self)
        if dlg.exec() and dlg.chosen() is not None:
            self.move_to_org(devs, dlg.chosen())

    def move_to_org(self, devs, dest, shared=0):
        """Ask, then move devices to another organization: with their data (results, config backups, sessions) or without."""
        devs = [d for d in devs if d.get("org") != dest]
        if not devs:
            return
        n = len(devs)
        box = QMessageBox(QMessageBox.Icon.Question, "Move to organization", f"Move {n} device{'s' if n != 1 else ''} to {db.org_name(dest)}?",
                          parent=self)
        both = box.addButton("Move Devices and Data", QMessageBox.ButtonRole.AcceptRole)
        only = box.addButton("Move Devices Only", QMessageBox.ButtonRole.AcceptRole)
        box.addButton("Cancel", QMessageBox.ButtonRole.RejectRole)
        box.exec()
        if box.clickedButton() not in (both, only):
            return
        try:
            orgs.move_devices(devs, dest, with_data=box.clickedButton() is both)
        except ValueError as e:
            QMessageBox.warning(self, "Move to organization", str(e))
            return
        if shared and dest == db.GLOBAL:
            for d in devs:
                with db.within(db.GLOBAL):
                    row = next((x for x in db._devices_here() if x["name"] == d["name"]), None)
                    if row:
                        db.save_device({**row, "org": db.GLOBAL, "shared": 1})
        audit.log("devices moved", f"{n} device(s) to {db.org_name(dest)}" + ("" if box.clickedButton() is both else " (without their data)"))
        self.expanded.add(f"org:{dest}")
        self.refresh()
        self.changed.emit()
        toast(self, f"Moved {n} device{'s' if n != 1 else ''} to {db.org_name(dest)}.")

    # ---------- export ----------

    # ---------- bulk edit ----------
    def bulk_edit(self):
        devs = self.selected_devices()
        if not devs:
            return
        dlg = BulkEditDialog(len(devs), self)
        if dlg.exec():
            try:
                n = bulk.apply(devs, dlg.operations())
            except ValueError as e:
                QMessageBox.warning(self, "Edit devices", str(e))
                return
            self.refresh()
            self.changed.emit()
            toast(self, f"Changed {n} of {len(devs)} device(s).")

    def detect_vendors(self):
        """More > Detect vendors for selected: the vendor window from a session-file import, for devices already in the inventory.
        Detect Vendors signs in with each device's own user name and stored password."""
        devs = self.selected_devices()
        if not devs:
            return
        from ui import vendorassign
        rows, passwords = [], {}
        for i, d in enumerate(devs):
            with db.within(d.get("org")):
                paths = db.folder_paths()
                passwords[i] = profiles.secret(d) or ""
                user = profiles.username(d) or d.get("username") or ""
            rows.append({"kind": "rdp" if d.get("vendor") == "windows" else "ssh", "name": d["name"], "host": d.get("host") or "",
                         "port": int(d.get("port") or 22), "username": user, "org": d.get("org"),
                         "folder": [p for p in (paths.get(d.get("folder_id")) or "").split("/") if p],
                         "vendor": d.get("vendor") or "", "platform": d.get("platform") or ""})
        answer, chosen = vendorassign.choose(rows, passwords, self, inventory=True)
        if answer != "devices":
            return
        changed = 0
        for d, (vendor, platform) in zip(devs, chosen):
            if not vendor or (vendor, platform) == (d.get("vendor") or "", d.get("platform") or ""):
                continue
            with db.within(d.get("org")):
                now = db.get_device(d["id"])
                if now is not None:
                    db.save_device({**now, "vendor": vendor, "platform": platform})
                    changed += 1
        if changed:
            audit.log("vendors detected", f"{changed} of {len(devs)} device(s)")
        self.refresh()
        self.changed.emit()
        toast(self, f"Changed {changed} of {len(devs)} device(s).")

    # ---------- import ----------

    # ---------------------------------------------------------------- sessions from other terminal programs




    def screen_context(self):
        """What the Assistant is told about this page: the selected device(s), the folder, the search."""
        devs = self.selected_devices()
        out = {"page": "Inventory", "selected_devices": [d["name"] for d in devs], "devices_shown": sum(1 for k in self.payload if k.startswith("device:"))}
        if len(devs) == 1:
            d = devs[0]
            out["selected_device"] = {"name": d["name"], "vendor": d["vendor"], "host": d["host"], "location": d.get("location") or "",
                                      "tags": d.get("tags") or "", "details": d.get("details") or "", "enabled": bool(d.get("enabled", 1)),
                                      "status": self._status_word(d)}
        folders = self.selected_folders()
        if folders:
            paths = db.folder_paths()
            out["selected_folders"] = [paths.get(f, str(f)) for f in folders]
        words = self._words()
        if words:
            out["search"] = " ".join(words)
        return out
