"""Tools > Discover > Topology: a workbench with a left rail (filters, diagram options, checks) and a stage with four tabs:
the Layer 2 map (LLDP / CDP), the Layer 3 map (networks, the internet, VPNs, BGP, OSPF, EIGRP), the Links table and the Routes table. Tiles are coloured by role with a
glyph, a status dot and the name and address beside it; a click opens a detail card, a double-click the device, a right-click
the inventory's own device actions. The data comes from core/topology (discovery, roles, layouts, the kept discovery)."""
import csv
from collections import Counter
from datetime import datetime

from PySide6.QtCore import QPointF, QRectF, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QBrush, QColor, QFont, QFontDatabase, QFontMetricsF, QPainter, QPainterPath, QPainterPathStroker, QPen, QPolygonF
from PySide6.QtWidgets import (QButtonGroup, QCheckBox, QComboBox, QFileDialog, QFrame, QGraphicsItem, QGraphicsObject, QGraphicsScene, QGraphicsView,
                               QGridLayout, QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QMenu, QMessageBox, QPushButton, QScrollArea, QStackedWidget,
                               QTableWidgetItem, QVBoxLayout, QWidget)

from core import addresses, byhand, db, fold, guests, l3map, macs, perms, periods, toprates, topodraw, topology, vlans
from core.threads import Thread
from drivers.base import SEVERITY
from ui import icons, theme, viewonly
from ui import status as st
from ui.byhand import HandLinkDialog, NoteItem, ask_note
from ui.kit import CommandBar
from ui.finder import FilterButton, SearchBox, device_sections, shown_devices
from ui.toast import toast
from ui.widgets import FlowLayout


def role_ok(label):
    """A map action that opens a session or a ping is left out for a role that may not (tool:sessions, tool:ping)."""
    key = {"SSH": "tool:sessions", "Open SSH session": "tool:sessions", "Ping": "tool:ping"}.get(label)
    return key is None or perms.allowed(key)

TILE = 40                                   # a tile's side
ONE_WAY = "#E79B4B"                         # a link seen from one end only: dashed amber, as the legend says
WIRELESS = "#6FB7E9"
NEW = "#3FBF7F"
BY_MAC = "#A98BDB"                          # a device known by its MAC address on a port
DOWN = "#D9534F"
VPN_LINE = {False: "#A8467C", True: "#CE6FA3"}      # a VPN between two devices: the colour of a VPN's tile, lighter on a dark theme
LOAD = (("#2F86D1", 1.8), ("#C27A12", 3.2), ("#C2409E", 5.0))      # Live: how full a link is, by colour and by width (toprates.band)
# VLANs in colours, on a light and on a dark theme: far enough apart for the common kinds of colour blindness, and none is the red of a port that is down
VLAN_COLOURS = {False: ("#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2"),
                True: ("#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#0aac23", "#9887ef")}
LAYERS = ("l2", "l3")


def _t():
    return theme.current() or {}


def _mono():
    f = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    f.setPointSizeF(8.0)
    return f


def _caption_font():
    f = QFont()
    f.setPointSizeF(9.0)
    f.setBold(True)
    return f


def _sub_font():
    f = QFont()
    f.setPointSizeF(8.5)
    return f


def text_width(caption, sub):
    """How wide the two lines beside a tile are."""
    return max(QFontMetricsF(_caption_font()).horizontalAdvance(caption or ""), QFontMetricsF(_sub_font()).horizontalAdvance(sub or ""))


def _muted(text=""):
    lab = QLabel(text)
    lab.setProperty("muted", True)
    lab.setWordWrap(True)
    return lab


def colours_of(found):
    """{VLAN: its colour} for the VLANs of the access links (one entry per link): the most used have one each, the others are left out."""
    count = Counter(v for v in found if v)
    first = sorted(sorted(count, key=lambda v: (-count[v], int(v)))[:len(VLAN_COLOURS[True])], key=int)
    return dict(zip(first, VLAN_COLOURS[st.dark()]))


def _heading(text):
    lab = QLabel(text)
    lab.setProperty("muted", True)
    f = lab.font()
    f.setPointSizeF(max(8.5, f.pointSizeF() - 1))
    f.setBold(True)
    f.setLetterSpacing(QFont.SpacingType.PercentageSpacing, 108)
    lab.setFont(f)
    return lab


class Segment(QWidget):
    """A row of choices where one is down: Both | CDP | LLDP."""
    changed = Signal(str)

    def __init__(self, choices, current=None):
        super().__init__()
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        self.group = QButtonGroup(self)
        self.group.setExclusive(True)
        self.buttons = {}
        for key, label in choices:
            b = QPushButton(label)
            b.setCheckable(True)
            b.setProperty("segment", True)
            self.group.addButton(b)
            self.buttons[key] = b
            lay.addWidget(b)
            b.toggled.connect(lambda on, k=key: on and self.changed.emit(k))
        self.set(current or choices[0][0])

    def value(self):
        return next((k for k, b in self.buttons.items() if b.isChecked()), None)

    def set(self, key):
        if key in self.buttons:
            self.buttons[key].setChecked(True)


# =============================================================================== the map's items
def _glyph(role):
    """A small white path per role, drawn inside a 24 x 24 box centred on the tile."""
    p = QPainterPath()
    if role in ("router", "l3switch", "switch"):
        if role == "router":
            p.addEllipse(QRectF(-9, -9, 18, 18))
            for dx, dy in ((-9, 0), (9, 0), (0, -9), (0, 9)):
                p.moveTo(0, 0)
                p.lineTo(dx, dy)
            p.moveTo(-9, 0); p.lineTo(-5, -3); p.moveTo(-9, 0); p.lineTo(-5, 3)
            p.moveTo(9, 0); p.lineTo(5, -3); p.moveTo(9, 0); p.lineTo(5, 3)
        else:
            for y, left in ((-5, True), (5, False)):
                p.moveTo(-9, y); p.lineTo(9, y)
                if left:
                    p.moveTo(-9, y); p.lineTo(-5, y - 3); p.moveTo(-9, y); p.lineTo(-5, y + 3)
                else:
                    p.moveTo(9, y); p.lineTo(5, y - 3); p.moveTo(9, y); p.lineTo(5, y + 3)
            if role == "l3switch":
                p.addEllipse(QRectF(-2.5, -2.5, 5, 5))
    elif role == "firewall":
        p.addRect(QRectF(-10, -8, 20, 16))
        p.moveTo(-10, -2.5); p.lineTo(10, -2.5); p.moveTo(-10, 2.5); p.lineTo(10, 2.5)
        p.moveTo(-3, -8); p.lineTo(-3, -2.5); p.moveTo(3, -2.5); p.lineTo(3, 2.5); p.moveTo(-3, 2.5); p.lineTo(-3, 8)
    elif role == "wlc":
        p.addRect(QRectF(-10, 0, 20, 8))
        p.moveTo(0, 0); p.lineTo(0, -9)
        p.moveTo(-6, -6); p.lineTo(0, -9); p.lineTo(6, -6)
    elif role == "ap":
        p.addEllipse(QRectF(-2.5, 1, 5, 5))
        p.moveTo(-6, -2); p.quadTo(0, -8, 6, -2)
        p.moveTo(-10, -6); p.quadTo(0, -16, 10, -6)
    elif role == "phone":
        p.moveTo(-8, -8); p.lineTo(-4, -8); p.lineTo(-2, -2); p.lineTo(-5, 0)
        p.quadTo(-2, 5, 3, 7); p.lineTo(5, 4); p.lineTo(10, 7); p.lineTo(9, 10)
        p.quadTo(-9, 8, -8, -8)
    elif role == "server":
        for y in (-9, -2, 5):
            p.addRect(QRectF(-9, y, 18, 5))
    elif role == "vm":                                                 # a screen inside a screen: a computer that is in another
        p.addRect(QRectF(-10, -9, 20, 15))
        p.addRect(QRectF(-5, -5.5, 10, 8))
        p.moveTo(0, 6); p.lineTo(0, 9.5); p.moveTo(-5, 9.5); p.lineTo(5, 9.5)
    elif role == "client":                                             # a phone, and the waves it is on
        p.addRoundedRect(QRectF(-9, -9, 10, 18), 2, 2)
        p.moveTo(-5.5, 6); p.lineTo(-2.5, 6)
        p.moveTo(4, -4); p.quadTo(7, 0, 4, 4)
        p.moveTo(7, -7); p.quadTo(12.5, 0, 7, 7)
    elif role == "folded":
        p.moveTo(-9, 7); p.lineTo(-9, -7); p.lineTo(-3, -7); p.lineTo(-1, -4); p.lineTo(9, -4); p.lineTo(9, 7); p.closeSubpath()
    elif role in ("network", "remote"):                                # one line that devices hang from
        p.moveTo(-10, 0); p.lineTo(10, 0)
        for x, y in ((-6, -7), (5, -7), (0, 7)):
            p.moveTo(x, 0); p.lineTo(x, y)
    elif role == "internet":
        p.addEllipse(QRectF(-10, -10, 20, 20))
        p.addEllipse(QRectF(-4.5, -10, 9, 20))
        p.moveTo(-10, 0); p.lineTo(10, 0)
    elif role == "vpn":
        p.addRoundedRect(QRectF(-8, -2, 16, 11), 2, 2)
        p.moveTo(-5, -2); p.lineTo(-5, -5); p.quadTo(-5, -10, 0, -10); p.quadTo(5, -10, 5, -5); p.lineTo(5, -2)
    else:
        p.addEllipse(QRectF(-8, -8, 16, 16))
        p.moveTo(0, -3); p.lineTo(0, 3); p.moveTo(0, 5); p.lineTo(0, 6)
    return p


class NodeItem(QGraphicsObject):
    """A device tile: a rounded square in its role colour with a glyph, a status dot at the corner, the caption and a
    second line (address or platform) beside it: the lines leave above and below. A network, a VPN or the internet is a round one."""
    def __init__(self, name, role, status, inventory, caption, sub="", group=None):
        super().__init__()
        self.name, self.role, self.status, self.inventory, self.caption, self.sub, self.group = name, role, status, inventory, caption, sub, group
        self.words, self.members = "", ()                              # what the search finds it by, beside what it shows
        self.health, self.tip = status, ""                             # status is FAIL while Live finds the device down
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsMovable, True)
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemSendsGeometryChanges, True)
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsSelectable, True)
        self.setZValue(2)
        self.setAcceptHoverEvents(True)
        self._font, self._small = _caption_font(), _sub_font()
        self._w = text_width(caption, sub)

    def boundingRect(self):
        return QRectF(-TILE / 2 - 6, -TILE / 2 - 6, TILE / 2 + topodraw.TEXT + self._w + 12, TILE + 12)

    def paint(self, p, option, widget=None):
        t = _t()
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        tile = QRectF(-TILE / 2, -TILE / 2, TILE, TILE)
        color = QColor(topology.ROLE_COLORS.get(self.role, topology.ROLE_COLORS["unknown"]))
        net = self.role in topology.NET_ROLES
        p.setPen(QPen(QColor(t.get("bg", "#0f171b")), 2, Qt.PenStyle.DashLine if self.group else Qt.PenStyle.SolidLine) if (self.group or not self.inventory)
                 else Qt.PenStyle.NoPen)
        p.setBrush(QBrush(color if self.inventory or self.group or net else color.lighter(115)))
        whole = p.opacity()                                            # a faded tile fades with its name
        if not self.inventory and not self.group and not net:
            p.setOpacity(0.82 * whole)
        corner = TILE / 2 if net else 9
        p.drawRoundedRect(tile, corner, corner)
        p.setOpacity(whole)
        p.setPen(QPen(QColor("#ffffff"), 1.8, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        p.setBrush(Qt.BrushStyle.NoBrush)
        if self.group:
            p.setFont(QFont(self._font.family(), 11, QFont.Weight.Bold))
            p.drawText(tile, Qt.AlignmentFlag.AlignCenter, str(self.group))
        else:
            p.drawPath(_glyph(self.role))
        if self.status:                                             # the latest health result, as a dot on the corner
            st.mark(p, QPointF(TILE / 2 - 3, -TILE / 2 + 3), self.status, 11, halo=t.get("bg", "#0f171b"))
        if self.isSelected():
            p.setPen(QPen(QColor(t.get("accent", "#55b6d4")), 2))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(tile.adjusted(-4, -4, 4, 4), corner + (4 if net else 2), corner + (4 if net else 2))
        lines = [(text, QFontMetricsF(font), font, color) for text, font, color in
                 ((self.caption, self._font, t.get("text", "#e1e8ec")), (self.sub, self._small, t.get("muted", "#93a3ad"))) if text]
        high = sum(fm.height() for _t2, fm, _f, _c in lines)
        if lines:                                                    # a line that has to pass behind the name does not strike it out
            bg = QColor(t.get("bg", "#0f171b"))
            bg.setAlphaF(0.85)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QBrush(bg))
            p.drawRoundedRect(QRectF(topodraw.TEXT - 4, -high / 2 - 1, self._w + 8, high + 2), 3, 3)
        y = -high / 2
        for text, fm, font, color in lines:
            p.setFont(font)
            p.setPen(QColor(color))
            p.drawText(QPointF(topodraw.TEXT, y + fm.ascent()), text)
            y += fm.height()

    def itemChange(self, change, value):
        if change == QGraphicsItem.GraphicsItemChange.ItemPositionHasChanged and self._view() is not None:
            self._view().route()
        return super().itemChange(change, value)

    def _view(self):
        views = self.scene().views() if self.scene() else []
        return views[0] if views else None

    def mousePressEvent(self, e):
        super().mousePressEvent(e)
        v = self._view()
        if v is not None and v.on_select and e.button() == Qt.MouseButton.LeftButton:
            v.on_select(self.name)

    def mouseDoubleClickEvent(self, e):
        v = self._view()
        if v is not None and v.on_open:
            v.on_open(self.name)
        super().mouseDoubleClickEvent(e)


class EdgeItem(QGraphicsItem):
    """A link: a line whose colour and dash say what it is, with a port label at each end in monospace. MapView.route says where it runs."""
    def __init__(self, a, b, link, layer, short_ports=True, tip=""):
        super().__init__()
        self.a, self.b, self.link, self.layer, self.short_ports, self.tip = a, b, link, layer, short_ports, tip
        self.live = None                                               # None: Live is off; else what toprates.Readings.link says, or False when it was not read
        self.vlan, self.colours = None, {}                             # what the map shows of VLANs: None, 'all' or one; and each VLAN's colour
        self.flag = None                                               # where the mark of VLANs that don't match stands on the line
        self.points, self.labels, self.run = [a.pos(), b.pos()], [], None
        self.marks = PortLabels(self)
        self.setZValue(1.2 if link.get("vpns") else 1)                 # where it runs together with another internet line it is the one seen and clicked
        self.setToolTip(tip)
        self.setAcceptHoverEvents(True)
        self._mono = _mono()

    def texts(self):
        """What the link's two ends are labelled with on the map; a routing neighbour has one label."""
        l = self.link
        if l.get("folded"):
            return f"{l['count']} {'links' if self.layer == 'l2' else l.get('protocol', '')}", ""
        if l.get("net"):
            return l["label"], l["far"]
        if self.layer == "l3":
            return l.get("protocol", "") + (f" AS {l['as']}" if l.get("as") else "") + (f", {l['state']}" if l.get("state") else ""), ""
        if l.get("guest"):                                             # a bridge, a port group or a Wi-Fi name, as it is written
            said = l["a_port"]
            return (said if len(said) < 24 else said[:22] + "…"), ""
        if l.get("own") and not l["a_port"] and not l["b_port"]:       # added by hand, with no port: what it is
            said = l["hand"]["text"] or ("wireless" if l["wireless"] else "")
            return (said if len(said) < 24 else said[:22] + "…"), ""
        if l.get("wireless") and not (l.get("a_port") and l.get("b_port")):
            return "wireless", ""
        inside = lambda s: f"{topology.short_name(l[s + '_in'])} " if l.get(f"{s}_in") else ""      # which device of a folded tile
        return tuple((inside(s) + self._port(l.get(f"{s}_port") or "")).strip() + self._number(l.get(f"{s}_vlans")) for s in "ab")

    def _number(self, port):
        """The VLAN of an access port, beside its name while the links have their VLANs' colours."""
        return f" · {port['native']}" if self.vlan == "all" and port and port["mode"] == "access" and port["native"] else ""

    def _port(self, text):
        if topology._MAC.match(text):                                  # a port known by its address only: its card has it
            return ""
        if not self.short_ports:
            return text
        text = topology.short_port(text).upper()
        return text[:1] + text[1:].lower() if text[:2] in ("GI", "TE", "FA", "PO", "HU", "FO") else text.lower()

    def set_route(self, points, labels):
        self.prepareGeometryChange()
        self.marks.prepareGeometryChange()
        fm = QFontMetricsF(self._mono)
        self.points, self.labels = [QPointF(*xy) for xy in points], []
        for text, x, y, side in labels:
            w, h = fm.horizontalAdvance(text) + 12, fm.height() + 4
            self.labels.append((text, QRectF(x - w * (1 - side) / 2, y - h / 2, w, h)))
        self.flag = self._flag_at() if self.link.get("mismatch") else None
        self.update()

    def _flag_at(self):
        """On the last stretch to the lower tile, which is this link's own (higher up several run together), clear of the labels."""
        way = self.points if self.points[0].y() <= self.points[-1].y() else self.points[::-1]
        spots = [a + (b - a) * f for a, b in list(zip(way, way[1:]))[::-1] for f in (0.5, 0.4, 0.6, 0.3, 0.7, 0.2, 0.8)]
        clear = lambda q: not any(box.adjusted(-10, -10, 10, 10).contains(q) for _t, box in self.labels)
        return next((q for q in spots if clear(q)), spots[0])

    def boundingRect(self):
        r = QPolygonF(self.points).boundingRect()
        for _text, box in self.labels:
            r = r.united(box)
        return r.adjusted(-10, -10, 10, 10)

    def _path(self):
        path = QPainterPath(self.points[0] if self.points else QPointF())
        for q in self.points[1:]:
            path.lineTo(q)
        return path

    def shape(self):
        """Where a click lands on the link: a band along the line (the bounding box would catch clicks far from it), and its labels."""
        stroker = QPainterPathStroker()
        stroker.setWidth(14)
        band = stroker.createStroke(self._path())
        for _text, box in self.labels:
            band.addRect(box)
        if self.flag:
            band.addEllipse(self.flag, 10, 10)
        return band

    def mousePressEvent(self, e):
        views = self.scene().views() if self.scene() else []
        v = views[0] if views else None
        if v is not None and getattr(v, "on_link", None) and e.button() == Qt.MouseButton.LeftButton:
            v.on_link(self.link)                                    # the detail card: a Port-Channel's members, or the link's ports
            e.accept()
            return
        super().mousePressEvent(e)

    def _live_pen(self):
        """Live: how full the link is. One that was not read is thin and faint, or on Layer 3 as always; one that is gone stays gone."""
        r = self.live
        if r and r["down"]:
            return QPen(QColor(DOWN), 2.4, Qt.PenStyle.DotLine)
        if r and r["util"] is not None:
            colour, width = LOAD[toprates.band(r["util"], self.limits)]
            return QPen(QColor(colour), width)
        if self.layer == "l3" and not r:
            return None
        faint = QColor(_t().get("muted", "#8d9ea8"))
        faint.setAlphaF(0.9 if r else 0.5)
        return QPen(faint, 1.6)

    def _vlan_pen(self):
        """The link by its VLANs: in the colour of an access port's, thick for a trunk; or only the links that carry the one that was chosen."""
        quiet, ink = QColor(_t().get("muted", "#8d9ea8")), QColor(_t().get("text", "#e1e8ec"))
        faint = QColor(quiet)
        faint.setAlphaF(0.45)
        if self.vlan == "all":
            kind, vlan = vlans.main(self.link)
            return QPen(ink, 3.4) if kind == "trunk" else QPen(QColor(self.colours.get(vlan) or quiet), 2.6) if kind else QPen(faint, 1.6)
        how = vlans.has(self.link, self.vlan)
        return QPen(QColor(VLAN_COLOURS[st.dark()][0]), 4.0 if how == "tagged" else 2.2) if how else QPen(faint, 1.4)

    def _pen(self):
        t = _t()
        l = self.link
        live = self._live_pen() if self.live is not None and l.get("change") != "gone" else None
        if live:
            return live
        if self.vlan and self.layer == "l2" and l.get("change") != "gone" and not l.get("down"):
            return self._vlan_pen()
        width = 1.6 + (0.9 if l.get("count", 1) > 1 else 0)
        if l.get("kept"):                                              # its devices did not answer this time: as it was, faint
            pen = QPen(QColor(topology.L3_COLORS.get(l.get("protocol"), t.get("muted", "#8d9ea8"))), width)
            faint = pen.color()
            faint.setAlphaF(0.45)
            pen.setColor(faint)
            return pen
        if l.get("change") == "gone":
            return QPen(QColor(DOWN), width, Qt.PenStyle.DotLine)
        if l.get("down"):
            return QPen(QColor(DOWN), width + 0.4)
        if self.layer == "l3" and not l.get("net"):
            pen = QPen(QColor(topology.L3_COLORS.get(l.get("protocol"), t.get("muted", "#8d9ea8"))), width + 0.4)
        else:
            pen = QPen(QColor(VPN_LINE[st.dark()] if l.get("vpn") or l.get("vpns") else t.get("muted", "#8d9ea8")), width + (0.4 if l.get("vpn") or l.get("vpns") else 0))
        if l.get("wireless"):
            pen.setStyle(Qt.PenStyle.DotLine)
            pen.setColor(QColor(WIRELESS))
        if l.get("mac"):
            pen.setStyle(Qt.PenStyle.DashDotLine)
            pen.setColor(QColor(BY_MAC))
        if l.get("oneway") or l.get("unasked") and not l.get("wireless"):
            pen.setStyle(Qt.PenStyle.DashLine)
            if self.layer == "l2" and l.get("oneway"):
                pen.setColor(QColor(ONE_WAY))
        if l.get("own"):                                               # added by hand: a wireless one keeps its colour
            pen.setStyle(Qt.PenStyle.DashDotDotLine)
            pen.setColor(QColor(WIRELESS if l.get("wireless") else t.get("text", "#e1e8ec")))
        if l.get("change") == "new":                                   # new keeps its dash: what is new may be one-way or wireless too
            pen.setColor(QColor(NEW))
            pen.setWidthF(width + 1)
        return pen

    def paint(self, p, option, widget=None):
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        pen = self._pen()
        pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        p.setPen(pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawPath(self._path())


class PortLabels(QGraphicsItem):
    """A link's labels, over every line: another link that crosses does not strike them out. A click goes to the link."""
    def __init__(self, edge):
        super().__init__()
        self.edge = edge
        self.setZValue(1.5)
        self.setAcceptedMouseButtons(Qt.MouseButton.NoButton)

    def boundingRect(self):
        r = QRectF()
        for _text, box in self.edge.labels:
            r = r.united(box)
        if self.edge.flag:
            r = r.united(QRectF(self.edge.flag.x() - 9, self.edge.flag.y() - 9, 18, 18))
        return r.adjusted(-2, -2, 2, 2)

    def paint(self, p, option, widget=None):
        t = _t()
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setFont(self.edge._mono)
        for text, box in self.edge.labels:
            p.setPen(QPen(QColor(t.get("border", "#33424a")), 1))
            p.setBrush(QBrush(QColor(t.get("bg", "#0f171b"))))
            p.drawRoundedRect(box, 6, 6)
            p.setPen(QColor(t.get("text", "#e1e8ec")))
            p.drawText(box, Qt.AlignmentFlag.AlignCenter, text)
        if self.edge.flag:
            _draw_flag(p, self.edge.flag, 8, t.get("bg", "#0f171b"))


def _draw_flag(p, at, r, halo):
    """The mark of a link whose ends don't match: an exclamation mark on amber."""
    p.setPen(QPen(QColor(halo), 2))
    p.setBrush(QColor(ONE_WAY))
    p.drawEllipse(at, r, r)
    p.setPen(QPen(QColor("#1b1206"), r / 4, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
    p.drawLine(at + QPointF(0, -r * 0.5), at + QPointF(0, r * 0.1))
    p.drawPoint(at + QPointF(0, r * 0.5))


class LegendKey(QWidget):
    """One entry of the legend: a sample (a tile's colour, or a line as the map draws it) and what it means."""
    SAMPLE = 24

    def __init__(self, kind, colour, text):
        super().__init__()
        self._kind, self._colour, self._text = kind, colour, text
        self.setAccessibleName(text)

    def text(self):
        return self._text

    def sizeHint(self):
        fm = self.fontMetrics()
        return QSize(self.SAMPLE + 6 + fm.horizontalAdvance(self._text) + 2, fm.height() + 2)

    minimumSizeHint = sizeHint

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        mid = self.height() / 2
        if self._kind == "swatch":
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(self._colour))
            p.drawRoundedRect(QRectF(self.SAMPLE - 14, mid - 6, 12, 12), 3, 3)
        elif self._kind == "flag":
            _draw_flag(p, QPointF(self.SAMPLE - 9, mid), 6.5, self._colour)
        else:
            style = {"dash": Qt.PenStyle.DashLine, "dot": Qt.PenStyle.DotLine, "dashdot": Qt.PenStyle.DashDotLine, "dashdotdot": Qt.PenStyle.DashDotDotLine}.get(self._kind, Qt.PenStyle.SolidLine)
            p.setPen(QPen(QColor(self._colour), 4 if self._kind == "thick" else 2, style))
            p.drawLine(QPointF(0, mid), QPointF(self.SAMPLE, mid))
        p.setPen(QColor(_t().get("muted", "#8d9ea8")))
        p.drawText(self.rect().adjusted(self.SAMPLE + 6, 0, 0, 0), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, self._text)


# =============================================================================== the map
class MapView(QGraphicsView):
    def __init__(self, layer):
        super().__init__()
        self.layer = layer
        self.setScene(QGraphicsScene(self))
        self.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)        # grab the canvas and move it (draw gives it the room to move in)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setTransformationAnchor(QGraphicsView.ViewportAnchor.AnchorUnderMouse)
        self.on_select = self.on_open = self.on_menu = self.on_moved = self.on_link = self.on_note = self.on_note_menu = self.on_map_menu = None
        self.boxes, self.lines, self.subnets, self.notes = {}, [], {}, []
        self.health = {}                                               # {device: its latest result}, of those in a folded tile too
        self.columns, self.tiers = {}, True                            # the tiles in columns, each with its upright line's x; right-angled lines
        self.placed = {}                                               # where draw put each tile: one that is elsewhere was dragged
        self.whole = True                                              # the map is shown whole, until the person zooms or moves it
        self.legend = QFrame(self)
        self.legend.setProperty("card", True)
        from ui.widgets import FlowLayout
        self.legend_lay = FlowLayout(12, 4)                        # one row when the map is wide enough, two or three when it is not
        self.legend_lay.setContentsMargins(10, 6, 10, 6)
        self.legend.setLayout(self.legend_lay)
        self.zoom_box = QFrame(self)
        zl = QVBoxLayout(self.zoom_box)
        zl.setContentsMargins(0, 0, 0, 0)
        zl.setSpacing(4)
        self.zoom_in, self.zoom_out, self.fit_btn = QPushButton(), QPushButton(), QPushButton()
        for b, tip in ((self.zoom_in, "Zoom in"), (self.zoom_out, "Zoom out"), (self.fit_btn, "Fit the whole map")):
            b.setFixedSize(32, 32)
            b.setToolTip(tip)
            b.setStyleSheet("padding: 0px;")                       # a button this small has no room for the usual padding
            b.setIconSize(QSize(16, 16))
            zl.addWidget(b)
        self.zoom_in.clicked.connect(lambda: self.zoom(1.2))
        self.zoom_out.clicked.connect(lambda: self.zoom(1 / 1.2))
        self.fit_btn.clicked.connect(self.fit)
        self.card = DetailCard(self)
        self.card.hide()
        self.restyle()

    def restyle(self):
        """The zoom buttons' icons in the theme's colours (drawn, not typed: a glyph was cut off by the button's padding)."""
        t = _t()
        for b, name in ((self.zoom_in, "plus"), (self.zoom_out, "minus"), (self.fit_btn, "fit")):
            b.setIcon(icons.icon(name, t.get("icon", t.get("muted", "#888888")), t.get("text", "#000000")))

    def drawBackground(self, p, rect):
        t = _t()
        p.fillRect(rect, QColor(t.get("bg", "#0f171b")))
        p.setPen(QPen(QColor(t.get("border", "#1b262c")), 1.2))
        step = 22
        if rect.width() * rect.height() / step ** 2 > 20000:           # zoomed far out the dots would be a grey haze, and slow
            return
        x0, y0 = int(rect.left()) - int(rect.left()) % step, int(rect.top()) - int(rect.top()) % step
        pts = [QPointF(x, y) for x in range(x0, int(rect.right()) + step, step) for y in range(y0, int(rect.bottom()) + step, step)]
        if len(pts) < 20000:
            p.drawPoints(pts)

    def sizeHint(self):
        """A fair size for a map. Qt's own is that of the scene, up to most of the screen: the tool then scrolled in any window that was not as high."""
        return QSize(480, 300)

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self._place()
        if self.whole:
            self.fit()

    def _place(self):
        lay = self.legend_lay
        m = lay.contentsMargins()
        items = [lay.itemAt(i) for i in range(lay.count())]
        one_row = sum(it.sizeHint().width() for it in items) + 12 * max(0, len(items) - 1) + m.left() + m.right()
        edge = 4                                                     # the frame's own border, which the entries do not get
        width = max(60, min(one_row + edge, self.width() - 24))      # never wider than the map: the entries wrap instead
        self.legend.resize(width, lay.heightForWidth(width - edge) + edge)
        self.legend.move(12, self.height() - self.legend.height() - 12)
        self.zoom_box.adjustSize()
        self.zoom_box.move(12, 12)                                  # top left: the legend has the bottom, the card the top right
        self.card.move(self.width() - self.card.width() - 12, 12)

    def zoom(self, factor):
        self.whole = False
        self.scale(factor, factor)

    def wheelEvent(self, e):
        self.zoom(1.15 if e.angleDelta().y() > 0 else 1 / 1.15)

    def mouseReleaseEvent(self, e):
        super().mouseReleaseEvent(e)
        if self.on_moved and (self.dragged() or any(n.moved() for n in self.notes)):
            self.on_moved()

    def mousePressEvent(self, e):
        self._grabbed = self.viewportTransform()
        if e.button() == Qt.MouseButton.LeftButton and self.itemAt(e.pos()) is None and self.on_select:
            self.on_select(None)
        super().mousePressEvent(e)

    def mouseMoveEvent(self, e):
        super().mouseMoveEvent(e)
        if e.buttons() and self.viewportTransform() != getattr(self, "_grabbed", None):
            self.whole = False                                         # the canvas was dragged

    def contextMenuEvent(self, e):
        it = self.itemAt(e.pos())
        while it is not None and not isinstance(it, (NodeItem, NoteItem)):
            it = it.parentItem()
        if isinstance(it, NoteItem) and self.on_note_menu:
            self.on_note_menu(it.note, e.globalPos())
        elif it is not None and self.on_menu:
            self.on_menu(it.name, e.globalPos())
        elif self.itemAt(e.pos()) is None and self.on_map_menu:
            self.on_map_menu(self.mapToScene(e.pos()), e.globalPos())
        else:
            super().contextMenuEvent(e)

    def set_legend(self, entries):
        """[(kind, colour, text)]: kind 'swatch', 'flag' or 'line' / 'dash' / 'dot' / 'dashdot' / 'thick'. Shown on an empty map too."""
        self.restyle()
        while self.legend_lay.count():
            w = self.legend_lay.takeAt(0).widget()
            if w:
                w.hide()
                w.deleteLater()
        for kind, colour, text in entries:
            key = LegendKey(kind, colour, text)
            self.legend_lay.addWidget(key)
            key.show()                                             # Qt would show it later, and until then the layout gives it no room
        self._place()

    def texts(self, nodes, opts):
        """{node: (caption, second line)} as the tiles show them."""
        out, devs = {}, {d["key"]: d for d in db.list_devices()}
        for name, info in nodes.items():
            if info.get("net"):
                sub = (f"VLAN {info['vlan']}" if info["vlan"] and info["title"] != f"VLAN {info['vlan']}" else "", info["subnet"] if info["title"] != info["subnet"] else "")
                out[name] = (info["title"], ", ".join(x for x in sub if x))
                continue
            caption, mac = topology.caption(name, info, opts.get("drop_domain", True)) if not info.get("group") or info.get("many") else (name.split(" » ", 1)[1], "")
            dev = devs.get(name)
            sub = (dev.get("platform") or dev.get("details") or "") if opts.get("show_platform") and dev else ""
            if not sub and opts.get("show_ip", True):
                sub = (dev.get("host") if dev else info.get("addr") or ("" if info.get("sub") else mac)) or ""
            if info.get("sub"):                                    # a virtual machine's VLAN, and whether it is off; a folded tile's devices
                sub = ", ".join(x for x in (sub, info["sub"]) if x)
            note = " ".join((opts.get("notes") or {}).get(name, "").split())
            if note:
                sub = " · ".join(x for x in (sub, note if len(note) <= 32 else note[:31].rstrip() + "…") if x)
            out[name] = (caption, sub if sub != caption else "")
        return out

    def route(self):
        """Run every line between the tiles where they are now."""
        pos = self.current_positions()
        links, texts = [e.link for e in self.lines], [e.texts() for e in self.lines]
        if self.tiers:
            columns = {n: x for n, x in self.columns.items() if pos.get(n) == self.placed.get(n)}
            runs = topodraw.elbows(links, pos, texts, columns)
        else:
            runs = topodraw.straight(links, pos, texts, {n: it._w for n, it in self.boxes.items()})
        for e, r in zip(self.lines, runs):
            if e.run != r:                                             # a drag moves a few of them
                e.run = r
                e.set_route(r["points"], r["labels"])

    def draw(self, nodes, links, positions, roles, status, opts, columns=None, notes=()):
        sc = self.scene()
        sc.clear()
        same = self.placed == {n: tuple(positions.get(n, (0, 0))) for n in nodes}      # the same tiles in the same places: the person's zoom stays
        bars = [(b, b.value()) for b in (self.horizontalScrollBar(), self.verticalScrollBar())]
        self.boxes, self.lines, self.health = {}, [], status
        self.tiers, self.columns = opts.get("layout", "tiers") == "tiers", dict(columns or {})
        devs = {d["key"]: d for d in db.list_devices()} if any(info.get("fold") for info in nodes.values()) else {}
        self.notes = [NoteItem(n, self) for n in notes]
        for it in self.notes:
            sc.addItem(it)
        texts, self.subnets = self.texts(nodes, opts), {n: info["subnet"] for n, info in nodes.items() if info.get("net")}
        for name, info in nodes.items():
            x, y = positions.get(name, (0, 0))
            caption, sub = texts[name]
            n = NodeItem(name, roles.get(name, "unknown"), status.get(name, "") if info.get("inventory") or info.get("fold") else "", info.get("inventory", False),
                         caption, sub, info.get("count") if info.get("group") else None)
            n.setPos(x, y)
            n.setToolTip(f"{topology.label_of(name, nodes)}\n{topology.ROLE_NAMES[info['role']]}\nClick to see what is in it" if info.get("net") else
                         f"{topology.label_of(name, nodes)}\n{info['fold'].partition(': ')[0]} of {info['sub']}\nClick for details, double-click to unfold" if info.get("fold") else
                         f"{caption}\n{topology.ROLE_NAMES.get(roles.get(name, 'unknown'))}\nClick for details, double-click to unfold" if info.get("set") and info["set"] not in (opts.get("opened") or ()) else
                         f"{db.label(name)}\n{topology.ROLE_NAMES.get(roles.get(name, 'unknown'))}" + (f"\n{info['addr']}" if info.get("addr") else "")
                         + ("" if info.get("inventory") else "\nnot in the inventory") + "\nClick for details, double-click to open, right-click for actions")
            if (opts.get("notes") or {}).get(name):
                n.setToolTip(f"{n.toolTip()}\nNote: {opts['notes'][name]}")
            n.tip = n.toolTip()
            if info.get("fold"):
                n.words, n.members = " ".join(f"{db.label(m)} {devs[m]['host'] if m in devs else ''}" for m in info["inside"]), info["members"]
            else:
                n.words = opts["notes"].get(name, "") if opts.get("notes") else ""
            if info.get("by_mac") or info.get("guest") or info.get("guests"):
                n.words += " " + (" ".join(f"{x['name']} {x['addr']} {x['mac']} {x['maker']} {db.label(x['is'])}" for x in info.get("seen") or ()) or " ".join(sorted(info["names"])))
            sc.addItem(n)
            self.boxes[name] = n
        for l in links:
            if l["a"] in self.boxes and l["b"] in self.boxes:
                e = EdgeItem(self.boxes[l["a"]], self.boxes[l["b"]], l, self.layer, opts.get("short_ports", True), link_tip(l, self.layer, nodes))
                e.vlan, e.colours = opts.get("vlan"), opts.get("colours") or {}
                sc.addItem(e)
                sc.addItem(e.marks)
                self.lines.append(e)
        self.placed = self.current_positions()
        self.route()
        rect = sc.itemsBoundingRect().adjusted(-60, -60, 60, 60)
        sc.setSceneRect(rect)                                      # the map itself: what Fit shows and Save as... draws
        room = max(rect.width(), rect.height()) * 2 + 2000         # the view's own, wider rectangle: a map that all fits in the window has
        self.setSceneRect(rect.adjusted(-room, -room, room, room))  # nowhere to scroll, so a drag would not move it
        if same and not self.whole:
            for bar, value in bars:                                # the very pixel: centerOn rounds, and the map crept with every redraw
                bar.setValue(value)
        else:
            self.fit()

    def fit(self):
        self.whole = True
        self.resetTransform()
        if self.scene().items():
            self.fitInView(self.scene().sceneRect(), Qt.AspectRatioMode.KeepAspectRatio)

    def health_of(self, name):
        return self.health.get(name, "")

    def current_positions(self):
        return {name: (it.pos().x(), it.pos().y()) for name, it in self.boxes.items()}

    def dragged(self):
        """{name: (x, y)} of the tiles that are no longer where draw put them."""
        return {n: p for n, p in self.current_positions().items() if p != self.placed.get(n)}

    def show_live(self, readings, thresholds):
        """What the devices say now over the drawn map; readings None: Live is off."""
        for e in self.lines:
            e.live, e.limits = None if readings is None else readings.link(e.link) or False, thresholds
            e.setToolTip("\n".join(x for x in (e.tip, "" if not e.live else "down now" if e.live["down"] else toprates.traffic(e.live)) if x))
            e.update()
        for n, it in self.boxes.items():
            down = readings is not None and (readings.down(n) or any(map(readings.down, it.members)))
            it.status = "FAIL" if down else it.health
            it.setToolTip(it.tip + ("" if not down else "\na device in it does not answer now" if it.members else "\ndoes not answer now"))
            it.update()

    def light_path(self, keep, links=None):
        """A path: its tiles and lines stay bright, the rest fade. links: only these (else every line between two of its tiles)."""
        for name, it in self.boxes.items():
            it.setOpacity(1.0 if name in keep else 0.16)
        for e in self.lines:
            for it in (e, e.marks):
                it.setOpacity(1.0 if (any(e.link is l for l in links) if links is not None else e.a.name in keep and e.b.name in keep) else 0.12)

    def highlight(self, words, among=None):
        """Search: the boxes whose caption or address has every word stay bright, with their neighbours; the rest fade. among: only these can."""
        if not words:
            keep = set(self.boxes)
        else:                                                          # a whole address also finds the network it is in
            keep = {name for name, it in self.boxes.items() if all(w in f"{it.caption} {it.sub} {db.label(name)} {it.words}".lower() for w in words)
                    or len(words) == 1 and l3map.holds(self.subnets.get(name, ""), words[0])}
            keep |= {n for e in self.lines if e.a.name in keep or e.b.name in keep for n in (e.a.name, e.b.name)}      # their neighbours, not the neighbours' own
        keep = keep if among is None else keep & among
        for name, it in self.boxes.items():
            it.setOpacity(1.0 if name in keep else 0.16)
        for e in self.lines:
            for it in (e, e.marks):
                it.setOpacity(1.0 if e.a.name in keep and e.b.name in keep else 0.12 if words else 0.5)


def short_name(name, drop_domain):
    return topology.short_name(name, drop_domain)


def port_text(l, side):
    """A link's port at one end for the table: 'Po1 (Gi1/0/1, Gi1/0/2)' over a Port-Channel, else the port."""
    port = l.get(f"{side}_port", "") or ""
    if l.get("channel") and l.get(f"{side}_channel"):
        members = ", ".join((m[0] if side == "a" else m[1]) for m in l.get("members", []) if (m[0] if side == "a" else m[1]))
        return f"{port} ({members})" if members else port
    return port


def vlan_facts(l, a, b, names=None, long=False):
    """[(what, in words)] of a link's VLANs: each end's port, once when both say the same, and what does not match."""
    said = [(n, vlans.words(l.get(f"{s}_vlans"), names, long)) for s, n in (("a", a), ("b", b))]
    said = [x for x in said if x[1]]
    if len(said) == 2 and said[0][1] == said[1][1]:
        said = [("Both ends", said[0][1])]
    return [("VLANs", "\n".join(f"{n}: {x}" for n, x in said)), ("Doesn't match", "\n".join(l.get("mismatch") or ()))]


def end_name(l, s, nodes=None):
    """A link's end in words: the device, also where it is in a folded tile."""
    return db.label(l[f"{s}_in"]) if l.get(f"{s}_in") else topology.label_of(l[s], nodes or {})


def vpn_ends(told):
    """What each end of a VPN says of it, its names or its tunnel addresses: ['Branch on hq', ...]"""
    return [f"{x} on {db.label(d)}" for d, those in told.items() for x in those]


def vpn_facts(v):
    return [("Tunnel IPs", "\n".join(vpn_ends(v["tunnel"])) or "not told by these devices"), ("VPN name", "\n".join(vpn_ends(v["names"])))]


def vpn_far(l, v):
    """The device at the other end of a VPN, from a line to the internet that it goes over."""
    return db.label(v["b"] if v["a"] == (l.get("a_in") or l["a"]) else v["a"])


def link_tip(l, layer, nodes=None):
    a, b = (end_name(l, end, nodes) for end in "ab")
    if l.get("folded"):
        return "\n".join([f"{a}  <->  {b}", f"{l['count']} links (click the line to see them)"] + ["a port is down" if layer == "l2" else "an adjacency is down"] * bool(l["down"]))
    if l.get("vpn"):
        lines = [f"{a}  <->  {b}", *(f"VPN: {x}" for x in vpn_ends(l["names"]))]
    elif l.get("vpns"):
        lines = [f"{a} {l['label']}  <->  {b}", l["interface"], *(f"VPN to {vpn_far(l, v)}" + (", new since the discovery before" if v["change"] == "new" else "") for v in l["vpns"])]
    elif l.get("net"):
        lines = [f"{a} {l['label']}  <->  {b} {l['far']}", l["interface"]]
    elif layer == "l3":
        lines = [f"{a}  <->  {b}", l.get("protocol", "") + (f", AS {l['as']}" if l.get("as") else ""), l.get("state", "")]
    else:
        lines = [f"{a} {l.get('a_port', '')}  <->  {b} {l.get('b_port', '')}", "seen by MAC address" if l.get("mac") else "runs on this host" if l.get("guest") == "vm" else "added by hand" if l.get("own") else ", ".join(sorted(l.get("protocols") or [])), l.get("speed", ""),
                 "wireless" if l.get("wireless") else ""]
    if l.get("channel"):
        lines.append(f"Port-Channel: {l.get('count', 1)} member{'s' if l.get('count', 1) != 1 else ''} (click the line to see them)")
    elif l.get("count", 1) > 1:
        lines.append(f"{l['count']} links merged")
    if l.get("kept"):
        lines.append(f"not checked since {l['kept'][:16]}")
    elif not l.get("both") and not l.get("group_link") and not l.get("mac") and not l.get("guest") and not l.get("own") and l.get("change") != "gone":
        lines.append("the other end is a device Toner can't ask" if l.get("unasked") else "seen from one end only")
    if l.get("down"):
        lines.append("a port is down" if layer == "l2" else "the adjacency is down")
    if layer == "l2":
        lines += [x if k == "VLANs" else f"doesn't match: {x}" for k, text in vlan_facts(l, a, b) if text for x in text.split("\n")[:8]]
    if (l.get("hand") or {}).get("text"):
        lines.append(l["hand"]["text"])
    if l.get("change") == "new":
        lines.append("new since the discovery before")
    elif l.get("change") == "gone":
        lines.append("gone since the discovery before")
    return "\n".join(x for x in lines if x)


# =============================================================================== the detail card
class DetailCard(QFrame):
    """The card beside the map for a clicked device or link: its facts, links and actions."""
    def __init__(self, parent):
        super().__init__(parent)
        self.setProperty("card", True)
        self.setFixedWidth(340)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 10, 12, 12)
        lay.setSpacing(8)
        head = QHBoxLayout()
        self.title = QLabel("")
        f = self.title.font()
        f.setPointSizeF(f.pointSizeF() + 2)
        f.setBold(True)
        self.title.setFont(f)
        self.title.setWordWrap(True)
        self.close_btn = QPushButton("×")
        self.close_btn.setFixedSize(24, 24)
        self.close_btn.setFlat(True)
        self.close_btn.setStyleSheet("padding: 0px;")
        head.addWidget(self.title, 1)
        head.addWidget(self.close_btn, 0, Qt.AlignmentFlag.AlignTop)
        lay.addLayout(head)
        self.role = _muted("")
        lay.addWidget(self.role)
        self.grid = QGridLayout()
        self.grid.setHorizontalSpacing(12)
        self.grid.setVerticalSpacing(4)
        self.grid.setColumnStretch(1, 1)                 # the names are as wide as their words; what they say has the rest
        lay.addLayout(self.grid)
        self.links_head = _heading("Links")
        lay.addWidget(self.links_head)
        self.links = QLabel("")
        self.links.setWordWrap(True)
        self.links.setTextFormat(Qt.TextFormat.RichText)
        lay.addWidget(self.links)
        self.acts = FlowLayout(6, 6)                      # the buttons keep their words and wrap onto a second line
        lay.addLayout(self.acts)
        self.close_btn.clicked.connect(self.hide)
        self._buttons = []

    def _facts(self, facts):
        while self.grid.count():
            w = self.grid.takeAt(0).widget()
            if w:
                w.hide()                                 # gone now, not when Qt gets round to deleting it: it would show through the new ones
                w.deleteLater()
        for i, (k, v) in enumerate(facts):
            kl, vl = _muted(k), QLabel(str(v))
            vl.setWordWrap(True)
            self.grid.addWidget(kl, i, 0, Qt.AlignmentFlag.AlignTop)
            self.grid.addWidget(vl, i, 1)
            kl.show(); vl.show()                         # on a card already open Qt shows a new row later, and _fit would not count it

    def show_link(self, title, sub, facts, actions=()):
        """A link that was clicked: a Port-Channel and its members, or a cable and its ports."""
        self.title.setText(title)
        self.role.setText(sub)
        self._facts(facts)
        self.links_head.hide()
        self.links.hide()
        self._put_buttons(actions)
        self._fit()
        self.show()
        self.raise_()

    def _put_buttons(self, actions):
        for b in self._buttons:
            self.acts.removeWidget(b)
            b.hide()
            b.deleteLater()
        self._buttons = []
        for label, fn in actions:
            b = QPushButton(label)
            b.clicked.connect(fn)
            self.acts.addWidget(b)
            b.show()
            self._buttons.append(b)

    def _fit(self):
        """As tall as its contents need at the card's own width. adjustSize asks the height for the width the contents would like
        (wider than the card), which is too short: the rows were squeezed over each other."""
        self.layout().activate()
        self.setFixedHeight(self.layout().totalHeightForWidth(self.width()))

    def show_node(self, name, info, role, facts, links, actions, nodes=None):
        self.title.setText(topology.caption(name, info, False)[0] if not info.get("group") or info.get("many") else name.split(" » ", 1)[1])
        self.role.setText(f"{'Virtual machines' if info['guests'] == 'vm' else 'Wi-Fi clients'} on {topology.label_of(links[0]['a'], nodes or {}) if links else ''}" if info.get("guests") else
                          "Seen by MAC address, often behind a switch that announces nothing" if info.get("many") else
                          f"{info['fold'].partition(': ')[0]}, folded into one tile" if info.get("fold") else
                          topology.ROLE_NAMES.get(role, "Device") + ("" if info.get("inventory") or info.get("net") else ", not in the inventory"))
        self._facts(facts)
        self.links_head.show()
        self.links.show()
        self.links_head.setText(f"{len(links)} LINK{'S' if len(links) != 1 else ''}")
        t = _t()
        rows = []
        for l in links:
            dot = DOWN if l.get("down") or l.get("change") == "gone" else ("#2fb37a" if l.get("both") else t.get("muted", "#888"))
            other = topology.label_of(l["b"] if l["a"] == name else l["a"], nodes or {})
            in_, out_ = ("a", "b") if l["a"] == name else ("b", "a")
            mine, theirs = l.get(f"{in_}_port"), l.get(f"{out_}_port")
            if l.get(f"{in_}_in"):
                mine = f"{db.label(l[in_ + '_in'])} {mine or ''}".strip()
            if l.get(f"{out_}_in"):
                theirs = f"{db.label(l[out_ + '_in'])} {theirs or ''}".strip()
            if l.get("folded"):
                mine = f"{l['count']} links"
            what = f"{l.get('protocol', '')} {l.get('state', '')}".strip() if "protocol" in l and "protocols" not in l else f"<code>{mine or ''}</code> → {other} <code>{theirs or ''}</code>"
            if "protocol" in l and ("protocols" not in l or l["protocol"] or l.get("net")):
                said = l["label"] or l["far"] if l.get("net") else l.get("state", "")
                said = ", ".join([said, *(f"VPN to {vpn_far(l, v)}" for v in l.get("vpns", ()))])
                what = f"{l.get('protocol')} → {other} <span style='color:{t.get('muted', '#888')}'>{said}</span>"
            rows.append(f"<span style='color:{dot}'>●</span> {what}")
        self.links.setText("<br>".join(rows) or "<i>none</i>")
        self._put_buttons(actions)
        self._fit()
        self.show()
        self.raise_()


# =============================================================================== the tab
class TopologyWorker(Thread):
    done = Signal(list, list, dict)
    step = Signal(str)

    def __init__(self, devices, tables):
        super().__init__()
        self.devices, self.tables, self.org = devices, tables, db.home()

    def run(self):
        with db.within(self.org):                                      # whichever organization is picked meanwhile
            rows, l3, errors = topology.collect(self.devices, on_done=self.step.emit, tables=self.tables)
        self.done.emit(rows, l3, errors)


class LiveWorker(Thread):
    """One round of Live: the ports of the devices that are due."""
    done = Signal(object, dict)

    def __init__(self, readings, devices):
        super().__init__()
        self.readings, self.devices = readings, devices

    def run(self):
        self.done.emit(self.readings, self.readings.ask(self.devices))


ROUTE_COLS = ["Router", "Destination", "Network", "Next hop", "Interface", "Source", "Distance", "Metric", "Table", "Change"]
LINK_COLS = ["Layer", "Seen from", "Device A", "Port A", "Device B", "IP address", "Port B", "Protocol", "Link", "Change", "VLANs A", "VLANs B", "VLAN mismatch", "Note"]      # the address is Device B's


class TopologyTab(QWidget):
    open_device = Signal(str)                # a tile's device key: open its details
    open_ssh = Signal(str)                   # ... an SSH session to it
    run_checks = Signal(list)                # ... run its checks
    ping = Signal(str)                       # ... ping it
    add_device = Signal(dict)                # a neighbour not in the inventory: {'name', 'host', 'vendor'} for Add device
    inventory_action = Signal(str, str)      # (action, device key): 'edit', 'scan', 'tags', 'delete', as the inventory's right-click does them

    def __init__(self):
        super().__init__()
        self.worker, self.with_macs, self.again = None, False, False
        self.asked, self.errors, self._organic_of, self.route_rows = [], {}, {}, []
        self.rows, self.l3rows, self.at, self.prev_rows, self.prev_l3 = [], [], "", [], []
        self.nodes, self.links, self.nodes3, self.links3, self.roles = {}, [], {}, [], {}
        self.by_arp = []                                               # (router, interface, device) of those that no switch port explains
        self.guests = []                                               # the hosts and access points with what hangs on them (core/guests.py)
        self.by_mac = ({}, [])                                         # the tiles and links that core/macs.py adds to the Layer 2 map
        self.hand = {"links": [], "notes": []}                         # what the person added (core/byhand.py)
        self.wrong_addresses, self.addresses_read = [], 0              # what core/addresses.py said of the last discovery
        self.drawn = {"l2": ({}, []), "l3": ({}, [])}
        self.whole = dict(self.drawn)                                  # the same before folders and locations are folded: the Links table and the counts
        self.turned, self.opened = set(), {}                           # the groups that are not as Endpoints says; those drawn one by one: {group: (what its tile is called, its members)}
        self.selected = {"l2": None, "l3": None}
        self.vlan_ports, self.vlan_names, self.vlan_colours, self.vlan_wrong = vlans.Ports([]), {}, {}, []      # what the discovery read of VLANs
        self.on_path = None                                            # the layer whose map has a path lit up
        self.readings = self.live_worker = self.card_link = None       # Live: what was read (None while it is off), its thread, and the (link, layer) on the card
        self.live_timer = QTimer(self)
        self.live_timer.setSingleShot(True)
        self.live_timer.timeout.connect(self._ask_live)
        self.path_from = None                                          # (a tile, its layer) while the other end of a path is asked for
        self.since = None                                              # the time of the discovery this one is compared with; None: the one before
        # ---- the rail
        rail = QWidget()
        rail.setFixedWidth(306)
        rl = QVBoxLayout(rail)
        rl.setContentsMargins(0, 0, 12, 12)
        rl.setSpacing(8)
        self.go = QPushButton("Discover neighbours")
        self.go.setProperty("primary", True)
        self.go.setToolTip("Asks the devices the filter shows that can report neighbours: SNMP, an SSH login, or a firewall's API; and Proxmox and vCenter for the VLANs that their guests use")
        self.status = _muted("")
        rl.addWidget(self.go)
        rl.addWidget(self.status)
        self.auto = QComboBox()
        self.auto.setAccessibleName("Discover automatically")
        for key, label in periods.LABELS.items():
            self.auto.addItem(label, key)
        self.auto.setToolTip("Discovers this organization's network on its own, while Toner or its service runs")
        self.auto_alert = QCheckBox("Alert when a link is gone")
        self.auto_alert.setToolTip("After an automatic discovery: links between your devices, routing neighbours and networks that were there before. Goes to the channels in Settings > Notifications")
        row = QHBoxLayout()
        row.addWidget(QLabel("Automatically"))
        row.addStretch(1)
        row.addWidget(self.auto)
        rl.addLayout(row)
        rl.addWidget(self.auto_alert)
        rl.addSpacing(6)
        rl.addWidget(_heading("Filters"))
        self.funnel = FilterButton(lambda: device_sections(topology.devices()))
        self.protocol = Segment((("both", "Both"), ("CDP", "CDP"), ("LLDP", "LLDP")))
        self.seen = Segment((("all", "All"), ("both", "Both ends"), ("one", "One end")))
        for label, w in (("Discovery", self.funnel), ("Protocol", self.protocol), ("Seen from", self.seen)):
            row = QHBoxLayout()
            row.addWidget(QLabel(label))
            row.addStretch(1)
            row.addWidget(w)
            rl.addLayout(row)
        rl.addSpacing(6)
        rl.addWidget(_heading("Diagram"))
        self.endpoints = Segment((("group", "Group"), ("each", "Each"), ("hide", "Hide")))
        self.layout_mode = Segment((("tiers", "Tiers"), ("organic", "Organic")))
        for label, w in (("Endpoints", self.endpoints), ("Layout", self.layout_mode)):
            row = QHBoxLayout()
            row.addWidget(QLabel(label))
            row.addStretch(1)
            row.addWidget(w)
            rl.addLayout(row)
        self.vlan_pick = QComboBox()
        self.vlan_pick.setAccessibleName("VLANs")
        self.vlan_pick.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)      # a VLAN's name may be long
        self.vlan_pick.setMinimumContentsLength(17)
        row = QHBoxLayout()
        row.addWidget(QLabel("VLANs"))
        row.addStretch(1)
        row.addWidget(self.vlan_pick)
        rl.addLayout(row)
        self.fold_btn, self.hand_btn = QPushButton("None"), QPushButton("Add")
        self.fold_btn.setToolTip("Draws all devices of a folder or a location as one tile, which keeps their links to the rest")
        self.hand_btn.setToolTip("Links that no device tells of, and notes. Discoveries leave them alone")
        self.fold_menu, menu = QMenu(self.fold_btn), QMenu(self.hand_btn)
        self.fold_menu.aboutToShow.connect(self._list_folds)
        self.fold_btn.setMenu(self.fold_menu)
        menu.addAction("Link...", lambda: self.edit_link())
        menu.addAction("Note...", lambda: self.edit_note())
        self.hand_btn.setMenu(menu)
        for label, w in (("Folded", self.fold_btn), ("By hand", self.hand_btn)):
            row = QHBoxLayout()
            row.addWidget(QLabel(label))
            row.addStretch(1)
            w.setAccessibleName(label)
            row.addWidget(w)
            rl.addLayout(row)
        self.show_ip = QCheckBox("Show management IP")
        self.show_platform = QCheckBox("Show platform / model")
        self.merge = QCheckBox("Bundle Port-Channels")
        self.short_ports = QCheckBox("Short port names")
        self.drop_domain = QCheckBox("Drop domain from names")
        self.show_nets = QCheckBox("Networks on the Layer 3 map")
        self.show_macs = QCheckBox("Devices by MAC address")
        self.show_macs.setToolTip("Devices that announce nothing over CDP or LLDP, on the port where a switch sees their MAC address. A discovery then reads the switches' MAC address tables and the routers' ARP tables too; ticking this starts one if they have not been read yet")
        for box, on, tip in ((self.show_ip, True, ""), (self.show_platform, False, ""),
                             (self.merge, True, "One thicker line per Port-Channel, where a device reported one; click the line to see its member ports"),
                             (self.short_ports, True, "GigabitEthernet1/0/1 becomes Gi1/0/1"), (self.drop_domain, True, "sw1.corp.local becomes sw1"),
                             (self.show_nets, True, "Each network a router is in, the internet, VPNs and what is behind other routers; without them the map has the routing neighbours only")):
            box.setChecked(on)
            if tip:
                box.setToolTip(tip)
            rl.addWidget(box)
        rl.addWidget(self.show_macs)
        self.show_vms, self.show_wifi = QCheckBox("Virtual machines"), QCheckBox("Wi-Fi clients")
        self.show_vms.setToolTip("The virtual machines and containers of each Proxmox node and vCenter host, each with its VLAN")
        self.show_wifi.setToolTip("The devices on Wi-Fi under their access point, by Wi-Fi name: from UniFi, Meraki, Mist, FortiGate, MikroTik, and Cisco, Aruba and Ruckus controllers")
        for box in (self.show_vms, self.show_wifi):
            rl.addWidget(box)
        rl.addSpacing(6)
        rl.addWidget(_heading("Checks"))
        tiles = QHBoxLayout()
        self.stat_devices, self.stat_links, self.stat_oneway = self._tile("devices"), self._tile("links"), self._tile("one-way")
        for t in (self.stat_devices, self.stat_links, self.stat_oneway):
            tiles.addWidget(t[0])
        rl.addLayout(tiles)
        self.compare = QComboBox()
        self.compare.setAccessibleName("Compare with")
        self.compare.setToolTip("What is marked new or gone is against this discovery. Toner keeps the last 20 that found something else")
        row = QHBoxLayout()
        row.addWidget(QLabel("Compare with"))
        row.addStretch(1)
        row.addWidget(self.compare)
        rl.addLayout(row)
        self.changes_line = _muted("")
        rl.addWidget(self.changes_line)
        self.live_line = _muted("")
        self.live_line.hide()
        rl.addWidget(self.live_line)
        self.oneway_list = QListWidget()
        self.oneway_list.setMaximumHeight(120)
        self.oneway_list.setToolTip("Links one device reported and the other did not: the other's data was not loaded, CDP or LLDP is off on that port, or the cabling changed")
        rl.addWidget(self.oneway_list)
        self.vlan_line = _muted("")
        rl.addWidget(self.vlan_line)
        self.vlan_list = QListWidget()
        self.vlan_list.setMaximumHeight(150)
        self.vlan_list.setWordWrap(True)
        self.vlan_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.vlan_list.setToolTip("Links whose two ends don't agree: another native VLAN, a VLAN that one end lets through and the other does not, a trunk against an access port. Click one to see both ends")
        rl.addWidget(self.vlan_list)
        self.addr_line = _muted("")
        rl.addWidget(self.addr_line)
        self.addr_list = QListWidget()
        self.addr_list.setMaximumHeight(150)
        self.addr_list.setWordWrap(True)
        self.addr_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.addr_list.setToolTip("Two devices on one IP address, and addresses outside the network of the VLAN, interface or cable they are on. Click one to see it on the map")
        rl.addWidget(self.addr_list)
        for w in (self.vlan_line, self.vlan_list, self.addr_line, self.addr_list):      # nothing to say before a discovery
            w.hide()
        rl.addStretch(1)
        scroll = QScrollArea()
        scroll.setWidget(rail)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setFixedWidth(322)
        # ---- the stage
        views = QWidget()
        vl = QHBoxLayout(views)
        vl.setContentsMargins(0, 0, 0, 0)
        vl.setSpacing(0)
        self.tab_l2, self.tab_l3, self.tab_links, self.tab_routes = QPushButton("Layer 2"), QPushButton("Layer 3"), QPushButton("Links"), QPushButton("Routes")
        self.tab_group = QButtonGroup(self)
        for b in (self.tab_l2, self.tab_l3, self.tab_links, self.tab_routes):
            b.setCheckable(True)
            b.setProperty("segment", True)
            self.tab_group.addButton(b)
            vl.addWidget(b)
        self.tab_l2.setChecked(True)
        self.find = SearchBox("Find device", "Type part of a name or address: the matching boxes and their neighbours stay bright, the rest fade.", page=self)
        self.relayout_btn = QPushButton("Re-run layout")
        self.relayout_btn.setToolTip("Lays the boxes out afresh and forgets where you dragged them")
        self.live = QPushButton("Live")
        self.live.setCheckable(True)
        self.live.setToolTip("Reads each port's traffic, errors and state from the devices on the map every 30 seconds while the map is open, and colours the links by how full they are. "
                             "Devices read over SSH are asked every 5 minutes, a UniFi console with a user name every 2")
        self.save_btn = QPushButton("Save as...")
        self.save_btn.setToolTip("Save the map as a picture, or as a diagram draw.io or Visio can open and edit; or a copy without public addresses and domain names")
        menu = QMenu(self.save_btn)
        menu.addAction("PNG image", lambda: self.save_picture("png"))
        menu.addAction("SVG drawing", lambda: self.save_picture("svg"))
        menu.addAction("Draw.io diagram (.drawio)", lambda: self.save_picture("drawio"))
        menu.addAction("Visio drawing (.vsdx)", lambda: self.save_picture("vsdx"))
        menu.addSeparator()
        safe = menu.addMenu("Copy that is safe to share")
        safe.setToolTipsVisible(True)
        for label, kind in (("PNG image", "png"), ("SVG drawing", "svg"), ("Draw.io diagram (.drawio)", "drawio"), ("Visio drawing (.vsdx)", "vsdx"), ("Links table (.csv)", "csv")):
            safe.addAction(label, lambda kind=kind: self.save_shared(kind)).setToolTip("Without public IP addresses, domain names, e-mail addresses and public AS numbers")
        self.save_btn.setMenu(menu)
        self.l2, self.l3 = MapView("l2"), MapView("l3")
        for v in (self.l2, self.l3):
            v.on_select = lambda name, layer=v.layer: self.select(name, layer)
            v.on_open = self._open
            v.on_menu = lambda name, pos, layer=v.layer: self.node_menu(name, pos, layer)
            v.on_moved = lambda layer=v.layer: self._moved(layer)
            v.on_link = lambda link, layer=v.layer: self.select_link(link, layer)
            v.on_note = self.edit_note
            v.on_note_menu = lambda note, pos: self._menu([("Edit...", lambda: self.edit_note(note)), ("Remove", lambda: self.remove_by_hand(note["id"]))], pos)
            v.on_map_menu = lambda at, pos, layer=v.layer: self._menu([*([("Add a link...", lambda: self.edit_link())] if layer == "l2" else []), ("Add a note here...", lambda: self.edit_note(layer=layer, at=at))], pos)
        links_page = QWidget()
        ll = QVBoxLayout(links_page)
        ll.setContentsMargins(0, 0, 0, 0)
        self.links_filter = Segment((("all", "All"), ("oneway", "One-way"), ("both", "Both ends"), ("one", "One end"), ("vlans", "Mismatch")))
        self.links_filter.buttons["vlans"].setToolTip("Links whose two ends have VLANs that don't match")
        self.links_count = _muted("")
        self.csv_btn = QPushButton("Download CSV")
        self.links_count.setWordWrap(False)
        ll.addWidget(CommandBar().add(self.links_filter, self.links_count).add_right(self.csv_btn))
        from ui.tools2 import _table
        self.table = _table(LINK_COLS)
        ll.addWidget(self.table, 1)
        self.stack = QStackedWidget()
        self.stack.addWidget(self.l2)
        self.stack.addWidget(self.l3)
        self.stack.addWidget(links_page)
        routes_page = QWidget()
        rp = QVBoxLayout(routes_page)
        rp.setContentsMargins(0, 0, 0, 0)
        self.router = QComboBox()
        self.router.setAccessibleName("Router")
        self.router.setMinimumWidth(180)
        self.route_find = SearchBox("Address or text", "A whole address shows the route each router takes to it, and the way there; anything else shows the lines that have it.")
        self.route_find.setPlaceholderText("Address or text")
        self.routes_count = _muted("")
        self.routes_count.setWordWrap(False)
        self.routes_csv = QPushButton("Download CSV")
        rp.addWidget(CommandBar().add(self.router, self.route_find, self.routes_count).add_right(self.routes_csv))
        self.way = _muted("")
        self.way.hide()
        rp.addWidget(self.way)
        self.routes = _table(ROUTE_COLS)
        rp.addWidget(self.routes, 1)
        self.stack.addWidget(routes_page)
        stage = QVBoxLayout()
        stage.setContentsMargins(0, 0, 0, 0)
        stage.setSpacing(8)
        stage.addWidget(CommandBar().add(views).add_right(self.find, self.live, self.relayout_btn, self.save_btn))
        stage.addWidget(self.stack, 1)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        lay.addWidget(scroll)
        lay.addLayout(stage, 1)
        # ---- wiring
        self.go.clicked.connect(self.start)
        self.tab_l2.toggled.connect(lambda on: on and self.stack.setCurrentIndex(0))
        self.tab_l3.toggled.connect(lambda on: on and self.stack.setCurrentIndex(1))
        self.tab_links.toggled.connect(lambda on: on and self.stack.setCurrentIndex(2))
        self.tab_routes.toggled.connect(lambda on: on and (self.stack.setCurrentIndex(3), self._fill_routes()))
        self.router.currentIndexChanged.connect(lambda _i: self._fill_routes())
        self.route_find.textChanged.connect(lambda _t: self._fill_routes())
        self.routes_csv.clicked.connect(self.download_routes)
        self.relayout_btn.clicked.connect(self.relayout)
        self.live.toggled.connect(self._live)
        self.find.textChanged.connect(lambda _t: self._highlight())
        self.funnel.changed.connect(self.redraw)
        self.endpoints.changed.connect(lambda _k: self.turned.clear())      # the switch is for all of them
        for b in self.endpoints.buttons.values():                      # also a click on the choice that it is on
            b.clicked.connect(lambda *_: self.turned and (self.turned.clear(), self.redraw()))
        for seg in (self.protocol, self.seen, self.endpoints, self.layout_mode, self.links_filter):
            seg.changed.connect(lambda _k: self.redraw())
        for box in (self.show_ip, self.show_platform, self.merge, self.short_ports, self.drop_domain, self.show_nets):
            box.toggled.connect(lambda _on: self.redraw())
        self.show_macs.clicked.connect(self._macs_ticked)
        for box, key in ((self.show_vms, "topology_vms"), (self.show_wifi, "topology_wifi")):
            box.clicked.connect(lambda on, key=key: (db.set_setting(key, on), self.redraw()))
        self.csv_btn.clicked.connect(self.download_csv)
        self.oneway_list.itemClicked.connect(lambda it: (self.find.setText(it.data(Qt.ItemDataRole.UserRole) or ""), self.tab_l2.setChecked(True)))
        self.vlan_list.itemClicked.connect(self._show_mismatch)
        self.addr_list.itemClicked.connect(self._show_address)
        self.vlan_pick.currentIndexChanged.connect(lambda _i: self._vlan_picked())
        self.compare.activated.connect(lambda _i: self._compare_with(self.compare.currentData()))
        self.auto.activated.connect(lambda _i: self._schedule())
        self.auto_alert.clicked.connect(lambda _on: self._schedule())
        self.refresh()
        self._list_vlans()
        self._legends()                                   # the legend is there before the first discovery too
        self._load()

    def _tile(self, label):
        box = QFrame()
        box.setProperty("card", True)
        l = QVBoxLayout(box)
        l.setContentsMargins(8, 6, 8, 6)
        l.setSpacing(0)
        n = QLabel("0")
        f = n.font()
        f.setPointSizeF(f.pointSizeF() + 5)
        f.setBold(True)
        n.setFont(f)
        l.addWidget(n)
        l.addWidget(_muted(label))
        return box, n

    def refresh(self):
        """The schedule and Devices by MAC address as they are set; the funnel reads the inventory each time it opens."""
        self.auto.setCurrentIndex(max(0, self.auto.findData(db.get_setting("topology_schedule"))))
        self.auto_alert.setChecked(bool(db.get_setting("topology_alert")))
        self.show_macs.setChecked(bool(db.get_setting("topology_macs")))
        self.show_vms.setChecked(bool(db.get_setting("topology_vms")))
        self.show_wifi.setChecked(bool(db.get_setting("topology_wifi")))
        for w in (self.auto, self.auto_alert):
            viewonly.gate(w, perms.allowed("settings:Checks"))
        viewonly.gate(self.show_macs)                             # (ticking it may start a discovery)
        viewonly.gate(self.go, not self.running())
        viewonly.gate(self.hand_btn)
        self.auto_alert.setVisible(bool(self.auto.currentData()))

    def _schedule(self):
        """The schedule was changed. One that is turned on counts from the discovery on the screen."""
        if not perms.allowed("settings:Checks") or viewonly.looking():
            self.refresh()
            return
        kind = self.auto.currentData()
        if kind and not db.get_setting("topology_schedule"):
            db.set_setting("topology_schedule_last", self.at or "")
        db.set_setting("topology_schedule", kind)
        db.set_setting("topology_alert", self.auto_alert.isChecked())
        self.refresh()

    # ---------------------------------------------------------------- Live
    def _live(self, on):
        self.live_timer.stop()
        self.readings = toprates.Readings() if on else None
        if on:
            self.vlan_pick.setCurrentIndex(0)                          # one set of colours at a time
        self._show_live()
        if on:
            self._ask_live()

    def _ask_live(self):
        """Ask the devices that told of the map and are due, on a thread; not while the map is out of sight or a discovery asks them."""
        if self.readings is None:
            return
        if not self.isVisible() or self.running() or (self.live_worker and self.live_worker.isRunning()):
            self.live_timer.start(2000)
            return
        told = {r.get("from") or r["device"] for r in self.rows + self.l3rows}
        due = self.readings.due([d for d in topology.devices(hosts=False) if d["key"] in told])
        if not due:
            self.live_timer.start(toprates.EVERY * 1000)
            return
        self.live_worker = LiveWorker(self.readings, due)
        self.live_worker.done.connect(self._live_read)
        self.live_worker.start()

    def _live_read(self, readings, answers):
        if readings is not self.readings:                              # turned off, or another organization's, meanwhile
            return
        readings.take(answers)
        self._show_live()
        soon = any(again for _t2, again in readings.asked.values())    # counters give a rate at the second reading
        self.live_timer.start(1000 * (10 if soon else toprates.EVERY))

    def _show_live(self):
        r, limits = self.readings, db.get_thresholds()
        for v in (self.l2, self.l3):
            v.show_live(r, limits)
        self._legends()
        self.live_line.setVisible(r is not None)
        if r is not None:
            lines = [e for e in self.l2.lines if e.link.get("change") != "gone" and not e.link.get("group_link")]
            called = lambda n: topology.label_of(n, self.nodes)
            down = [called(n) for n in sorted({*self.l2.boxes, *self.l3.boxes}) if r.down(n)] + [f"{called(e.link['a'])} to {called(e.link['b'])}" for e in lines if e.live and e.live["down"]]
            some = lambda xs: "; ".join(xs[:5]) + (f"; and {len(xs) - 5} more" if len(xs) > 5 else "")
            self.live_line.setText("Live: reading the ports..." if r.at is None else ". ".join(x for x in (
                f"Live at {datetime.fromtimestamp(r.at):%H:%M:%S}: {sum(bool(e.live) for e in lines)} of {len(lines)} links read", f"Down now: {some(down)}" if down else "",
                "Not read: " + some([f"{db.label(k)} ({why[:80]})" for k, why in r.errors.items() if not r.down(k)]) if any(not r.down(k) for k in r.errors) else "") if x) + ".")
        if self.card_link and any(e.link is self.card_link[0] for e in (self.l2 if self.card_link[1] == "l2" else self.l3).lines):
            view = self.l2 if self.card_link[1] == "l2" else self.l3
            if view.card.isVisibleTo(view):
                self.select_link(*self.card_link)

    # ---------------------------------------------------------------- data in
    def _load(self):
        k = topology.last()
        if k["at"] or k["rows"] or k["l3"]:                       # one that found nothing clears the map too
            self._apply(k["rows"], k["l3"], k["errors"], k["at"], k["prev_rows"], k["prev_l3"])
        else:
            self.redraw()                                          # what was added by hand is there without one

    def reset_view(self):
        """Another organization was picked: its own last discovery, or nothing."""
        self.rows, self.l3rows, self.at, self.prev_rows, self.prev_l3 = [], [], "", [], []
        self.nodes, self.links, self.nodes3, self.links3, self.by_mac, self.by_arp, self.guests = {}, [], {}, [], ({}, []), [], []
        self.wrong_addresses, self.addresses_read = [], 0              # core/addresses.py
        self.turned.clear()
        self._blank()
        self._list_routers()
        self._list_vlans()
        away = self.running() and self.org != db.home()
        self.status.setText(f"A discovery of {db.org_name(self.org)} is still going. It is kept there." if away else "")
        self.changes_line.setText("")
        self.path_from = self.since = self.card_link = None
        self.again = False
        self.live.setChecked(False)
        self.refresh()
        self._load()

    def _blank(self):
        for v in (self.l2, self.l3):
            v.scene().clear()
            v.boxes, v.lines, v.notes = {}, [], []
            v.card.hide()
        self.table.setRowCount(0)

    def reload(self):
        """A discovery on the schedule ended: show it, unless one started by hand is about to."""
        if not self.running():
            self._load()

    def running(self):
        return bool(self.worker and self.worker.isRunning())

    org = None                                    # whose network the discovery asks (it is kept there, whatever is on screen when it ends)

    def start(self):
        if self.running() or viewonly.refused(self):
            return
        devs = shown_devices(topology.devices(), SearchBox("x"), self.funnel)      # the search only lights up the map
        if not devs:
            QMessageBox.information(self, "Topology", topology.NOTHING)
            return
        self.go.setEnabled(False)
        self.org = db.home()
        self.total, self.n = len(devs), 0
        self.asked = [d.get("key") or d["name"] for d in devs]
        self.with_macs, self.again = bool(db.get_setting("topology_macs")), False
        self.status.setText(f"Asking {len(devs)} device(s)...")
        self.worker = TopologyWorker(devs, self.with_macs)
        self.worker.step.connect(self._step)
        self.worker.done.connect(self._done)
        self.worker.start()

    def _macs_ticked(self, on):
        """The box alone shows nothing when the last discovery did not read the tables, so ticking it starts one that does."""
        db.set_setting("topology_macs", on)
        self.redraw()
        if self.running():
            self.again = on and not self.with_macs
        elif on and self.at and not self._tables_read():
            self.start()

    def _tables_read(self):
        """What the discovery on show says of the MAC address tables: a row for each device that was asked for one."""
        return [r for r in self.l3rows if r.get("kind") == "macs" and not r["port"] and not r.get("arp")]

    def _step(self, name):
        self.n += 1
        if self.org == db.home():
            self.status.setText(f"{self.n} of {self.total} answered...")

    def _done(self, rows, l3, errors):
        with db.within(self.org):
            k = topology.last()
            rows, l3 = topology.keep_unanswered(rows, l3, [key for key in self.asked if key not in errors])
            topology.remember(rows, l3, errors)
        viewonly.gate(self.go)
        if self.org != db.home():                                          # another organization is on screen now, with its own map
            self.status.setText("")
            return
        self._apply(rows, l3, errors, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), k["rows"], k["l3"])
        if self.again:                                                     # Devices by MAC address was ticked while this one ran
            self.worker.wait()
            self.start()

    def _list_history(self):
        """The discoveries this one can be compared with; one no longer kept makes way for the discovery before."""
        times = [at for at, _i in topology.history() if at != self.at]
        self.compare.clear()
        self.compare.addItem("The one before", None)
        for at in times:
            self.compare.addItem(at[:16], at)
        self.since = self.since if self.since in times else None
        self.compare.setCurrentIndex(max(0, self.compare.findData(self.since)))
        self.compare.setEnabled(bool(times))

    def _compare_with(self, at):
        self.since = at
        k = topology.last()
        self._apply(k["rows"], k["l3"], k["errors"], k["at"], k["prev_rows"], k["prev_l3"])

    def _apply(self, rows, l3, errors, at, prev_rows, prev_l3):
        self.at, self.path_from = at, None
        self._list_history()
        then = topology.from_history(self.since) if self.since else None
        prev_rows, prev_l3 = then or (prev_rows, prev_l3)
        rows, prev_rows = guests.on_host(rows, l3), guests.on_host(prev_rows, l3)      # both by where the machines are now: one that moved is no news
        self.rows, self.l3rows, self.at, self.prev_rows, self.prev_l3, self.errors = rows, l3, at, prev_rows, prev_l3, errors
        boxes = topology.one_box(rows + prev_rows)
        nodes, links = topology.build_graph(rows, boxes)
        if prev_rows:
            before, prev_links = topology.build_graph(prev_rows, boxes)
            nodes, links = topology.mark_changes(nodes, links, prev_links)
            for n, info in nodes.items():                          # a neighbour that went keeps its maker's name
                info["maker"] = info.get("maker") or before.get(n, {}).get("maker", "")
        self.nodes, self.links = nodes, links
        nodes3, links3 = l3map.build(l3, nodes, links)
        if prev_l3:
            nodes3, links3 = l3map.mark_changes(nodes3, links3, l3, *l3map.build(prev_l3, nodes, links), prev_l3)
        self.nodes3, self.links3 = nodes3, links3
        self._list_routers()
        self.by_mac, self.by_arp = macs.add(nodes, links, l3), macs.by_arp(nodes, links, l3)
        self.guests = guests.find(l3, {**self.by_mac[0], **nodes}, links, rows)
        held = {n: {"inventory": True} for r in self.guests for n in (r["device"], *(g["is"] for g in r["guests"])) if n in {d["key"] for d in db.list_devices()}}
        self.roles = topology.roles_for({**held, **nodes3, **self.by_mac[0], **nodes}, rows)
        self.roles.update({n: topology.role_of(info["said"], info["maker"]) for n, info in self.by_mac[0].items() if info.get("said") is not None and not info["inventory"]})
        everyone = {**self.by_mac[0], **nodes}
        for some in (self.links, self.by_mac[1]):
            vlans.on_links(some, l3, everyone)
        self._list_vlans(everyone)
        self.wrong_addresses, self.addresses_read = addresses.check(everyone, self.links + self.by_mac[1], l3, self.guests, self.roles)
        self.redraw()

    # ---------------------------------------------------------------- VLANs
    def _list_vlans(self, nodes=None):
        """What was read of VLANs, and the choice of them: those that are on a link. The one that was chosen stays."""
        links = self.links + self.by_mac[1]
        ends = [p for l in links for p in (l.get("a_vlans"), l.get("b_vlans")) if p]
        self.vlan_ports, self.vlan_names = vlans.Ports(self.l3rows, nodes), vlans.names_of(self.l3rows)
        self.vlan_colours = colours_of(vlans.main(l)[1] for l in links)
        found = sorted({n for p in ends for x in (p["carries"], p["native"]) if x != vlans.ALL for n in vlans.numbers(x)})
        was = self.vlan_pick.currentData()
        self.vlan_pick.blockSignals(True)
        self.vlan_pick.clear()
        self.vlan_pick.addItem("Not shown", None)
        self.vlan_pick.addItem("Each in its colour", "all")
        for v in map(str, found):
            self.vlan_pick.addItem(self._vlan(v), v)
        self.vlan_pick.setCurrentIndex(max(0, self.vlan_pick.findData(was)) if ends else 0)
        self.vlan_pick.blockSignals(False)
        self.vlan_pick.setEnabled(bool(ends))
        self.vlan_pick.setToolTip("On the Layer 2 map: each access link in its VLAN's colour and trunks thick, or only the links that carry one VLAN" if ends else
                                  "Discover neighbours to read the VLANs of the switches' ports" if not any(r.get("kind") == "vlans" for r in self.l3rows) else "No VLANs were read on the links of this map")
        self.vlan_list.hide()
        self.vlan_line.hide()
        self.vlan_line.setText("")

    def _vlan(self, v):
        return f"{v} {self.vlan_names.get(v, '')}".strip()

    def _vlan_picked(self):
        if self.vlan_pick.currentData() and self.live.isChecked():
            self.live.setChecked(False)
        self.redraw()

    def _vlan_checks(self, links):
        """The links whose ends don't agree, and the devices whose VLANs could not be read."""
        wrong = [l for l in links if l.get("mismatch")]
        called = lambda n: n.split(" » ", 1)[1] if self.whole["l2"][0][n].get("group") and " » " in n else topology.label_of(n, self.whole["l2"][0])
        checked = sum(1 for l in links if all((l.get(f"{s}_vlans") or {}).get("mode") for s in "ab"))
        failed = [f"{db.label(n)} ({why[:80]})" for n, why in sorted(self.vlan_ports.errors.items())]
        parts = [f"{len(wrong)} link{'s' if len(wrong) != 1 else ''} with VLANs that don't match" if wrong else f"VLANs match on the {checked} link{'s' if checked != 1 else ''} read at both ends" if checked else ""]
        if failed:
            parts.append("VLANs not read: " + "; ".join(failed[:5]) + (f"; and {len(failed) - 5} more" if len(failed) > 5 else ""))
        text = ". ".join(x for x in parts if x)
        self.vlan_line.setText(text + "." if text else "")
        self.vlan_line.setVisible(bool(text))
        self.vlan_list.clear()
        self.vlan_wrong = wrong[:100]                                  # by number: Qt would hand back a copy of the link
        for i, l in enumerate(self.vlan_wrong):
            it = QListWidgetItem(f"{called(l['a'])} ⇄ {called(l['b'])}: {'; '.join(l['mismatch'])}")
            it.setData(Qt.ItemDataRole.UserRole, i)
            self.vlan_list.addItem(it)
        self.vlan_list.setVisible(bool(wrong))

    def _show_mismatch(self, item):
        self.tab_l2.setChecked(True)
        self.select_link(self.vlan_wrong[item.data(Qt.ItemDataRole.UserRole)], "l2")

    def _address_checks(self):
        """What is wrong with the addresses that were read (core/addresses.py), whatever the map is narrowed to."""
        n = len(self.wrong_addresses)
        twice = sum(p["kind"] == "same" for p in self.wrong_addresses)
        parts = [f"{twice} used twice"] * bool(twice) + [f"{n - twice} outside {'its' if n - twice == 1 else 'their'} network"] * (n > twice)
        text = "Addresses: " + ", ".join(parts) if n else f"No address is used twice or outside its network, of the {self.addresses_read} read" if self.addresses_read > 1 and self.at else ""
        self.addr_line.setText(text + "." if text else "")
        self.addr_line.setVisible(bool(text))
        self.addr_list.clear()
        for i, p in enumerate(self.wrong_addresses[:100]):
            it = QListWidgetItem(p["text"])
            it.setData(Qt.ItemDataRole.UserRole, i)
            self.addr_list.addItem(it)
        self.addr_list.setVisible(bool(n))

    def _show_address(self, item):
        """The devices of a line on the map: the cable's card, or that of the first that has a tile, else of the tile of several that it is in, or of the device it was seen on."""
        p = self.wrong_addresses[item.data(Qt.ItemDataRole.UserRole)]
        self.tab_l2.setChecked(True)
        drawn = self.drawn["l2"][0]
        here = next((at for n in p["names"] if (at := fold.where(n, drawn))), None) or next((n for n, info in drawn.items() if info.get("group") and any(x["mac"] in p["names"] for x in info.get("seen") or ())), None)
        if p["link"] and all(n in drawn for n in p["names"]):
            self.select_link(p["link"], "l2")
        elif here or p["near"] or p["names"]:
            self.select(here or next((at for n in p["near"] if (at := fold.where(n, drawn))), None) or (p["near"] or p["names"])[0], "l2")

    # ---------------------------------------------------------------- drawing
    def opts(self):
        return {"show_ip": self.show_ip.isChecked(), "show_platform": self.show_platform.isChecked(), "merge": self.merge.isChecked(),
                "short_ports": self.short_ports.isChecked(), "drop_domain": self.drop_domain.isChecked(), "endpoints": self.endpoints.value(),
                "layout": self.layout_mode.value(), "protocol": self.protocol.value(), "seen": self.seen.value(), "vlan": self.vlan_pick.currentData(), "colours": self.vlan_colours}

    def _filtered_l2(self):
        """The Layer 2 graph after the rail's filters: protocol, seen from, the funnel, then grouping and merging."""
        o = self.opts()
        links = [l for l in self.links if (o["protocol"] == "both" or o["protocol"] in l.get("protocols", set()) or l["change"] == "gone")
                 and (o["seen"] == "all" or (o["seen"] == "both") == bool(l.get("both")))]
        keep = {d["key"] for d in shown_devices([d for d in db.list_devices()], SearchBox("x"), self.funnel)} if self.funnel.active() else None
        if keep is not None:
            links = [l for l in links if l["a"] in keep or l["b"] in keep]
        nodes = {n: info for n, info in self.nodes.items() if any(n in (l["a"], l["b"]) for l in links)}
        kinds = self._guest_kinds()
        mine = {h[s] for h in self.hand["links"] for s in "ab"} | {n["on"] for n in self.hand["notes"] if n.get("on")}      # a phone with a link or a note of its own stays a tile of its own
        self.opened = {}
        nodes, links = topology.group_endpoints(nodes, links, self.roles, o["endpoints"], {r["device"] for r in self.guests if r["of"] in kinds} | mine, self.turned, self.opened)
        for l in links:
            if l["b"] in nodes and nodes[l["b"]].get("group"):
                l["group_link"] = True
        if o["merge"]:
            links = topology.bundle_channels(links)
        if self.show_macs.isChecked() and o["seen"] != "both":
            more, lines = self.by_mac
            if o["endpoints"] == "hide":
                lines = [l for l in lines if more[l["b"]]["inventory"] or not more[l["b"]].get("by_mac")]
            if keep is not None:
                lines = [l for l in lines if l["a"] in keep or l["b"] in keep]
            nodes = {**{n: more[n] for l in lines for n in (l["a"], l["b"])}, **nodes}
            links = links + lines
        known = {**self.by_mac[0], **self.nodes}
        more, lines = guests.draw(self.guests, nodes, o["endpoints"], kinds, keep, self.turned, self.opened)
        nodes, links = {**nodes, **{n: known.get(n) or info for n, info in more.items()}}, links + lines
        if self.hand["links"] and o["seen"] != "both":
            hidden = {n for n, info in self.nodes.items() if n not in nodes and not info["inventory"] and self.roles.get(n) in topology.ENDPOINT_ROLES} if o["endpoints"] == "hide" else ()
            more, links = byhand.draw(self.hand["links"], nodes, links, known, keep, hidden)
            devs = {d["key"]: d for d in db.list_devices()}
            for n, info in more.items():
                self.roles.setdefault(n, topology.role_of(n, dev=devs.get(n)))
            nodes = {**nodes, **more}
        return nodes, links

    def _guest_kinds(self):
        """Which of virtual machines and Wi-Fi clients are on the map. Their host alone says them, so they are not among the links seen from both ends."""
        return [k for k, box in (("vm", self.show_vms), ("wifi", self.show_wifi)) if box.isChecked()] if self.seen.value() != "both" else []

    def _arp_shown(self):
        """The devices that only an ARP table has, for the Links table: no switch said their port, so the map has no place for them."""
        o = self.opts()
        if not self.show_macs.isChecked() or o["seen"] != "all":
            return []
        keep = {d["key"] for d in shown_devices([d for d in db.list_devices()], SearchBox("x"), self.funnel)} if self.funnel.active() else None
        kinds = self._guest_kinds()
        shown = {m for r in self.guests if r["of"] in kinds for g in r["guests"] for m in g["macs"]} if o["endpoints"] != "hide" else set()
        return [(d, face, x) for d, face, x in self.by_arp if x["mac"] not in shown and (keep is None or d in keep) and (x["is"] or o["endpoints"] != "hide")]

    def _filtered_l3(self):
        o = self.opts()
        links = [l for l in self.links3 if (self.show_nets.isChecked() if l.get("net") else o["seen"] == "all" or (o["seen"] == "both") == bool(l.get("both")))]
        nodes = {n: info for n, info in self.nodes3.items() if any(n in (l["a"], l["b"]) for l in links)}
        return nodes, links

    def redraw(self):
        self.hand = byhand.kept()
        if not (self.nodes or self.nodes3 or self.by_mac[0] or self.by_arp or self.guests or self.hand["links"] or self.hand["notes"]):
            self.drawn = {"l2": ({}, []), "l3": ({}, [])}
            self.whole = dict(self.drawn)
            self.fold_btn.setText("None")
            self._blank()
            self._legends()
            if self.at:                                   # a discovery that found nothing still says so, and which devices failed
                self._stats()
            return
        o, devs, folds = self.opts(), db.list_devices(), fold.folded()
        status = topology.latest_status()
        maps = (("l2", self.l2, self._filtered_l2()), ("l3", self.l3, self._filtered_l3()))
        roles = dict(self.roles)
        for layer, view, (nodes, links) in maps:
            self.whole[layer] = (nodes, links)
            nodes, links = fold.draw(nodes, links, folds, devs, roles, layer)
            for n, info in nodes.items():
                if info.get("fold"):                                   # as bad as the worst in it
                    status[n] = max((status[m] for m in info["members"] if status.get(m)), key=lambda x: SEVERITY.get(x, 0), default="")
                if info.get("group") or n not in roles and info.get("role"):
                    roles[n] = self.roles[n] = info["role"]
            fixed, columns = topology.positions(layer), {}
            if o["layout"] == "tiers":
                widths = {n: text_width(*two) for n, two in view.texts(nodes, {**o, "notes": byhand.notes_on(self.hand["notes"], nodes)}).items()}
                pinned = topology.top_tier(layer)
                pos, columns = topodraw.tree(nodes, links, roles, pinned | {n for n, info in nodes.items() if pinned & set(info.get("inside") or ())} | ({l3map.INTERNET} & set(nodes)), widths)
                columns = {n: x for n, x in columns.items() if n not in fixed}
                pos.update({k: v for k, v in fixed.items() if k in nodes})
            else:
                pos = self._organic(layer, nodes, links, fixed)
            self.drawn[layer] = (nodes, links)
            about = {n: info for n, info in nodes.items() if not info.get("net")}
            view.draw(nodes, links, pos, roles, status, {**o, "notes": byhand.notes_on(self.hand["notes"], about), "opened": self.opened}, columns, [n for n in self.hand["notes"] if n.get("layer") == layer])
            view.card.hide()
        self.fold_btn.setText(f"{n} folded" if (n := sum(bool(i.get("fold")) for i in {**self.drawn["l2"][0], **self.drawn["l3"][0]}.values())) else "None")
        self._show_live()
        self._fill_table()
        self._stats()
        self._highlight()

    def _organic(self, layer, nodes, links, fixed):
        """The organic layout, worked out again only when the tiles or links are others: a tick box redraws, and a large map takes a while."""
        n = len(nodes)
        what = (tuple(nodes), tuple((l["a"], l["b"]) for l in links), tuple(sorted(fixed.items())))
        if self._organic_of.get(layer, (None,))[0] != what:
            side = max(1100, 270 * n ** 0.5)                           # room for the names beside the tiles
            turns = max(40, min(250, 3_000_000 // max(1, n * n)))
            self._organic_of[layer] = (what, topology.layout(nodes, links, side, side * 0.6, turns, fixed=fixed))
        return dict(self._organic_of[layer][1])

    def _legends(self):
        t = _t()
        quiet = t.get("muted", "#8d9ea8")
        (nodes, links), (nodes3, links3) = self.drawn["l2"], self.drawn["l3"]
        used = lambda nodes: {info["role"] if info.get("group") or info.get("net") else self.roles.get(n, "unknown") for n, info in nodes.items()}
        tiles = lambda nodes: [("swatch", topology.ROLE_COLORS[r], topology.ROLE_NAMES[r]) for r in topology.ROLES if r in used(nodes)]
        some = lambda links, key: not links or any(l.get(key) for l in links)          # an empty map explains every line, a drawn one its own
        same = lambda links, change: not links or any(l.get("change") == change for l in links)
        flag = (not links or any(l.get("mismatch") for l in links), ("flag", t.get("bg", "#0f171b"), "VLANs don't match"))
        kinds = [(True, ("line", quiet, "Link")), (some(links, "channel"), ("thick", quiet, "Port-Channel")),
                 (any(l.get("unasked") and not l.get("wireless") for l in links) or not links, ("dash", quiet, "Neighbour Toner can't ask")),
                 (some(links, "oneway"), ("dash", ONE_WAY, "One-way")), (some(links, "wireless"), ("dot", WIRELESS, "Wireless")),
                 (any(l.get("mac") for l in links), ("dashdot", BY_MAC, "Seen by MAC address")), (any(l.get("own") for l in links), ("dashdotdot", t.get("text", "#e1e8ec"), "Added by hand")),
                 (same(links, "new"), ("thick", NEW, "New")), (same(links, "gone"), ("dot", DOWN, "Gone")), (some(links, "down"), ("line", DOWN, "Port down"))]
        vlan = self.vlan_pick.currentData()
        if vlan and links:                                         # the lines are coloured by VLAN: what was said of them no longer holds
            there = [l for l in links if l.get("change") != "gone" and not l.get("down")]
            if vlan == "all":
                mains = {vlans.main(l) for l in there}
                kinds = [(("trunk", "") in mains, ("thick", t.get("text", "#e1e8ec"), "Trunk")), *((("access", v) in mains, ("thick", c, f"VLAN {self._vlan(v)}")) for v, c in self.vlan_colours.items()),
                         (any(k == "access" and v not in self.vlan_colours for k, v in mains), ("thick", quiet, "Another or several VLANs")), (("", "") in mains, ("line", quiet, "VLANs not read"))]
            else:
                hows, blue = {vlans.has(l, vlan) for l in there}, VLAN_COLOURS[st.dark()][0]
                kinds = [("tagged" in hows, ("thick", blue, f"VLAN {self._vlan(vlan)}, tagged")), ("untagged" in hows, ("line", blue, f"VLAN {self._vlan(vlan)}, untagged")), ("" in hows, ("line", quiet, "Without it, or not read"))]
            kinds += [(any(l.get("change") == "gone" for l in links), ("dot", DOWN, "Gone")), (any(l.get("down") for l in links), ("line", DOWN, "Port down"))]
        load = []
        if self.readings is not None:
            limits = db.get_thresholds()["utilization"]
            load = [("line", LOAD[0][0], f"Under {limits['warn']:g}% full"), ("thick", LOAD[1][0], f"From {limits['warn']:g}%"), ("thick", LOAD[2][0], f"From {limits['fail']:g}%"), ("dot", DOWN, "Down now")]
            kinds = [(True, k) for k in load] + [(True, ("line", quiet, "Not read"))] + ([(True, ("dot", DOWN, "Gone"))] if any(l.get("change") == "gone" for l in links) else [])
        self.l2.set_legend(tiles(nodes) + [k for on, k in [*kinds, flag] if on])
        kinds = [(not links3 or any(l.get("protocol") == p for l in links3), ("line", topology.L3_COLORS[p], p)) for p in topology.L3_PROTOCOLS]
        kinds += [(not links3 or any(not l.get("both") for l in links3), ("dash", quiet, "One end")), (any(l.get("net") and not l.get("vpn") and not l.get("vpns") for l in links3), ("line", quiet, "Link")),
                  (any(l.get("vpn") or l.get("vpns") for l in links3), ("line", VPN_LINE[st.dark()], "VPN between two devices")), (same(links3, "new"), ("thick", NEW, "New")),
                  (some(links3, "down"), ("line", DOWN, "Down")), (same(links3, "gone"), ("dot", DOWN, "Gone"))]
        kinds += [(any(e.live for e in self.l3.lines), k) for k in load]
        self.l3.set_legend(tiles(nodes3) + [k for on, k in kinds if on])

    def _highlight(self):
        vlan = self.vlan_pick.currentData()
        among = {n for l in self.drawn["l2"][1] if vlans.has(l, vlan) for n in (l["a"], l["b"])} if vlan and vlan != "all" else None
        self.l2.highlight(self.find.words(), among)
        self.l3.highlight(self.find.words())

    def _stats(self):
        nodes, links = self.whole["l2"]
        own = sum(bool(l.get("own")) for l in links)
        live = [l for l in links if l["change"] != "gone" and not l.get("mac") and not l.get("guest") and not l.get("own")]
        seen = sum(nodes[l["b"]].get("count") or 1 for l in links if l.get("mac"))
        arp = self._arp_shown()
        oneway = [l for l in live if l.get("oneway") and not l.get("kept")]
        unasked = sum(1 for l in live if l.get("unasked") and not l.get("kept"))
        kept = [l for l in live + self.whole["l3"][1] if l.get("kept") and not l.get("net")]
        live3 = [l for l in self.whole["l3"][1] if l["change"] != "gone" and not l.get("net")]
        nets = sum(1 for info in self.nodes3.values() if info.get("net") and info["role"] in ("network", "vpn"))
        self.stat_devices[1].setText(str(len({*nodes, *(n for n, info in self.whole["l3"][0].items() if not info.get("net"))})))
        self.stat_links[1].setText(f"{len(live)} + {len(live3)}")
        self.stat_links[0].setToolTip("Layer 2 links + Layer 3 adjacencies")
        self.stat_oneway[1].setText(str(len(oneway)))
        new = sum(1 for l in links + self.whole["l3"][1] if l["change"] == "new")
        gone = sum(1 for l in links + self.whole["l3"][1] if l["change"] == "gone")
        both = sum(1 for l in live if l.get("both") and not l.get("kept"))
        parts = [f"{both} confirmed from both ends, {len(oneway)} seen from one end"] if live else []
        if unasked:
            parts.append(f"{unasked} to devices Toner can't ask")
        if kept:
            parts.append(f"{len(kept)} not checked this time, shown as last seen")
        if new or gone:
            parts.append(f"Since {self.since[:16] if self.since else 'the discovery before'}: {new} new, {gone} gone")
        if self.show_macs.isChecked() and self.at:
            read = self._tables_read()
            failed = [f"{db.label(r['device'])} ({r['error'][:80]})" for r in read if r.get("error")]
            parts.append(f"{seen} seen by MAC address" if len(read) > len(failed) else "Discover neighbours to read the MAC address tables" if not read and not arp else "No MAC address table was read")
            if arp:
                left = sum(r["count"] - len(r["seen"]) for r in self.l3rows if r.get("arp"))
                parts.append(f"{len(arp)} more only in an ARP table, in the Links table" + (f" ({left} are not listed: {macs.KEEP_ARP} for each interface at most)" if left else ""))
            if failed:
                parts.append("MAC address table not read: " + "; ".join(failed[:5]))
        if own:
            parts.append(f"{own} link{'s' if own != 1 else ''} added by hand")
        held = {k: [l for l in links if l.get("guest") == k] for k in guests.KINDS}
        count = lambda ls: sum(nodes[l["b"]].get("count") or 1 if nodes[l["b"]].get("guests") else 1 for l in ls)
        for k, one, many, host, hosts in (("vm", "virtual machine", "virtual machines", "host", "hosts"), ("wifi", "Wi-Fi client", "Wi-Fi clients", "access point", "access points")):
            if held[k]:
                n, m = count(held[k]), len({l["a"] for l in held[k]})
                parts.append(f"{n} {one if n == 1 else many} on {m} {host if m == 1 else hosts}")
        if self.show_wifi.isChecked() and self.at and not held["wifi"]:
            parts.append("No Wi-Fi clients were read: discover again, or see an access point's or controller's card")
        self.changes_line.setText(". ".join(parts) + ("." if parts else ""))
        cabled = {n for l in links if not l.get("mac") and not l.get("guest") and not l.get("own") for n in (l["a"], l["b"])}
        msg = (f"{self.at[:16]}: " if self.at else "") + f"{len(live)} link(s) between {len(cabled)} device(s)" + (f", {len(live3)} routing adjacencies" if live3 else "") + (f", {nets} network(s)" if nets else "") + "."
        errors = getattr(self, "errors", {}) or {}
        if errors:
            msg += f"  {len(errors)} device(s) failed: " + "; ".join(f"{db.label(k)}: {v[:60]}" for k, v in list(errors.items())[:3])
        self.status.setText(msg)
        self.oneway_list.clear()
        for l in oneway[:50]:
            it = QListWidgetItem(f"{db.label(l['a'])} {l.get('a_port', '')} → {topology.label_of(l['b'], nodes)}")
            it.setData(Qt.ItemDataRole.UserRole, db.label(l["a"]))
            self.oneway_list.addItem(it)
        self.oneway_list.setVisible(bool(oneway))
        self._vlan_checks([l for l in links if l["change"] != "gone"])
        self._address_checks()
        self.tab_links.setText(f"Links  {len(live) + own + len(live3) + seen + len(arp) + sum(len(nodes[l['b']].get('seen') or [0]) if nodes[l['b']].get('guests') else 1 for ls in held.values() for l in ls)}")

    def _table_rows(self):
        out = []
        host = {d["key"]: d.get("host") or "" for d in db.list_devices()}                              # as on the map: the inventory's address first
        who = lambda x: (db.label(x["is"]) if x["is"] else x["name"] if not x["mac"] else topology.label_of(x["mac"], {x["mac"]: {"said": x["name"], "maker": x["maker"]}}), host.get(x["is"]) or x["addr"])
        said = lambda l: (l.get("hand") or {}).get("text", "")
        carried = lambda l: (vlans.words(l.get("a_vlans")), vlans.words(l.get("b_vlans")), "; ".join(l.get("mismatch") or ()))
        for layer, (nodes, links) in (("Layer 2", self.whole["l2"]), ("Layer 3", self.whole["l3"])):
            for l in links:
                if l.get("group_link") or l.get("net"):                # a network's lines are its own card's, and in the Routes table
                    continue
                far = (topology.label_of(l["b"], nodes), host.get(l["b"]) or (nodes.get(l["b"]) or {}).get("addr") or "")
                if l.get("guest"):
                    for x in nodes[l["b"]].get("seen") or [None]:
                        g = x["guest"] if x else nodes[l["b"]].get("guest") or next((g for r in self.guests if r["device"] == l["a"] for g in r["guests"] if g["is"] == l["b"]), None)
                        out.append((layer, "on Wi-Fi" if l["guest"] == "wifi" else "by its host", topology.label_of(l["a"], nodes), l["a_port"] or (g["port"] if l["guest"] == "vm" else nodes[l["b"]].get("on", "")), *(who(x) if x else far), "", "",
                                    "wireless" if l["guest"] == "wifi" else "" if g["on"] else "off", "", "", guests.vlan_words([g]), "", ""))
                    continue
                if l.get("mac"):
                    for x in nodes[l["b"]].get("seen") or [None]:      # each device on a port that has several
                        out.append((layer, "by MAC address", topology.label_of(l["a"], nodes), port_text(l, "a"), *(who(x) if x else far), port_text(l, "b"), "", "", "", *carried(l), said(l)))
                    continue
                seen = "by hand" if l.get("own") else "gone" if l["change"] == "gone" else "not checked" if l.get("kept") else "both ends" if l.get("both") else "one-way" if l.get("oneway") else "one end"
                proto = l.get("protocol") if layer == "Layer 3" else ", ".join(sorted(l.get("protocols") or []))
                link = ("down" if l.get("down") else l.get("speed", "") or ("wireless" if l.get("wireless") else "")) if layer == "Layer 2" else (l.get("state", "") + (f" AS {l['as']}" if l.get("as") else ""))
                out.append((layer, seen, topology.label_of(l["a"], nodes), port_text(l, "a"), *far, port_text(l, "b"), proto, link, l["change"], *carried(l), said(l)))
            if layer == "Layer 2":
                out += [(layer, "by ARP", db.label(d), face, *who(x), "", "", "", "", "", "", "", "") for d, face, x in self._arp_shown()]
        return out

    def _fill_table(self):
        f = self.links_filter.value()
        rows = [r for r in self._table_rows() if f == "all" or (f == "oneway" and r[1] == "one-way") or (f == "both" and r[1] == "both ends") or (f == "one" and r[1] in ("one end", "one-way")) or (f == "vlans" and r[LINK_COLS.index("VLAN mismatch")])]
        self.table.setRowCount(len(rows))
        for i, r in enumerate(rows):
            for j, v in enumerate(r):
                self.table.setItem(i, j, QTableWidgetItem(str(v)))
        self.table.resizeColumnsToContents()
        self.links_count.setText(f"{len(rows)} of {len(self._table_rows())} links")

    # ---------------------------------------------------------------- the Routes table
    def _list_routers(self):
        """The routing tables of this discovery, and the choice of one router; the one that was chosen stays."""
        self.route_rows = l3map.table(self.l3rows, self.prev_l3)
        was, names = self.router.currentData(), sorted({r["device"] for r in self.route_rows}, key=lambda n: db.label(n).lower())
        self.router.blockSignals(True)
        self.router.clear()
        self.router.addItem("All routers", None)
        for n in names:
            self.router.addItem(db.label(n), n)
        self.router.setCurrentIndex(max(0, self.router.findData(was)))
        self.router.blockSignals(False)
        self.tab_routes.setText(f"Routes  {sum(r['change'] != 'gone' for r in self.route_rows)}" if self.route_rows else "Routes")
        if self.tab_routes.isChecked():
            self._fill_routes()

    def _routes_shown(self):
        """[the cells of a line] of the Routes table, for the chosen router and what is typed."""
        one, words, text = self.router.currentData(), self.route_find.words(), self.route_find.text().strip()
        rows = [r for r in self.route_rows if one in (None, r["device"])]
        if l3map.is_address(text):
            rows = [r for r in (l3map.best(self.route_rows, d, text) for d in dict.fromkeys(r["device"] for r in rows)) if r]
            words = []
        names = {x: info["title"] for info in self.nodes3.values() if info.get("net") and info["title"] != info["subnet"] for x in (info["subnet"], *info["also"])}
        who, out = l3map.everyone(self.l3rows, self.nodes), []
        for r in rows:
            hop = ", ".join(f"{h} ({db.label(who[h])})" if h in who else h for h in r["next"].split(", "))
            cells = (db.label(r["device"]), "default (0.0.0.0/0)" if r["dest"] == "0.0.0.0/0" else r["dest"], names.get(r["dest"], ""), hop, r["interface"], r["source"], r["distance"], r["metric"],
                     r["table"] or ("main" if r["used"] or r["change"] == "gone" else "not in use"), r["change"])
            if all(w in " ".join(cells).lower() for w in words):
                out.append(cells)
        return out

    def _way_text(self, address):
        """How each router (or the chosen one) reaches an address, a line each."""
        out, one = [], self.router.currentData()
        for d in ([one] if one else list(dict.fromkeys(r["device"] for r in self.route_rows))[:6]):
            steps, end = l3map.way(self.route_rows, self.l3rows, d, address, self.nodes)
            names, last = [db.label(x) for x, _r in steps], steps[-1][1]
            on = f" over {last['interface']}" if last and last["interface"] and last["interface"] != last["next"] else ""
            said = [f"{a} sends it to {b}" for a, b in zip(names, names[1:])]
            said.append({"arrives": lambda: f"{names[-1]} delivers it on {last['dest']}" + (f" ({last['interface']})" if last["interface"] else ""),
                         "leaves": lambda: f"{names[-1]} sends it to {last['next']}{on}", "dropped": lambda: f"{names[-1]} drops it",
                         "no route": lambda: f"{names[-1]} has no route to it", "loop": lambda: f"{names[-1]} sends it back: a routing loop"}[end]())
            out.append(f"To {address}: " + ", ".join(said) + ".")
        return "\n".join(out)

    MOST = 1000                                                        # lines the table shows at a time; the CSV has them all

    def _fill_routes(self):
        found, text = self._routes_shown(), self.route_find.text().strip()
        rows = found[:self.MOST]
        self.routes.setRowCount(len(rows))
        for i, cells in enumerate(rows):
            for j, v in enumerate(cells):
                self.routes.setItem(i, j, QTableWidgetItem(str(v)))
        self.routes.resizeColumnsToContents()
        notes = [f"{db.label(r['device'])}: {r['text']}" for r in self.l3rows if r.get("kind") == "note"]
        more = f"the first {len(rows)} of {len(found)}, in all " if len(found) > len(rows) else f"{len(rows)} of "
        self.routes_count.setText(f"{more}{len(self.route_rows)} routes" if self.route_rows else "No routes yet. Discover neighbours reads them.")
        said = [self._way_text(text)] if self.route_rows and l3map.is_address(text) else []
        self.way.setText("\n".join(said + notes[:5]))
        self.way.setVisible(bool(said or notes))

    def show_routes(self, name):
        """The Routes table, for one router."""
        self.route_find.clear()
        self.router.setCurrentIndex(max(0, self.router.findData(name)))
        self.tab_routes.setChecked(True)

    def download_routes(self):
        rows = self._routes_shown()
        if not rows:
            toast(self, "Nothing to save yet. Discover neighbours first.")
            return
        self._save_csv("topology-routes.csv", ROUTE_COLS, rows)

    def _save_csv(self, name, cols, rows):
        path, _ = QFileDialog.getSaveFileName(self, "Download CSV", name, "CSV (*.csv)")
        if path:
            with open(path, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(cols)
                w.writerows(rows)
        return path

    # ---------------------------------------------------------------- the user's hand
    def relayout(self):
        for layer in LAYERS:
            topology.save_positions(None, layer)
        self.redraw()

    def _moved(self, layer):
        view = self.l2 if layer == "l2" else self.l3
        moved = view.dragged()
        if moved:
            topology.save_positions({**topology.positions(layer), **moved}, layer)
            view.placed.update(moved)
        for it in view.notes:
            if it.moved():
                it.note.update(x=round(it.pos().x(), 1), y=round(it.pos().y(), 1))
                byhand.save_note(it.note)
                it.setPos(it.note["x"], it.note["y"])

    def _open(self, name):
        key = self._info(name).get("set")
        if self._info(name).get("fold"):
            self.fold(self._info(name)["fold"], False)
        elif key and key not in self.opened:
            self.turn(key)
        elif self._info(name).get("inventory"):
            self.open_device.emit(name)

    def _info(self, name):
        for layer in LAYERS:
            if name in self.drawn[layer][0]:
                return self.drawn[layer][0][name]
        return self.nodes.get(name) or self.nodes3.get(name) or {}

    def _desc(self, name):
        return next((r.get("remote_desc", "") for r in self.rows if topology._key(r["remote_name"]) == topology._key(name)), "")

    def select_link(self, link, layer):
        """A link was clicked: its card says what runs over it (a Port-Channel and its members, or the cable's ports)."""
        view = self.l2 if layer == "l2" else self.l3
        a, b = (end_name(link, end, self.whole[layer][0]) for end in "ab")
        actions = []
        if link.get("hand") and not viewonly.looking():
            actions = [("Edit...", lambda: self.edit_link(link["hand"])), ("Remove" if link.get("own") else "Remove what was added by hand", lambda: self.remove_by_hand(link["hand"]["id"]))]
        if link.get("folded"):
            parts = link["folded"]
            a, b = (topology.label_of(link[end], self.drawn[layer][0]) for end in "ab")
            sub = f"{len(parts)} links" + (", a port is down" if link["down"] and layer == "l2" else ", one is down" if link["down"] else "")
            told = lambda l, s: " ".join(x for x in (end_name(l, s, self.drawn[layer][0]) if l.get(f"{s}_in") else "", port_text(l, s)) if x) or "?"
            facts = [(str(i), (f"{told(l, 'a')}  ⇄  {told(l, 'b')}" if layer == "l2" else f"{end_name(l, 'a', self.drawn[layer][0])}  ⇄  {end_name(l, 'b', self.drawn[layer][0])}, {l.get('state', '')}") + (", down" if l.get("down") else "")) for i, l in enumerate(parts[:20], 1)]
            if len(parts) > 20:
                facts.append(("", f"and {len(parts) - 20} more, in the Links table"))
        elif link.get("channel"):
            names = "  ⇄  ".join(x for x in (link.get("a_channel"), link.get("b_channel")) if x)
            n = link.get("count", 1)
            sub = f"Port-Channel {names}, {n} member{'s' if n != 1 else ''}"
            facts = [(ap or "?", f"⇄  {bp or '?'}") for ap, bp in link.get("members", [])]
        elif link.get("vpn"):
            sub, facts = "VPN", vpn_facts(link)
        elif link.get("vpns"):
            to = [vpn_far(link, v) for v in link["vpns"]]
            sub = f"VPN{'s' if len(to) > 1 else ''} to {', '.join(to)}, over the internet"
            facts = [("WAN IP" if l3map.is_address(link["label"]) else "Address", link["label"]), ("Interface", link["interface"])]
            for far, v in zip(to, link["vpns"]):
                facts += [("VPN to", far if len(to) > 1 else ""), *vpn_facts(v)]
        elif link.get("net"):
            sub, facts = "In this network" if link["dest"] and link["label"] else "Way to this network", [("Address", link["label"] or link["far"]), ("Interface", link["interface"])]
        elif layer == "l3":
            sub = f"{link.get('protocol', '')} adjacency"
            facts = [("State", link.get("state", "")), ("AS", link.get("as", "")), ("Interface", link.get("interface", ""))]
        elif link.get("guest"):
            group = self.drawn[layer][0][link["b"]]
            wifi = link["guest"] == "wifi"
            sub = "On Wi-Fi" if wifi else "Runs on this host" if not group.get("guests") else "Run on this host"
            facts = [("Wi-Fi name" if wifi else "Plugged into", link["a_port"] or group.get("on", "")), ("VLANs", group["sub"]) if group.get("guests") else ("VLAN", ", ".join(self._vlan(str(v)) for v in sorted(vlans.numbers((link["a_vlans"] or {}).get("vlans", ""))))),
                     ("Not checked", f"since {link['kept'][:16]}" if link["kept"] else "")]
        elif link.get("own"):
            sub = "Added by hand" + (", wireless" if link["wireless"] else "")
            facts = [("Ports", f"{link['a_port'] or '?'}  ⇄  {link['b_port'] or '?'}" if link["a_port"] or link["b_port"] else "")]
        elif link.get("mac"):
            sub = "Seen by MAC address: on this port, or behind something on it that announces nothing"
            facts = [("Ports" if link["b_port"] else "Port", "  ⇄  ".join(x for x in (link["a_port"], link["b_port"]) if x)), ("Not checked", f"since {link['kept'][:16]}" if link["kept"] else "")]
        else:
            sub = "Link" + ("" if link.get("both") else ", the other end is a device Toner can't ask" if link.get("unasked") else ", seen from one end only") + (", a port is down" if link.get("down") else "")
            facts = [("Ports", f"{link.get('a_port') or '?'}  ⇄  {link.get('b_port') or '?'}"),
                     ("Port descriptions", f"{link.get('a_desc') or 'none'}  ⇄  {link.get('b_desc') or 'none'}" if link.get("a_desc") or link.get("b_desc") else ""),
                     ("Protocol", ", ".join(sorted(link.get("protocols") or []))),
                     ("Speed", link.get("speed", "") or ("wireless" if link.get("wireless") else ""))]
        if link.get("hand"):
            facts.append(("What it is" if link.get("own") else "Added by hand", link["hand"]["text"] or ("" if link.get("own") else "this link, before a discovery found it")))
        if layer == "l2" and not link.get("guest") and not link.get("folded"):
            facts += vlan_facts(link, a, b, self.vlan_names, long=True)
        if self.readings is not None and link.get("change") != "gone":
            r = self.readings.link(link)
            new = {s: n for s, n in (r["new"] if r else {}).items()}
            facts += [("Now", "not read" if not r else "down" if r["down"] else f"{a}: {toprates.traffic(r)}" if r["in"] is not None else "up, its traffic comes with the next reading"),
                      ("New errors", ", ".join(f"{n} at {x}" for s, x in (("a", a), ("b", b)) if (n := new.get(s))) or ("none" if new else ""))]
            if r and r["part"]:
                facts.append(("Members", "some are down"))
        view.card.show_link(f"{a}  ⇄  {b}", sub, [f for f in facts if f[1]], actions)
        self.card_link = (link, layer)
        view._place()

    def select(self, name, layer):
        view = self.l2 if layer == "l2" else self.l3
        start, self.path_from, self.card_link = self.path_from, None, None
        if start and name and start[1] == layer and name != start[0]:
            self.show_path(start[0], name, layer)
            return
        if self.on_path == layer:                                      # the next click ends the path that is lit up
            self.on_path = None
            self._highlight()
        self.selected[layer] = name
        if not name:
            view.card.hide()
            return
        nodes, links = self.drawn[layer]
        info = nodes.get(name, {})
        dev = db.find_device(name) if info.get("inventory") else None
        facts = []
        if info.get("net"):
            facts = self._net_facts(info)
        elif dev:
            facts += [("Vendor", dev.get("vendor") or ""), ("Platform", dev.get("platform") or dev.get("details") or ""), ("Address", dev.get("host") or "")]
            sw = db.software_of(dev)
            if sw.get("version"):
                facts.append(("Version", sw["version"]))
        else:
            macs = sorted(x for x in info.get("names") or () if topology._MAC.match(x))
            facts += [("Address", info.get("addr") or ""), ("VLAN", ", ".join(self._vlan(str(v)) for v in sorted(vlans.numbers(info["guest"]["vlans"])))) if info.get("guest") else ("", ""), ("State", "off" if info.get("guest") and not info["guest"]["on"] else ""), ("MAC address", ", ".join(macs)), ("Maker", info.get("maker") or ""), ("Platform", self._desc(name))]
            if info.get("guests"):
                say = lambda x: ", ".join(s for s in (" ".join(s for s in (x["name"], x["addr"], "" if x["name"] else x["mac"]) if s), guests.vlan_words([x["guest"]]), "" if x["guest"]["on"] else "off") if s)
                facts = [("Devices", "\n".join(say(x) for x in info["seen"][:12]) + (f"\nand {info['count'] - 12} more, in the Links table" if info["count"] > 12 else ""))]
            elif info.get("many"):
                say = lambda x: " ".join(s for s in (db.label(x["is"]) if x["is"] else x["name"] or (f"{x['maker']} device" if x["maker"] else ""), x["addr"], "" if x["is"] or x["name"] else x["mac"]) if s)
                facts = [("Devices", "\n".join(say(x) for x in info["seen"][:12]) + (f"\nand {info['count'] - 12} more" if info["count"] > 12 else ""))]
            elif info.get("fold"):
                kinds, ill = Counter(self.roles.get(m, "unknown") for m in info["members"]), Counter(self.l2.health_of(m) for m in info["members"])
                facts = [("Devices", ", ".join(db.label(m) for m in info["members"][:20]) + (f" and {info['count'] - 20} more" if info["count"] > 20 else "")),
                         ("What they are", ", ".join(f"{topology.ROLE_NAMES[k]}: {n}" for k, n in sorted(kinds.items(), key=lambda x: (-x[1], x[0])))),
                         ("Also in it", f"{len(info['inside']) - info['count']} that are not in the inventory" if len(info["inside"]) > info["count"] else ""),
                         ("Problems", ", ".join(f"{n} {k}" for k, n in ill.items() if SEVERITY.get(k, 0)))]
            elif info.get("group"):
                facts = [("Members", ", ".join(db.label(m) for m in info["members"][:12]) + (" …" if len(info["members"]) > 12 else ""))]
        if layer == "l3" and not info.get("net"):
            own = sorted({(r["address"], r["name"] or r["interface"]) for r in self.l3rows if r.get("kind") == "net" and r["device"] == name and r["address"]})
            facts += [("Its addresses", ", ".join(f"{a} ({n})" if n else a for a, n in own[:12]) + (" …" if len(own) > 12 else "")),
                      ("Routes", sum(r["device"] == name and r["change"] != "gone" for r in self.route_rows) or ""), ("Not read", "; ".join(r["text"] for r in self.l3rows if r.get("kind") == "note" and r["device"] == name))]
        facts.append(("Note", self.view_notes(layer).get(name, "")))
        facts += [("Address check", "\n".join(p["text"] + "." for p in self.wrong_addresses if {name, *info.get("inside", ())} & {*p["names"], *p["near"]}))]
        for of, what in (("vm", "Virtual machines"), ("wifi", "Wi-Fi clients")) if layer == "l2" else ():
            held = [r for r in self.guests if r["device"] == name and r["of"] == of]
            off = sum(not g["on"] for r in held for g in r["guests"])
            facts += [(what, ", ".join(guests.how_many(r) for r in held) + (f", {off} off" if off else "")), (f"{what} not read", "; ".join(r["error"] for r in self.l3rows if r.get("kind") == "guests" and r["device"] == name and r["of"] == of and r.get("error")))]
        via = {r["via"] for r in self.rows if r["device"] == name and r.get("via")}
        if via:
            facts.append(("Source", ", ".join(sorted(via)) + (f", {self.at[:16]}" if self.at else "")))
        if layer == "l2":
            have = [v for v in sorted((self.vlan_ports.of.get(name) or {"names": {}})["names"], key=int) if int(v) not in vlans.RESERVED - {1}]
            facts += [("VLANs", ", ".join(map(self._vlan, have[:20])) + (f" and {len(have) - 20} more" if len(have) > 20 else "")), ("VLANs not read", self.vlan_ports.errors.get(name, ""))]
        mine = [l for l in links if name in (l["a"], l["b"])]
        pinned = name in topology.top_tier(layer)
        if info.get("net"):
            actions = []
        elif info.get("inventory"):
            actions = [("Details", lambda: self.open_device.emit(name)), ("SSH", lambda: self.open_ssh.emit(name)),
                       ("Run checks", lambda: self.run_checks.emit([name])), ("Ping", lambda: self.ping.emit(name))]
        elif info.get("many"):
            actions = self._unfolds(info)
        elif info.get("fold"):
            actions = [("Unfold", lambda: self.fold(info["fold"], False))]
        elif info.get("group"):
            actions = self._unfolds(info)
        else:
            actions = [("Add to inventory...", lambda: self._add(name))]
        actions = [a for a in actions if role_ok(a[0])] + self._folds(name, layer)
        if layer == "l3" and any(r["device"] == name for r in self.route_rows):
            actions.append(("Routes", lambda: self.show_routes(name)))
        if len(nodes) > 1 and not (layer == "l3" and name == l3map.INTERNET):      # the internet has no table to start from
            actions.append(("Path to...", lambda: self.ask_path(name, layer)))
        if name != l3map.INTERNET:                                     # it is always on top
            actions.append(("Take off the top tier" if pinned else "Put on the top tier", lambda: self.toggle_top(name, layer)))
        view.card.show_node(name, info, self.roles.get(name, info.get("role", "unknown")), [f for f in facts if f[1]], mine, actions, nodes)
        view._place()

    def ask_path(self, name, layer):
        """Path to...: the next tile that is clicked is the other end."""
        view = self.l2 if layer == "l2" else self.l3
        view.card.show_link(f"Path from {topology.label_of(name, self.drawn[layer][0])}", "Click the tile at the other end.", [])
        view._place()
        self.path_from = (name, layer)

    def show_path(self, a, b, layer):
        """Light up the way between two tiles and list it: by the cables on Layer 2, by the routing tables on Layer 3."""
        view = self.l2 if layer == "l2" else self.l3
        nodes, links = self.drawn[layer]
        called = lambda n: topology.label_of(n, nodes)
        if layer == "l2":
            steps = topology.cables_between(links, a, b)
            sub = f"{len(steps)} link{'s' if len(steps) != 1 else ''}, by the cables" if steps else "No cables that Toner knows of join these two."
            facts = []
            for n, (l, at, to) in enumerate(steps, 1):
                out, into = ("a", "b") if l["a"] == at else ("b", "a")
                ports = "  ⇄  ".join(" ".join(x for x in (called(d), port_text(l, s)) if x) for d, s in ((at, out), (to, into)))
                facts.append((str(n), ports + "".join(f", {x}" for x in ("port down" if l.get("down") else l.get("speed", ""), "wireless" if l.get("wireless") else "", "seen by MAC address" if l.get("mac") else "") if x)))
            view.light_path({a, b} | {n for _l, *two in steps for n in two}, [l for l, _a, _b in steps])
        else:
            steps, end, over = l3map.between(self.route_rows, self.l3rows, nodes, a, b, self.nodes)
            sub = {"arrives": "It arrives, by the routing tables", "leaves": "It leaves to a router Toner can't ask" if b != l3map.INTERNET else "By the routing tables", "dropped": "It is dropped",
                   "no route": "The last router has no route to it", "loop": "A routing loop: it comes back", "no table": f"Toner has no routing table for {called(a)}.",
                   "no address": f"Toner knows no address of {called(b)}."}[end]
            facts = [(db.label(d), "no route" if r is None else ("its own network " if r["source"] in l3map.HERE else f"to {r['next']}" + (f" over {r['interface']}" if r["interface"] else "") + " by ") + r["dest"]
                      + ("" if r["source"] in l3map.HERE else f" ({r['source']})")) for d, r in steps]
            view.light_path(over or {a, b})
        self.on_path = layer
        view.card.show_link(f"{called(a)}  ⇄  {called(b)}" if layer == "l2" else f"{called(a)}  →  {called(b)}", sub, facts)
        view._place()

    def _net_facts(self, info):
        """What the card of a network says: its addresses, its routers, and the devices known to be in it."""
        here = l3map.devices_in(info["subnet"], self.nodes) if info["role"] != "internet" else []
        routers = {a for _d, a, _i in info["routers"]}
        inside = [f"{topology.label_of(n, self.nodes)} ({a})" for a, n in here if a not in routers]
        return [("VLAN", info["vlan"]), ("Addresses", ", ".join(x for x in (info["subnet"], *info["also"]) if x)),
                ("Router" if len(info["routers"]) == 1 else "Routers", ", ".join(f"{db.label(d)} {a}".strip() for d, a, _i in info["routers"])),
                ("Networks", ", ".join(info["holds"][:30]) + (" …" if len(info["holds"]) > 30 else "")),
                (f"{len(inside)} device{'s' if len(inside) != 1 else ''}", ", ".join(inside[:20]) + (" …" if len(inside) > 20 else ""))]

    def toggle_top(self, name, layer):
        top = topology.top_tier(layer)
        top ^= {name}
        topology.pin_top(top, layer)
        self.layout_mode.set("tiers")
        self.redraw()

    def _add(self, name):
        info = self._info(name)
        self.add_device.emit({"name": info.get("said") or name, "host": info.get("addr", ""), "vendor": topology.guess_vendor(self._desc(name))})

    def node_actions(self, name, layer="l2"):
        """[(label, what it does)] for a tile's right-click: the inventory's device actions, the map's own, or Add to inventory."""
        info = self._info(name)
        pinned = name in topology.top_tier(layer)
        tier = ("Take off the top tier" if pinned else "Put on the top tier", lambda: self.toggle_top(name, layer))
        noted = [] if viewonly.looking() or info.get("net") or info.get("group") and not info.get("fold") else [("Note...", lambda: self.edit_note(on=name))]
        if noted and layer == "l2" and not info.get("group"):
            noted.insert(0, ("Add a link...", lambda: self.edit_link({"a": name})))
        if info.get("fold"):
            return [("Unfold", lambda: self.fold(info["fold"], False)), ("Details...", lambda: self.select(name, layer)), *noted, tier]
        if info.get("inventory"):
            dev = next((d for d in db.list_devices() if d["key"] == name), None) or {}
            groups = [f"{k}: {v}" for k, v in (("Folder", db.path_of(dev) if dev else ""), ("Location", dev.get("location"))) if v]
            noted += [(f"Fold {x.partition(': ')[0].lower()} {x.partition(': ')[2]}", lambda x=x: self.fold(x, True)) for x in groups]
            return [a for a in [("Details...", lambda: self.open_device.emit(name)), ("Edit...", lambda: self.inventory_action.emit("edit", name)),
                    ("Open SSH session", lambda: self.open_ssh.emit(name)), ("Run Checks", lambda: self.run_checks.emit([name])),
                    ("Scan for vulnerabilities", lambda: self.inventory_action.emit("scan", name)),
                    ("Edit tags, folder, profile...", lambda: self.inventory_action.emit("tags", name)), ("Ping", lambda: self.ping.emit(name)), *noted, *self._folds(name, layer), tier,
                    ("Delete...", lambda: self.inventory_action.emit("delete", name))] if role_ok(a[0])]
        if info.get("many"):
            return [("Details...", lambda: self.select(name, layer)), *self._unfolds(info), *self._folds(name, layer), tier]
        if info.get("group"):
            return [*self._unfolds(info), tier]
        if info.get("net"):
            return [("Details...", lambda: self.select(name, layer))] + ([tier] if name != l3map.INTERNET else [])
        return [*([] if info.get("own") else [("Add to inventory...", lambda: self._add(name))]), *noted, *self._folds(name, layer), tier]

    def node_menu(self, name, pos, layer="l2"):
        self._menu(self.node_actions(name, layer), pos)

    def _menu(self, actions, pos):
        menu = QMenu(self)
        for label, fn in actions:
            if label == "Delete...":
                menu.addSeparator()
            menu.addAction(label.replace("&", "&&"), fn)
        menu.exec(pos)

    # ---------------------------------------------------------------- one group of endpoints, virtual machines or Wi-Fi clients
    def turn(self, key):
        """Unfold a group that is one tile, or fold it again; the others stay as they are. The card that comes up has the way back."""
        self.turned ^= {key}
        self.path_from = None
        self.redraw()
        nodes = self.drawn["l2"][0]
        name = key[0] if key in self.opened else next((n for n, info in nodes.items() if info.get("set") == key), None)
        if name in nodes:                                              # not where its host is in a folded folder
            self.l2.boxes[name].setSelected(True)
            self.select(name, "l2")

    def _unfolds(self, info):
        key = info.get("set")
        return [("Unfold", lambda *_: self.turn(key))] if key and key not in self.opened else []

    def _folds(self, name, layer):
        """What is drawn one by one under this tile, or together with it, to fold again."""
        return [(f"Fold {what}", lambda *_, key=key: self.turn(key)) for key, (what, members) in self.opened.items() if name == key[0] or name in members] if layer == "l2" else []

    # ---------------------------------------------------------------- folded folders and locations
    def fold(self, label, on):
        """Draw a folder or a location as one tile, or its devices again."""
        fold.set_one(label, on)
        self.redraw()

    def _list_folds(self):
        """The folders and locations with a device on a map, each to tick."""
        menu, on = self.fold_menu, set(fold.folded())
        menu.clear()
        here = {n for nodes, _links in self.whole.values() for n in nodes}
        there = fold.choices([d for d in db.list_devices() if d["key"] in here])
        if not there:
            menu.addAction("No device on the map is in a folder or has a location").setEnabled(False)
            return
        menu.addAction("Unfold all", lambda: (fold.set_folded([]), self.redraw())).setEnabled(bool(on & {x for x, _n in there}))
        for kind in fold.KINDS:
            some = [(x, n) for x, n in there if x.startswith(f"{kind}: ")]
            if some:
                menu.addSection(f"{kind}s")
            for x, n in some:
                act = menu.addAction(f"{x.partition(': ')[2]}  ({n})".replace("&", "&&"))
                act.setCheckable(True)
                act.setChecked(x in on)
                act.triggered.connect(lambda ticked, x=x: self.fold(x, ticked))

    # ---------------------------------------------------------------- links and notes added by hand
    def view_notes(self, layer):
        return byhand.notes_on(self.hand["notes"], self.drawn[layer][0])

    def edit_link(self, link=None):
        """The window for a link: a new one (perhaps with its first end), or one that was added."""
        if viewonly.refused(self):
            return
        nodes = {n: info for n, info in self.whole["l2"][0].items() if not info.get("group")}
        places = {**{d["key"]: db.label(d["key"]) for d in db.list_devices()}, **{n: topology.label_of(n, nodes) for n in nodes}}
        if HandLinkDialog(sorted(((text, n) for n, text in places.items()), key=lambda x: x[0].lower()), link, self).exec():
            self.tab_l2.setChecked(True)
            self.redraw()

    def edit_note(self, note=None, on="", layer=None, at=None):
        """The window for a note: about a tile (on), or one that stands on the map: where the person clicked, else in the middle of what is shown."""
        if viewonly.refused(self):
            return
        if on:
            said = ask_note(self, topology.label_of(on, self.drawn["l2"][0] if on in self.drawn["l2"][0] else self.drawn["l3"][0]), next((n["text"] for n in self.hand["notes"] if n.get("on") == on), ""))
            if said is not None:
                byhand.note_on(on, said)
        else:
            said = ask_note(self, "", (note or {}).get("text", ""))
            if said is not None:
                if not note:
                    layer = layer or ("l3" if self.tab_l3.isChecked() else "l2")
                    view = self.l2 if layer == "l2" else self.l3
                    at = at or view.mapToScene(view.viewport().rect().center())
                    note = {"layer": layer, "x": round(at.x(), 1), "y": round(at.y(), 1)}
                    (self.tab_l2 if layer == "l2" else self.tab_l3).setChecked(True)
                byhand.save_note({**note, "text": said})
        self.redraw()

    def remove_by_hand(self, id_):
        if not viewonly.refused(self):
            byhand.remove(id_)
            self.redraw()

    FILTERS = {"png": "PNG image (*.png)", "svg": "SVG drawing (*.svg)", "drawio": "Draw.io diagram (*.drawio)", "vsdx": "Visio drawing (*.vsdx)"}

    def diagram(self, view=None):
        """The map as the export writers take it: (tiles, links) in pixels, top-left corners, the colours and dashes as drawn (core/topoexport.py)."""
        view = view or (self.l3 if self.tab_l3.isChecked() else self.l2)
        tiles, links = [], []
        for name, it in view.boxes.items():
            tiles.append({"id": name, "label": it.caption, "sub": it.sub or "", "x": it.pos().x() - TILE / 2, "y": it.pos().y() - TILE / 2,
                          "w": float(TILE), "h": float(TILE), "beside": it._w,
                          "colour": topology.ROLE_COLORS.get(it.role, topology.ROLE_COLORS["unknown"])})
        for e in view.lines:
            l = e.link
            if l.get("net"):
                label_a, label_b = l["label"], l["far"]
            elif view.layer == "l3":
                label_a, label_b = l.get("protocol", "") or "", (l.get("state", "") + (f" AS {l['as']}" if l.get("as") else "")).strip()
            else:
                label_a, label_b = port_text(l, "a"), port_text(l, "b")
            pen = e._pen()
            links.append({"a": e.a.name, "b": e.b.name, "label_a": label_a, "label_b": label_b, "colour": pen.color().name(),
                          "dashed": pen.style() != Qt.PenStyle.SolidLine, "dotted": pen.style() == Qt.PenStyle.DotLine, "width": 4 if l.get("channel") or e.vlan and pen.widthF() > 3 else 2,
                          "points": [(q.x(), q.y()) for q in e.points], "marks": [(text, box.center().x(), box.center().y()) for text, box in e.labels] + ([("!", e.flag.x(), e.flag.y())] if e.flag else [])})
        for it in view.notes:                                          # a note is a box with its text in it
            tiles.append({"id": f"note {it.note['id']}", "label": it.text, "sub": "", "x": it.pos().x(), "y": it.pos().y(), "w": it.size[0], "h": it.size[1], "beside": 0, "colour": "#7A6620"})
        min_x = min((tl["x"] for tl in tiles), default=0)
        min_y = min((tl["y"] for tl in tiles), default=0)
        for tl in tiles:                                               # the drawing starts at the top-left corner of the page
            tl["x"] -= min_x
            tl["y"] -= min_y
        for l in links:
            l["points"] = [(x - min_x, y - min_y) for x, y in l["points"]]
            l["marks"] = [(text, x - min_x, y - min_y) for text, x, y in l["marks"]]
        return tiles, links

    def save_shared(self, kind):
        """A copy without what says whose network it is or how to reach it from outside (core/shareable.py)."""
        from core.shareable import Share
        share = Share([*self.nodes, *self.nodes3, *self.by_mac[0], *(d["name"] for d in db.list_devices()), *(g["name"] for r in self.guests for g in r["guests"]), *(h[x] for h in self.hand["links"] for x in "ab")])
        if kind == "csv":
            rows = [tuple(share.text(x) for x in r) for r in self._table_rows()]
            if not rows:
                toast(self, "Nothing to save yet. Discover neighbours first.")
                return
            path = self._save_csv("topology-links-to-share.csv", LINK_COLS, rows)
        else:
            path = self.save_picture(kind, share)
        if path:
            toast(self, f"Saved to {path}. " + (f"Taken out: {share.said()}. " if share.said() else "There were no public addresses or domain names in it. ") + "Device names, Wi-Fi names and private addresses are still there.")

    def save_picture(self, kind, share=None):
        """The map as it is shown, to a file; its path. `share`: what takes out of every text what others should not see."""
        view = self.l3 if self.tab_l3.isChecked() else self.l2
        if not view.boxes and not view.notes:
            toast(self, "Nothing to save yet. Discover neighbours first.")
            return ""
        path, _ = QFileDialog.getSaveFileName(self, "Save as", f"topology-{view.layer}{'-to-share' if share else ''}.{kind}", self.FILTERS.get(kind, self.FILTERS["png"]))
        if not path:
            return ""
        was = [(it, it.caption, it.sub) for it in view.boxes.values()], [(e, e.labels) for e in view.lines]
        slips = [(it, it.text) for it in view.notes]
        try:
            if share:
                for it, caption, sub in was[0]:
                    it.caption, it.sub = share.text(caption), share.text(sub)
                for it, text in slips:
                    it.text = share.text(text)
                for e, labels in was[1]:
                    e.labels = [(share.text(text), box) for text, box in labels]
            self._write_picture(view, kind, path, share)
        finally:
            for it, caption, sub in was[0]:
                it.caption, it.sub = caption, sub
            for it, text in slips:
                it.text = text
            for e, labels in was[1]:
                e.labels = labels
        return path

    def _write_picture(self, view, kind, path, share=None):
        if kind in ("drawio", "vsdx"):
            from core import topoexport
            tiles, links = self.diagram(view)
            if share:
                links = [{**l, "label_a": share.text(l["label_a"]), "label_b": share.text(l["label_b"])} for l in links]
            name = "Layer 3" if view.layer == "l3" else "Layer 2"
            if kind == "drawio":
                with open(path, "w", encoding="utf-8") as f:
                    f.write(topoexport.drawio_xml(name, tiles, links))
            else:
                with open(path, "wb") as f:
                    f.write(topoexport.vsdx_bytes(name, tiles, links))
            if not share:
                toast(self, f"Saved {len(tiles)} tiles and {len(links)} links to {path}")
            return
        sc = view.scene()
        if kind == "svg":
            from PySide6.QtSvg import QSvgGenerator
            from PySide6.QtCore import QSize
            g = QSvgGenerator()
            g.setFileName(path)
            g.setSize(QSize(int(sc.sceneRect().width()), int(sc.sceneRect().height())))
            g.setViewBox(sc.sceneRect())
            p = QPainter(g)
            sc.render(p)
            p.end()
            return
        from PySide6.QtGui import QImage
        img = QImage(int(sc.sceneRect().width() * 2), int(sc.sceneRect().height() * 2), QImage.Format.Format_ARGB32)
        img.fill(QColor(_t().get("bg", "#ffffff")))
        p = QPainter(img)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        sc.render(p)
        p.end()
        img.save(path)

    def download_csv(self):
        rows = self._table_rows()
        if not rows:
            toast(self, "Nothing to save yet. Discover neighbours first.")
            return
        self._save_csv("topology-links.csv", LINK_COLS, rows)

    def shutdown(self):
        if self.worker:
            self.worker.wait(5000)
