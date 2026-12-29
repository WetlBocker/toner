"""Application look: Light, Dark or System, plus Contrast, Motion and Text size -> tokens -> palette + one stylesheet.

The colours and the maths on them live in ui/themes.py. This module adds what Qt needs: the derived colours (hover row, selected row,
soft accent), the shapes, spacing and type sizes (SHAPE, TYPE), the palette and the stylesheet, and `current()` for widgets that
paint themselves."""
import gc, json, math, os
from PySide6.QtCore import QEvent, QObject, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QPainterPath, QPalette, QRegion
from PySide6.QtWidgets import QApplication, QMenu, QProxyStyle, QWidget
from ui import icons, themes, watch, winlook
from core import quiet

BASE_POINT_SIZE = 10.5           # the text size when Settings says "default": 14 px, Windows 11's body text
LOOK_KEYS = tuple(themes.DEFAULT_LOOK)
_current = {}


class MenuShaper(QObject):
    """Clips a menu's window to the rounded shape its stylesheet draws, each time it is sized: without this the window shows as a
    square patch past each rounded corner (a see-through window helps where Windows honours it; the clip holds everywhere)."""

    def eventFilter(self, menu, event):
        if event.type() in (QEvent.Type.Resize, QEvent.Type.Show) and isinstance(menu, QMenu):
            r = int(_current.get("r_menu", 8) or 0)
            path = QPainterPath()
            path.addRoundedRect(QRectF(menu.rect()), r, r)
            menu.setMask(QRegion(path.toFillPolygon().toPolygon()))
        return False


class RoundedMenus(QProxyStyle):
    """Fusion, with every menu given a see-through window and clipped to its rounded shape: the stylesheet rounds a menu's corners,
    and without this the window behind it shows as a square patch at each corner. Every widget gets Toner's event filters here too
    (ui.watch)."""

    def __init__(self, base):
        super().__init__(base)
        self.shaper = MenuShaper(self)

    def polish(self, what):
        if isinstance(what, QMenu):
            what.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
            what.setWindowFlag(Qt.WindowType.NoDropShadowWindowHint, True)
            what.removeEventFilter(self.shaper)
            what.installEventFilter(self.shaper)
        if isinstance(what, QWidget):
            watch.polished(what)
        return super().polish(what)

# ---- shape and spacing, on a 4 px grid: controls have 4 px corners and are 32 px high; cards, lists, menus have 8 px corners
SHAPE = dict(r_btn=4, r_input=4, r_nav=4, r_item=4, r_check=4, r_card=8, r_list=8, r_menu=8, r_chip=11, r_bar=4,
             pad_btn="3px 12px", pad_input="3px 10px", pad_text="8px", pad_row="8px 8px", pad_cell="6px 8px",
             pad_header="8px 8px", pad_menu="7px 24px 7px 12px", pad_tab="8px 12px", check_px=16, radio_px=16)
# ---- the grid everything is laid out on (ui/kit.py): around a page, between and inside cards, between lines and between controls
SPACE = dict(page=24, gap=16, card=16, row=12, control=8, half=4, list_row=36)
# ---- type: each size as a share of the body text, so Text size moves them all (at 14 px: title 20, brand 16, caption 12)
TYPE = dict(title_pt=20 / 14, brand_pt=16 / 14, hint_pt=16 / 14, caption_pt=12 / 14)


def tokens(look=None, ctx=None, points=BASE_POINT_SIZE):
    """The colour, shape and type tokens for a look: {theme, motion, contrast} (see themes.DEFAULT_LOOK), or a theme's name alone.
    ctx is what Windows says (see context); points is the body text's size."""
    if not isinstance(look, dict):
        look = dict(themes.DEFAULT_LOOK, theme=look or themes.SYSTEM)
    t = themes.resolve(look, ctx)
    dark = t["dark"]
    t["accent_soft"] = themes.rgba(t["accent"], 0.18 if dark else 0.12)
    # the selected row of a list or table: the accent mixed into the surface as one opaque colour (a see-through one is painted twice on a
    # table row and comes out too strong)
    t["select"] = themes.mix(t["surface"], t["accent"], 0.18 if dark else 0.11)
    # colours that must read, whatever the accent and contrast: a field's edge 3:1 (4:1 as it comes), accent text 4.5:1 (on the panel and on
    # its own tint). The focus ring is the text colour, as in Windows 11.
    t["edge"] = themes.reach(t["border"], t["text"], [t["input"], t["surface"], t["bg"]], 3.3)
    t["ring"] = t["text"]
    t["accent_ink"] = themes.reach(t["accent"], t["text"], [t["surface"], t["bg"], themes.mix(t["surface"], t["accent"], 0.18 if dark else 0.12)], 4.5)
    t["row_hover"] = themes.mix(t["surface"], t["hover"], 0.5)        # a row under the mouse: half the hover colour, so it never looks selected
    t["nav_hover"] = themes.mix(t["bg"], t["text"], 0.05)             # rows that lie on the page itself (the sidebar, a page list)
    t["nav_on"] = themes.mix(t["bg"], t["text"], 0.09)
    t["pressed"] = themes.mix(t["surface"], t["surface2"], 0.6)
    for kind, ink in (("info", "accent"), ("ok", "ok"), ("warn", "warn"), ("fail", "fail")):      # a message bar's ground, and a danger button's under the mouse
        t[kind + "_soft"] = themes.mix(t["surface"], t[ink], 0.10)
        t[kind + "_line"] = themes.mix(t["surface"], t[ink], 0.35)
    t["fail_text"] = max(("#ffffff", "#000000"), key=lambda c: themes.contrast(c, t["fail"]))
    t["fail_hover"] = themes.mix(t["fail"], "#ffffff" if dark else "#000000", 0.12)
    t["chev_down"] = icons.png_path("chev-down", t["muted"])
    t["chev_on"] = icons.png_path("chev-down", t["accent_text"])
    t["check"] = icons.png_path("check", t["accent_text"])
    t["check_some"] = icons.png_path("minus", t["accent_text"])
    t["chev_right"] = icons.png_path("chev-right", t["muted"], 12)      # (12: a tree draws them at their own size)
    t["chev_open"] = icons.png_path("chev-down", t["muted"], 12)
    t["tab_close"] = icons.png_path("close", t["muted"], 20)
    t["tab_close_on"] = icons.png_path("close", t["text"], 20)
    t["chev_up"] = icons.png_path("chev-up", t["muted"])
    t.update(SHAPE)
    t.update({k: round(points * share, 1) for k, share in TYPE.items()})
    t["ctl"] = max(24, math.ceil(points * 96 / 72 * 1.4) + 4)          # the inside of a button or box: 24 px (32 with its edges), more when large text needs
    t["ctl_less"], t["ctl_spin"], t["ctl_bare"] = t["ctl"] - 3, t["ctl"] - 1, t["ctl"] - 4    # it; room for Windows' font, whose lines are taller
    return t


def palette(t):
    p = QPalette()
    c = QColor
    roles = {
        QPalette.ColorRole.Window: c(t["bg"]), QPalette.ColorRole.WindowText: c(t["text"]),
        QPalette.ColorRole.Base: c(t["surface"]), QPalette.ColorRole.AlternateBase: c(t["surface2"]),
        QPalette.ColorRole.Text: c(t["text"]), QPalette.ColorRole.Button: c(t["surface"]),
        QPalette.ColorRole.ButtonText: c(t["text"]), QPalette.ColorRole.BrightText: c(t["fail"]),
        QPalette.ColorRole.Highlight: c(t["accent"]), QPalette.ColorRole.HighlightedText: c(t["accent_text"]),
        QPalette.ColorRole.ToolTipBase: c(t["surface2"]), QPalette.ColorRole.ToolTipText: c(t["text"]),
        QPalette.ColorRole.PlaceholderText: c(t["muted"]), QPalette.ColorRole.Link: c(t["accent_ink"]),
        QPalette.ColorRole.Mid: c(t["border"]), QPalette.ColorRole.Midlight: c(t["hover"]),
        QPalette.ColorRole.Dark: c(t["border"]), QPalette.ColorRole.Light: c(t["surface"]),
    }
    for role, col in roles.items():
        p.setColor(role, col)
    for role in (QPalette.ColorRole.Text, QPalette.ColorRole.ButtonText, QPalette.ColorRole.WindowText):
        p.setColor(QPalette.ColorGroup.Disabled, role, c(t["muted"]))
    p.setColor(QPalette.ColorRole.Accent, c(t["accent"]))
    return p


def _ring_padding(pad):
    """A control's padding with a pixel less on each side, for the 2px ring it has while focused (so it keeps its size)."""
    return " ".join(f"{max(0, int(v[:-2]) - 1)}px" for v in pad.split())


def stylesheet(t):
    t = {**t, "pad_ring": _ring_padding(t["pad_btn"]), "pad_input_ring": _ring_padding(t["pad_input"]), "pad_text_ring": _ring_padding(t["pad_text"])}
    return """
* { outline: 0; }
QToolTip { background: %(surface2)s; color: %(text)s; border: 1px solid %(border)s; padding: 5px 8px; }

/* ---- buttons: main (primary, or a dialog's default), standard, quiet (ghost, flat), danger ---- */
QPushButton, QToolButton {
    background: %(surface)s; color: %(text)s; border: 1px solid %(border)s; border-radius: %(r_btn)spx;
    padding: %(pad_btn)s; min-height: %(ctl)spx;
}
QToolButton { min-height: %(ctl_less)spx; }                 /* (Qt gives it 3 px more than the rest) */
QPushButton:hover, QToolButton:hover { background: %(hover)s; }
QPushButton:pressed, QToolButton:pressed { background: %(pressed)s; color: %(muted)s; }
QPushButton:disabled, QToolButton:disabled { color: %(muted)s; background: transparent; border-color: %(border)s; }
QPushButton[primary="true"], QToolButton[primary="true"], QPushButton:default {
    background: %(accent)s; color: %(accent_text)s; border: 1px solid %(accent)s;
}
QPushButton[primary="true"], QToolButton[primary="true"] { font-weight: 600; }
/* (only a button marked primary is bold: a dialog makes a button its default after sizing it, so bold text there would not fit) */
QPushButton[primary="true"]:hover, QToolButton[primary="true"]:hover, QPushButton:default:hover { background: %(accent_hover)s; border-color: %(accent_hover)s; }
QPushButton[primary="true"]:pressed, QToolButton[primary="true"]:pressed, QPushButton:default:pressed { background: %(accent_pressed)s; border-color: %(accent_pressed)s; }
QPushButton[primary="true"]:disabled, QToolButton[primary="true"]:disabled, QPushButton:default:disabled { background: %(surface2)s; color: %(muted)s; border-color: %(border)s; }
QPushButton:checked { background: %(accent_soft)s; border-color: %(accent)s; }
QPushButton[segment="true"] { padding: 1px 9px; border-radius: 0; background: %(surface2)s; color: %(muted)s; border: 1px solid %(border)s; margin-left: -1px; }
QPushButton[segment="true"]:checked { background: %(surface)s; color: %(text)s; border-bottom: 2px solid %(accent)s; }
QPushButton[flat="true"], QPushButton[ghost="true"] { background: transparent; border-color: transparent; color: %(muted)s; }
QPushButton[ghost="true"]:hover { background: %(hover)s; color: %(text)s; }
QPushButton[ghost="true"]:pressed { background: %(pressed)s; }
/* the buttons on a row of a list */
QPushButton[inrow="true"], QPushButton[inrow="true"][kbfocus="true"] { padding: 0 7px; min-height: 0; }
QPushButton[inrow="true"][ghost="true"] { padding: 0 2px; font-weight: 700; }
QPushButton[outline="true"] { background: transparent; }
QPushButton[danger="true"] { background: %(surface)s; color: %(fail)s; border: 1px solid %(fail)s; }
QPushButton[danger="true"]:hover { background: %(fail_soft)s; color: %(fail)s; border-color: %(fail)s; }
QPushButton[danger="true"]:default { background: %(fail)s; color: %(fail_text)s; border-color: %(fail)s; }
QPushButton[danger="true"]:default:hover, QPushButton[danger="true"]:default:pressed { background: %(fail_hover)s; color: %(fail_text)s; border-color: %(fail_hover)s; }
QPushButton[danger="true"]:disabled, QPushButton[danger="true"]:default:disabled { background: transparent; color: %(muted)s; border-color: %(border)s; }
QToolButton[popupMode="2"] { padding-right: 26px; }
/* the focus ring: 2 px in the text colour, when the keyboard brought the focus (ui.widgets.KeyboardAccess); the padding gives the pixel
   back, so nothing moves */
QPushButton[kbfocus="true"], QPushButton[primary="true"][kbfocus="true"], QPushButton:default[kbfocus="true"], QPushButton[ghost="true"][kbfocus="true"],
QPushButton[flat="true"][kbfocus="true"], QPushButton[outline="true"][kbfocus="true"], QPushButton[danger="true"][kbfocus="true"],
QToolButton[kbfocus="true"], QToolButton[primary="true"][kbfocus="true"] { border: 2px solid %(ring)s; padding: %(pad_ring)s; }
QPushButton[segment="true"][kbfocus="true"] { border: 2px solid %(ring)s; padding: 0 8px; }
QToolButton[popupMode="2"][kbfocus="true"] { padding-right: 25px; }
/* the funnel that filters a list: its icon says it opens a menu, so it has no arrow and is as wide as it is high */
QToolButton[funnel="true"], QToolButton[funnel="true"][kbfocus="true"] { padding-left: 7px; padding-right: 7px; min-width: 16px; }
QToolButton[funnel="true"]::menu-indicator { image: none; width: 0; }
QToolButton[primary="true"]::menu-indicator, QPushButton[primary="true"]::menu-indicator { image: url(%(chev_on)s); }
QToolButton::menu-indicator { image: url(%(chev_down)s); subcontrol-origin: padding; subcontrol-position: center right; right: 8px; width: 12px; height: 12px; }

/* ---- inputs ---- */
QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QDoubleSpinBox, QComboBox, QAbstractSpinBox {
    background: %(input)s; color: %(text)s; border: 1px solid %(edge)s; border-radius: %(r_input)spx;
    padding: %(pad_input)s; min-height: %(ctl)spx; selection-background-color: %(accent)s; selection-color: %(accent_text)s;
}
QLineEdit QToolButton { background: transparent; border: 0; padding: 0; margin: 0; min-height: 0; }     /* the clear "X": sized to its icon, so it centres */
QPlainTextEdit, QTextEdit { padding: %(pad_text)s; }
QLineEdit[asText="true"], QLineEdit[asText="true"]:hover, QLineEdit[asText="true"]:focus { background: transparent; border: 0; padding: 0; min-height: 0; }
QLineEdit:hover, QSpinBox:hover, QDoubleSpinBox:hover, QComboBox:hover { background: %(hover)s; }
QLineEdit:focus, QSpinBox:focus, QDoubleSpinBox:focus, QComboBox:focus { background: %(input)s; border: 2px solid %(ring)s; padding: %(pad_input_ring)s; }
/* text to read, not to type in, is framed as a card is */
QPlainTextEdit[readOnly="true"], QTextEdit[readOnly="true"] { border-color: %(border)s; }
QTextEdit[bare="true"], QTextEdit[bare="true"]:focus { background: transparent; border: 0; padding: 0; }      /* (it stands in a card) */
QPlainTextEdit:focus, QTextEdit:focus { border: 2px solid %(ring)s; padding: %(pad_text_ring)s; }
QLineEdit:disabled, QSpinBox:disabled, QDoubleSpinBox:disabled, QComboBox:disabled { color: %(muted)s; background: %(bg)s; border-color: %(border)s; }
/* (combobox-popup 0: the list opens under the box, with ten rows and a scroll bar when it has more. Else Qt opens it over the box, as high as the
   screen when it is long, and 2 px short of its rows when the box has the focus ring) */
QComboBox { padding-right: 26px; combobox-popup: 0; }
QComboBox:focus { padding-right: 25px; }
QComboBox::drop-down, QDateTimeEdit::drop-down { border: 0; width: 26px; subcontrol-origin: padding; subcontrol-position: center right; }
QComboBox::down-arrow, QDateTimeEdit::down-arrow { image: url(%(chev_down)s); width: 12px; height: 12px; }
QComboBox QAbstractItemView {
    background: %(surface)s; border: 1px solid %(border)s; border-radius: %(r_menu)spx; padding: 4px;
    selection-background-color: %(accent_soft)s; selection-color: %(text)s; outline: 0;
}
/* (Qt gives a number box 2 px more than the rest: off its padding. No max-height here: a table takes that for the most its row may be) */
QAbstractSpinBox { padding-top: 2px; padding-bottom: 2px; min-height: %(ctl_spin)spx; }
QAbstractSpinBox:focus { padding-top: 1px; padding-bottom: 1px; }
QSpinBox, QDoubleSpinBox { padding-right: 24px; min-width: 70px; max-width: 170px; }
QSpinBox[inForm="true"], QDoubleSpinBox[inForm="true"] { max-width: 9999px; }
QSpinBox:focus, QDoubleSpinBox:focus { padding-right: 23px; }
QSpinBox[incell="true"], QDoubleSpinBox[incell="true"] { padding-left: 6px; padding-right: 3px; }
QSpinBox[incell="true"]:focus, QDoubleSpinBox[incell="true"]:focus { padding-left: 5px; padding-right: 2px; }
QSpinBox::up-button, QDoubleSpinBox::up-button { subcontrol-origin: border; subcontrol-position: top right; width: 22px; border: 0; background: transparent; margin-top: 2px; }
QSpinBox::down-button, QDoubleSpinBox::down-button { subcontrol-origin: border; subcontrol-position: bottom right; width: 22px; border: 0; background: transparent; margin-bottom: 2px; }
QSpinBox::up-arrow, QDoubleSpinBox::up-arrow { image: url(%(chev_up)s); width: 10px; height: 10px; }
QSpinBox::down-arrow, QDoubleSpinBox::down-arrow { image: url(%(chev_down)s); width: 10px; height: 10px; }
QSpinBox::up-button:hover, QSpinBox::down-button:hover, QDoubleSpinBox::up-button:hover, QDoubleSpinBox::down-button:hover { background: %(hover)s; border-radius: 4px; }
/* a number box with common values to pick from (ui/settings_base.py offer): one arrow, as a drop-down has */
QSpinBox[choices="true"]::up-button, QDoubleSpinBox[choices="true"]::up-button { width: 0; height: 0; margin: 0; }
QSpinBox[choices="true"]::up-arrow, QDoubleSpinBox[choices="true"]::up-arrow { image: none; width: 0; height: 0; }
QSpinBox[choices="true"]::down-button, QDoubleSpinBox[choices="true"]::down-button { subcontrol-origin: padding; subcontrol-position: center right; width: 24px; margin: 0; }
QSpinBox[choices="true"]::down-button:hover, QDoubleSpinBox[choices="true"]::down-button:hover { background: transparent; }
QSpinBox[choices="true"]::down-arrow, QDoubleSpinBox[choices="true"]::down-arrow { width: 12px; height: 12px; }

/* ---- check boxes ---- */
QCheckBox { spacing: 8px; }
QCheckBox::indicator { width: %(check_px)spx; height: %(check_px)spx; border: 1px solid %(edge)s; border-radius: %(r_check)spx; background: %(input)s; }
QCheckBox::indicator:hover { border-color: %(accent)s; }
QCheckBox::indicator:checked { background: %(accent)s; border-color: %(accent)s; image: url(%(check)s); }
QCheckBox::indicator:pressed { background: %(pressed)s; }
QCheckBox::indicator:checked:hover { background: %(accent_hover)s; border-color: %(accent_hover)s; }
QCheckBox[kbfocus="true"]::indicator, QCheckBox[kbfocus="true"]::indicator:checked { width: 14px; height: 14px; border: 2px solid %(ring)s; }
QCheckBox::indicator:disabled { border-color: %(scroll)s; background: %(bg)s; }
QRadioButton { spacing: 8px; }
QRadioButton::indicator { width: %(radio_px)spx; height: %(radio_px)spx; border: 1px solid %(edge)s; border-radius: 8px; background: %(input)s; }
QRadioButton::indicator:hover { border-color: %(accent)s; }
QRadioButton::indicator:checked { border-color: %(accent)s; background: qradialgradient(cx:0.5, cy:0.5, radius:0.5, fx:0.5, fy:0.5, stop:0 %(accent)s, stop:0.42 %(accent)s, stop:0.5 %(input)s, stop:1 %(input)s); }
QRadioButton[kbfocus="true"]::indicator, QRadioButton[kbfocus="true"]::indicator:checked { width: 14px; height: 14px; border: 2px solid %(ring)s; }
QRadioButton::indicator:disabled { border-color: %(scroll)s; background: %(bg)s; }
QListView::indicator, QTreeView::indicator, QTableView::indicator { width: %(check_px)spx; height: %(check_px)spx; border: 1px solid %(edge)s; border-radius: %(r_check)spx; background: %(input)s; }
QListView::indicator:hover, QTreeView::indicator:hover, QTableView::indicator:hover { border-color: %(accent)s; }
QListView::indicator:checked, QTreeView::indicator:checked, QTableView::indicator:checked { background: %(accent)s; border-color: %(accent)s; image: url(%(check)s); }
QTreeView::indicator:indeterminate { background: %(accent)s; border-color: %(accent)s; image: url(%(check_some)s); }

/* ---- lists, tables, trees ---- */
QTreeView, QTableView, QListView, QTreeWidget, QTableWidget, QListWidget {
    background: %(surface)s; alternate-background-color: %(surface)s; border: 1px solid %(border)s; border-radius: %(r_list)spx;
    gridline-color: transparent; selection-background-color: %(select)s; selection-color: %(text)s;
}
QTreeView:focus, QTableView:focus, QListView:focus { border-color: %(ring)s; }
QTreeView::item, QTableView::item, QListView::item { padding: %(pad_cell)s; border: 0; }
QTreeView::item, QTableView::item { padding: %(pad_row)s; border-bottom: 1px solid %(border)s; }
/* (a tree's own margin before the names: the same line under each row, and arrows like a drop-down's) */
QTreeView::branch { border-bottom: 1px solid %(border)s; }
QTreeView::branch:hover { background: %(row_hover)s; }
QTreeView::branch:selected { background: %(select)s; }
QTreeView::branch:has-children:closed { image: url(%(chev_right)s); }
QTreeView::branch:has-children:open { image: url(%(chev_open)s); }
QTableView[cellWidgets="true"]::item { padding: 1px 8px; }       /* a box or button in a cell gets what the padding leaves of the row */
QTreeView::item:hover, QTableView::item:hover, QListView::item:hover { background: %(row_hover)s; }
QTreeView::item:selected, QTableView::item:selected, QListView::item:selected {
    background: %(select)s; color: %(text)s;
}
QHeaderView { background: transparent; }
QHeaderView::section {
    background: transparent; color: %(muted)s; border: 0; border-bottom: 1px solid %(border)s;
    padding: %(pad_header)s; font-weight: 600;
}
/* (a see-through header: a painted one squares off the list's rounded top corners) */
QTableCornerButton::section { background: transparent; border: 0; }

/* ---- tabs (nested pages such as Tools) ---- */
QTabWidget::pane { border: 0; }
QTabBar { background: transparent; border-bottom: 1px solid %(border)s; }
/* (the rule under the tabs is the bar's own: a pane border in document mode ran above the tabs, and the chosen tab painted over it) */
QTabBar::tab {
    background: transparent; color: %(muted)s; padding: %(pad_tab)s; margin-right: 2px; border: 0;
    border-bottom: 2px solid transparent;
}
QTabBar::tab:hover { color: %(text)s; }
QTabBar::tab:focus { color: %(accent_ink)s; }
QTabBar::tab:selected { color: %(text)s; border-bottom: 2px solid %(accent)s; font-weight: 600; }
QTabBar::close-button { image: url(%(tab_close)s); subcontrol-position: right; border-radius: %(r_input)spx; width: 20px; height: 20px; margin: 0 4px 0 0; }
QTabBar::close-button:hover { image: url(%(tab_close_on)s); background: %(hover)s; }
QTabBar::close-button:pressed { background: %(pressed)s; }

/* views of one page that are not tabs of one widget (kit.ViewSwitch): they look like tabs */
QPushButton[view="true"] {
    background: transparent; color: %(muted)s; padding: %(pad_tab)s; margin-right: 2px; border: 0; border-radius: 0;
    border-bottom: 2px solid transparent;
}
QPushButton[view="true"]:hover { color: %(text)s; }
QPushButton[view="true"]:checked { color: %(text)s; border-bottom: 2px solid %(accent)s; font-weight: 600; }
QPushButton[view="true"][kbfocus="true"] { color: %(accent_ink)s; }

/* ---- group boxes, labels ---- */
QGroupBox { border: 1px solid %(border)s; border-radius: %(r_card)spx; margin-top: 16px; padding: 16px 12px 8px 12px; background: transparent; }
QGroupBox::title { subcontrol-origin: margin; left: 12px; padding: 0 6px; color: %(muted)s; font-weight: 600; }
QLabel[muted="true"] { color: %(muted)s; }
QLabel[title="true"] { font-size: %(title_pt)spt; font-weight: 600; }
QLabel[subtitle="true"] { font-size: %(hint_pt)spt; font-weight: 600; }
QLabel[crumb="true"] { font-size: %(title_pt)spt; color: %(muted)s; }
QPushButton[crumb="true"] { font-size: %(title_pt)spt; color: %(muted)s; background: transparent; border: 0; padding: 0; min-height: 0; text-align: left; }
QPushButton[crumb="true"]:hover:enabled { color: %(text)s; text-decoration: underline; }
QPushButton[crumb="true"][kbfocus="true"] { color: %(text)s; border: 2px solid %(ring)s; border-radius: %(r_btn)spx; padding: 0; }
QToolButton[titlemenu="true"] { background: transparent; border: 1px solid transparent; border-radius: %(r_btn)spx; padding: 0 3px; min-height: 0; }
QToolButton[titlemenu="true"] { font-size: %(title_pt)spt; font-weight: 600; qproperty-icon: url(%(chev_down)s); }
QToolButton[titlemenu="true"]:hover { background: %(hover)s; }
QToolButton[titlemenu="true"]:pressed { background: %(pressed)s; }
QToolButton[titlemenu="true"][kbfocus="true"] { border: 2px solid %(ring)s; padding: 0 2px; }
QFrame[flyout="true"] { background: %(surface)s; border: 1px solid %(border)s; border-radius: %(r_menu)spx; }
QLabel[caption="true"] { font-size: %(caption_pt)spt; color: %(muted)s; }
QLabel[caption="true"][error="true"] { color: %(fail)s; }
QLabel[heading="true"] { font-weight: 600; }
QLabel:disabled { color: %(muted)s; }
QLabel[banner="true"] { background: %(surface)s; border: 1px solid %(border)s; border-radius: %(r_card)spx; padding: 8px 12px; }
QLabel[hint="true"] { font-size: %(hint_pt)spt; font-weight: 600; background: transparent; }
QFrame[divider="true"] { background: %(border)s; border: 0; }

/* ---- a message on the page (ui/kit.py InlineMessage) and one over it that goes by itself (ui/toast.py) ---- */
QFrame#message { background: %(info_soft)s; border: 1px solid %(info_line)s; border-radius: %(r_btn)spx; }
QFrame#message[kind="ok"] { background: %(ok_soft)s; border-color: %(ok_line)s; }
QFrame#message[kind="warn"] { background: %(warn_soft)s; border-color: %(warn_line)s; }
QFrame#message[kind="fail"] { background: %(fail_soft)s; border-color: %(fail_line)s; }
QFrame#message QLabel { background: transparent; }
QToolButton[quiet="true"] { background: transparent; border: 1px solid transparent; padding: 3px 5px; }
QToolButton[quiet="true"]:hover { background: %(hover)s; }
QToolButton[quiet="true"]:pressed { background: %(pressed)s; }
QToolButton[quiet="true"][kbfocus="true"] { border: 2px solid %(ring)s; padding: 2px 4px; }
QToolButton[expander="true"] { background: transparent; border: 0; font-weight: 600; padding: 2px 4px; }
QToolButton[expander="true"]:hover { background: %(nav_hover)s; }
QToolButton[expander="true"][kbfocus="true"] { border: 2px solid %(ring)s; padding: 0 2px; }

/* ---- scrollbars ---- */
QScrollBar:vertical { background: transparent; width: 12px; margin: 2px; }
QScrollBar:horizontal { background: transparent; height: 12px; margin: 2px; }
QScrollBar::handle { background: %(scroll)s; border-radius: 4px; min-height: 28px; min-width: 28px; }
QScrollBar::handle:hover { background: %(muted)s; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; background: none; border: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }

/* ---- menus ---- */
QMenu { background: %(surface)s; border: 1px solid %(border)s; border-radius: %(r_menu)spx; padding: 6px; }
QMenu::item { padding: %(pad_menu)s; border-radius: %(r_item)spx; }
QMenu::item:selected { background: %(accent_soft)s; color: %(text)s; }
QMenu::item:disabled { color: %(muted)s; }
QMenu::separator { height: 1px; background: %(border)s; margin: 5px 8px; }

QSplitter::handle { background: transparent; }
/* two panes are as far apart as two cards; the line that shows where to drag appears under the mouse */
QSplitter::handle:horizontal { width: 16px; }
QSplitter::handle:vertical { height: 16px; }
QSplitter::handle:horizontal:hover { background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 transparent, stop:0.42 transparent, stop:0.43 %(scroll)s, stop:0.57 %(scroll)s, stop:0.58 transparent, stop:1 transparent); }
QSplitter::handle:vertical:hover { background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 transparent, stop:0.42 transparent, stop:0.43 %(scroll)s, stop:0.57 %(scroll)s, stop:0.58 transparent, stop:1 transparent); }
QSlider::groove:horizontal { height: 4px; background: %(surface2)s; border-radius: 2px; }
QSlider::sub-page:horizontal { background: %(accent)s; border-radius: 2px; }
QSlider::handle:horizontal { width: 16px; height: 16px; margin: -6px 0; background: %(surface)s; border: 2px solid %(accent)s; border-radius: 8px; }
QSlider::handle:horizontal:hover { background: %(hover)s; }
QProgressBar { background: %(surface2)s; border: 0; border-radius: %(r_bar)spx; height: 8px; text-align: center; }
QProgressBar::chunk { background: %(accent)s; border-radius: %(r_bar)spx; }
QDialog { background: %(bg)s; }

/* ---- dashboard cards ---- */
QFrame[card="true"] { background: %(surface)s; border: 1px solid %(border)s; border-radius: %(r_card)spx; }
QFrame[card="true"] QLabel { background: transparent; border: 0; }
QFrame[card="true"] QTableWidget, QFrame[card="true"] QTreeWidget { border: 1px solid transparent; border-radius: 0; background: transparent; }
QFrame[card="true"] QTableWidget:focus, QFrame[card="true"] QTreeWidget:focus { border-color: %(ring)s; }

/* ---- the sidebar: on the page's own colour, the current section on a quiet fill with an accent bar on its left ---- */
QWidget#sidebar { background: %(bg)s; border-right: 1px solid %(border)s; }
QLabel#brand { font-size: %(brand_pt)spt; font-weight: 600; color: %(text)s; padding: 0; }
QLabel#brandMark { background: %(accent)s; color: %(accent_text)s; border-radius: 9px; font-weight: 800; font-size: 12pt; }
QPushButton#navSearch { text-align: left; padding: 4px 10px; background: %(input)s; border: 1px solid %(border)s; color: %(muted)s; }
QPushButton#navSearch[folded="true"] { text-align: center; padding: 4px 4px; }
QPushButton#navSearch:hover { color: %(text)s; background: %(hover)s; }
QPushButton#navUser { text-align: left; padding: 4px 10px; }
QPushButton#navUser[folded="true"] { text-align: center; padding: 4px 4px; }
QPushButton#navUser::menu-indicator { image: none; width: 0px; }
QPushButton#navFold { padding: 0; min-height: %(ctl_bare)spx; background: %(bg)s; border: 1px solid %(border)s; border-radius: %(r_btn)spx; }
QPushButton#refresh { padding: 0; min-height: %(ctl_bare)spx; }
QPushButton#navFold:hover { background: %(nav_hover)s; }
QPushButton#navSearch[kbfocus="true"], QPushButton#navUser[kbfocus="true"] { border: 2px solid %(ring)s; padding: 3px 9px; }
QPushButton#navSearch[folded="true"][kbfocus="true"], QPushButton#navUser[folded="true"][kbfocus="true"] { padding: 3px 3px; }
QPushButton#navFold[kbfocus="true"] { border: 2px solid %(ring)s; }
QListWidget#nav, QListWidget#settingsNav { background: transparent; border: 0; border-radius: 0; }
QListWidget#nav::item, QListWidget#settingsNav::item { padding: 0 10px; margin: 0; border: 0; border-left: 3px solid transparent; border-radius: %(r_nav)spx; color: %(text)s; background: transparent; }
QListWidget#nav::item:hover, QListWidget#settingsNav::item:hover { background: %(nav_hover)s; }
QListWidget#nav::item:selected, QListWidget#settingsNav::item:selected { background: %(nav_on)s; color: %(text)s; border-left: 3px solid %(accent)s; font-weight: 600; }
QListWidget#nav[kbfocus="true"]::item:selected, QListWidget#settingsNav[kbfocus="true"]::item:selected { border: 2px solid %(ring)s; border-left: 3px solid %(accent)s; padding: 0 8px 0 10px; }
QListWidget#nav::item:!enabled, QListWidget#settingsNav::item:!enabled { color: %(muted)s; background: transparent; border: 0; }
QListWidget#settingsNav { border-right: 1px solid %(border)s; }
QFrame#statusChip { border-radius: %(r_chip)spx; }
""" % t


def saved_look():
    """The look chosen in Settings > Appearance, as the dict themes.resolve takes. A theme an older Toner had is Light or Dark now."""
    from core import db
    look = {k: db.get_setting(k) for k in LOOK_KEYS}
    look["theme"] = themes.legacy_name(str(look.get("theme") or themes.SYSTEM))
    return look


def plain_path():
    """The theme's name kept outside the encrypted database, so the windows shown before sign-in can wear it (owner decision 14)."""
    from core import db
    return db.base_path().with_suffix(".theme")


def write_plain(name):
    """Keep the theme's name, and only that, in plain. Written whole or not at all."""
    p = plain_path()
    tmp = p.with_name(p.name + ".tmp")
    try:
        tmp.write_text(json.dumps({"theme": str(name)}), encoding="utf-8")
        os.replace(tmp, p)
    except OSError:
        quiet.ignored()                                  # the sign-in windows then use the default theme
        try:
            tmp.unlink()
        except OSError:
            pass


def plain_look():
    """The look before sign-in: the default, with the theme's name from the plain copy when it names a theme. Nothing else is
    taken from the file; a name nobody knows gives System."""
    look = dict(themes.DEFAULT_LOOK)
    try:
        with open(plain_path(), "rb") as f:
            raw = f.read(1025)                           # a theme's name is a few bytes: anything bigger is not ours
        name = json.loads(raw.decode("utf-8")).get("theme") if len(raw) <= 1024 else None
        look["theme"] = themes.legacy_name(name)
    except (OSError, ValueError, AttributeError, RecursionError):
        pass
    return look


def _ask_for(app, scheme):
    """Window frames and native pop-ups in light or dark (Qt 6.8+); Unknown leaves it to Windows, so a later change there is heard."""
    try:
        app.styleHints().setColorScheme(scheme)
    except Exception:
        quiet.ignored()


def context(app=None, look=None):
    """What the look follows: Windows' light or dark, and the accent colour picked in Windows (None elsewhere). When `look` is System, a
    scheme Toner asked for earlier (Light or Dark) is let go of first, or Qt would answer with that instead of what Windows has."""
    app = app or QApplication.instance()
    if look and look.get("theme") == themes.SYSTEM:
        _ask_for(app, Qt.ColorScheme.Unknown)
    system_dark = False
    try:
        system_dark = app.styleHints().colorScheme() == Qt.ColorScheme.Dark
    except Exception:
        quiet.ignored()
    return dict(system_dark=system_dark, accent=winlook.accent())


def apply(app: QApplication, look=None, font_size=0, ctx=None):
    """Paint the whole app in a look: the dict Settings keeps (theme, motion, contrast), or a theme's name. font_size is Text size, in
    points; 0 for the default."""
    points = int(font_size) if font_size and int(font_size) > 0 else BASE_POINT_SIZE
    t = tokens(look, ctx, points)
    collecting = gc.isenabled()                          # Qt goes through a list of every widget here, calling RoundedMenus.polish for each:
    gc.disable()                                         # a collection then would delete a leftover one (a closed chart's menu) still on it, a crash
    try:
        _ask_for(app, Qt.ColorScheme.Unknown if t["name"] == themes.SYSTEM else Qt.ColorScheme.Dark if t["dark"] else Qt.ColorScheme.Light)
        _current.clear()
        _current.update(t)
        if not app.property("tonerStyle"):               # one style everywhere, so the stylesheet looks the same; once, as setting it goes
            app.setStyle(RoundedMenus("Fusion"))         # through every widget there is, and the stylesheet does so anyway
            app.setProperty("tonerStyle", True)
        app.setPalette(palette(t))
        font = QFont(app.font())
        font.setFamilies(["Segoe UI Variable Text", "Segoe UI", "Inter", "Helvetica Neue", "Arial"])
        font.setPointSizeF(points)
        app.setFont(font)
        app.setStyleSheet(stylesheet(t))
        winlook.paint_title_bars(app, t)                 # (a window opened later gets its own as it shows: ui.widgets.MenuPlacer)
    finally:
        if collecting:
            gc.enable()


def current():
    """The colour tokens in use (for widgets that paint themselves)."""
    return dict(_current)


def now():
    """The tokens for a widget that paints itself: those in use, or the default look's when none has been applied yet. An error raised while
    Qt paints leaves its painter open, which can end the program, so a widget must never miss a colour there."""
    if not _current:
        _current.update(tokens())
    return _current


def muted(html):
    """`html` in the muted ink, for part of a rich-text label (a style sheet colours a whole label only). It keeps the colour it
    was written in: text set once stays that way through a change of theme."""
    return f"<span style='color:{_current.get('muted', 'gray')}'>{html}</span>"
