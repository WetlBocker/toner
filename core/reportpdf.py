"""A report (core/reportdoc.py) drawn as a PDF with Qt: A4, a coloured head on the first page, table headings repeated on every page,
rows kept whole, page numbers. It lays out every page first and draws afterwards, so the numbers can say "2 of 9"."""
from PySide6.QtCore import QMarginsF, QPointF, QRectF, Qt
from PySide6.QtGui import (QBrush, QColor, QFont, QFontMetricsF, QImage, QPageLayout, QPageSize, QPainter, QPainterPath, QPdfWriter, QPen, QPolygonF,
                           QTextDocument, QTextLayout, QTextOption)
import base64
from html import escape

from core import reportdoc as D
from core.statuscolors import chip, ink

DPI = 1200
S = DPI / 72                         # device units per point: every size below is in points, times S
EDGE, FOOT, HEAD = 40, 44, 112       # the page's side margins, the footer's height, the coloured head's height
BODY = 9
REGULAR, SEMI = QFont.Weight.Normal, QFont.Weight.DemiBold


class _Page:
    """Lays a report out as a list of pages, each a list of drawing steps: step(painter)."""

    def __init__(self, writer, report):
        self.w, self.r = writer, report
        full = writer.pageLayout().fullRectPixels(DPI)
        self.width, self.height = full.width(), full.height()
        self.left, self.right, self.bottom = EDGE * S, self.width - EDGE * S, self.height - FOOT * S
        self.fonts, self.pages, self.anchors = {}, [], {p.anchor for p in report.parts if isinstance(p, D.Section)}
        self.new_page()

    # ---------- the page
    def new_page(self):
        self.pages.append([])
        self.y = EDGE * S

    def need(self, height):
        """Start a new page unless `height` more fits on this one."""
        if self.y + height > self.bottom and self.y > EDGE * S:
            self.new_page()

    def add(self, step):
        self.pages[-1].append(step)

    def gap(self, points):
        """Space before what follows; none at the top of a page."""
        if self.y > EDGE * S:
            self.y += points * S

    # ---------- words
    def font(self, size, weight=REGULAR):
        got = self.fonts.get((size, weight))
        if got is None:
            f = QFont("Segoe UI")
            f.setPixelSize(max(1, round(size * S)))
            f.setWeight(weight)
            f.setHintingPreference(QFont.HintingPreference.PreferNoHinting)
            got = self.fonts[(size, weight)] = (f, QFontMetricsF(f))
        return got

    def wrap(self, text, font, width):
        """`text` as the lines that fit `width`; a word too long for one is broken."""
        out = []
        for part in str(text).split("\n"):
            if font[1].horizontalAdvance(part) <= width:
                out.append(part)
                continue
            # no line ends at a hyphen inside a name ("main-sw07") unless the name alone is too wide; U+2011 is only for measuring
            whole = all(font[1].horizontalAdvance(w) <= width for w in set(part.split(" ")) if "-" in w)
            lay = QTextLayout(part.replace("-", "\u2011") if whole else part, font[0])
            opt = QTextOption()
            opt.setWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
            lay.setTextOption(opt)
            lay.beginLayout()
            while (line := lay.createLine()).isValid():
                line.setLineWidth(width)
                out.append(part[line.textStart():line.textStart() + line.textLength()].rstrip())
            lay.endLayout()
        return out

    def words(self, x, y, text, font, colour=D.TEXT, url="", anchor=""):
        """One line of text with its top at y. A link or a place to link to goes through a QTextDocument, which is what writes those into a PDF."""
        f, fm = font
        if url.startswith("#") and url[1:] not in self.anchors:      # (a device whose section only the web page has)
            url, colour = "", D.TEXT if colour == D.LINK else colour
        if not (url or anchor):
            self.add(lambda p: (p.setFont(f), p.setPen(QColor(colour)), p.drawText(QPointF(x, y + fm.ascent()), text)))
            return

        def step(p):
            doc = QTextDocument()
            doc.documentLayout().setPaintDevice(self.w)
            doc.setDefaultFont(f)
            doc.setDocumentMargin(0)
            opt = QTextOption()
            opt.setWrapMode(QTextOption.WrapMode.NoWrap)
            doc.setDefaultTextOption(opt)
            at = f'href="{escape(url)}"' if url else f'name="{escape(anchor)}"'
            doc.setHtml(f'<a {at} style="color:{colour};text-decoration:none">{escape(text)}</a>')
            p.save()
            p.translate(x, y)
            doc.drawContents(p)
            p.restore()
        self.add(step)

    def paragraph(self, text, size=BODY, weight=REGULAR, colour=D.TEXT, width=None, x=None, leading=1.0):
        font = self.font(size, weight)
        x = self.left if x is None else x
        for line in self.wrap(text, font, width or self.right - x):
            self.need(font[1].height())
            self.words(x, self.y, line, font, colour)
            self.y += font[1].height() * leading

    # ---------- shapes
    def box(self, x, y, w, h, colour, radius=0.0):
        def step(p):
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(colour))
            p.drawRoundedRect(QRectF(x, y, w, h), radius, radius)
        self.add(step)

    def rule(self, x1, x2, y, colour=D.HAIR, thick=0.6):
        self.box(x1, y - thick * S / 2, x2 - x1, thick * S, colour)

    def dot(self, x, y, size, status):
        """The status as a shape (a disc, a triangle, a square, a ring; a dash when it does not apply), as in the HTML."""
        c = QColor(ink(status))

        def step(p):
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(c)
            if status == "OK":
                p.drawEllipse(QRectF(x, y, size, size))
            elif status == "WARN":
                p.drawPolygon(QPolygonF([QPointF(x + size / 2, y), QPointF(x + size, y + size), QPointF(x, y + size)]))
            elif status == "FAIL":
                p.drawRoundedRect(QRectF(x, y, size, size), size * .14, size * .14)
            elif status == "ERROR":
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.setPen(QPen(c, size * .28))
                p.drawEllipse(QRectF(x + size * .14, y + size * .14, size * .72, size * .72))
            else:
                p.drawRoundedRect(QRectF(x, y + size * .36, size, size * .28), size * .14, size * .14)
        self.add(step)

    def segments(self, x, y, w, h, parts, gap, radius, least):
        """One bar divided by count; a small part still shows (`least` wide)."""
        parts = [(s, n) for s, n in parts if n]
        if not parts:
            return
        room, total = w - gap * (len(parts) - 1), sum(n for _s, n in parts)
        wide = [max(least, room * n / total) for _s, n in parts]
        extra, free = sum(wide) - room, sum(v for v in wide if v > least)
        wide = [v - extra * v / free if v > least and free else v for v in wide]
        for (s, _n), v in zip(parts, wide):
            self.box(x, y, v, h, ink(s), radius)
            x += v + gap

    def chip(self, x, y, status, word=""):
        bg, fg = chip(status)
        font, word = self.font(7.5, SEMI), word or status
        w, h = font[1].horizontalAdvance(word) + 10 * S, font[1].height() + 2.4 * S
        self.box(x, y, w, h, bg, 2.5 * S)
        self.words(x + 5 * S, y + 1.2 * S, word, font, fg)
        return w

    # ---------- the parts
    def head(self):
        """The first page's head: title, organization, when and what; then the answer."""
        r, h = self.r, HEAD * S
        plate, (wide, high) = 8 * S if r.logo and r.logo["plate"] else 0, D.logo_size(r.logo, 52 * S, 170 * S) if r.logo else (0 if r.maker else 46 * S, 56 * S)
        room = self.right - self.left - wide - 2 * plate - 24 * S
        title, org, small = self.font(21, SEMI), self.font(12), self.font(BODY)
        names = self.wrap(r.title, title, room)
        if len(names) > 1 and r.maker and r.title.startswith(r.maker + " "):          # the company's name, then what the report is
            names = self.wrap(r.maker, title, room) + self.wrap(r.title[len(r.maker) + 1:], title, room)
        lines = [(t, title, "#ffffff") for t in names] + ([(t, org, "#ffffff") for t in self.wrap(r.org, org, room)] if r.org else [])
        facts = [(t, small, "#c9dcea") for f in r.facts for t in self.wrap(f, small, room)]
        tall = sum(f[1].height() for _t, f, _c in lines + facts) + 5 * S
        h = max(h, tall + 40 * S)
        self.box(0, 0, self.width, h, D.NAVY)
        y = (h - tall) / 2
        for text, font, colour in lines:
            self.words(self.left, y, text, font, colour)
            y += font[1].height()
        y += 5 * S
        for text, font, colour in facts:
            self.words(self.left, y, text, font, colour)
            y += font[1].height()
        x, top = self.right - wide - plate, (h - high) / 2
        if r.logo:
            if plate:
                self.box(x - plate, top - plate, wide + 2 * plate, high + 2 * plate, "#ffffff", 5 * S)
            img = QImage.fromData(base64.b64decode(r.logo["png"]))
            self.add(lambda p: p.drawImage(QRectF(x, top, wide, high), img))
        elif not r.maker:
            self.add(lambda p: _logo(p, x, top, high))
        self.y = h + 22 * S
        self.paragraph(r.verdict, 16, SEMI)
        if r.detail:
            self.gap(3)
            self.paragraph(r.detail, 10, colour=D.MUTED)

    def heading(self, p, keep=100):
        """A heading, on a new page when less than `keep` points are left for it and what follows."""
        if p.page and self.y > EDGE * S:
            self.new_page()
        self.gap(24)
        self.need(keep * S)
        self.paragraph(p.text, 14, SEMI)
        if p.note:
            self.gap(1)
            self.paragraph(p.note, BODY, colour=D.MUTED)
        self.gap(8)

    def share(self, p):
        shown = [(s, name, n) for s, name, n in p.parts if n]
        self.gap(16)
        self.segments(self.left, self.y, self.right - self.left, 12 * S, [(s, n) for s, _name, n in shown], 2 * S, 2 * S, 5 * S)
        self.gap(22)
        big, small, x = self.font(19, SEMI), self.font(BODY), self.left
        for s, name, n in shown:
            wide = max(big[1].horizontalAdvance(f"{n:,}"), small[1].horizontalAdvance(name) + 12 * S)
            if x + wide > self.right:
                x, self.y = self.left, self.y + 42 * S
            self.words(x, self.y, f"{n:,}", big)
            y = self.y + big[1].height()
            self.dot(x, y + small[1].height() / 2 - 3.5 * S, 7 * S, s)
            self.words(x + 11 * S, y, name, small, D.MUTED)
            x += wide + 26 * S
        self.y += big[1].height() + small[1].height()

    def grid(self, p):
        space = 16 * S
        wide = (self.right - self.left - space * (p.columns - 1)) / p.columns
        name, value, sub = self.font(BODY, SEMI), self.font(BODY), self.font(8)
        room = wide - 12 * S
        for at in range(0, len(p.items), p.columns):
            laid = []
            for i in p.items[at:at + p.columns]:
                first = name[1].horizontalAdvance(i.name + " ")
                same = not i.value or first + value[1].horizontalAdvance(i.value) <= room      # the value beside the name, else under it
                laid.append((i, first, same, self.wrap(i.name, name, room), [] if same else self.wrap(i.value, value, room), self.wrap(i.sub, sub, room) if i.sub else []))
            tall = max(len(n) * name[1].height() + len(v) * value[1].height() + len(s) * sub[1].height() for _i, _f, _s, n, v, s in laid)
            self.need(tall)
            for k, (i, first, same, names, values, subs) in enumerate(laid):
                x, y = self.left + k * (wide + space), self.y
                self.dot(x, y + name[1].height() / 2 - 3.5 * S, 7 * S, i.status)
                for line in names:
                    self.words(x + 12 * S, y, line, name, D.LINK if i.url else D.TEXT, url=i.url)
                    y += name[1].height()
                if same and i.value:
                    self.words(x + 12 * S + first, self.y, i.value, value)
                for line in values:
                    self.words(x + 12 * S, y, line, value)
                    y += value[1].height()
                for line in subs:
                    self.words(x + 12 * S, y, line, sub, D.MUTED)
                    y += sub[1].height()
            self.y += tall + 6 * S

    def table(self, p):
        total, space = sum(w for _h, w in p.columns), 10 * S
        full = self.right - self.left
        wide = [full * w / total - space for _h, w in p.columns]
        xs = [self.left + sum(wide[:i]) + space * i for i in range(len(wide))]
        pad, small = 4 * S, self.font(8, SEMI)

        def head():
            lines = [self.wrap(h, small, w) for (h, _w), w in zip(p.columns, wide)]
            tall = max(map(len, lines)) * small[1].height()
            for x, cell in zip(xs, lines):
                for i, line in enumerate(cell):
                    self.words(x, self.y + tall - (len(cell) - i) * small[1].height(), line, small, D.MUTED)
            self.y += tall + 3.5 * S
            self.rule(self.left, self.right, self.y, D.RULE, 1)

        for i, row in enumerate(p.rows):
            cells = [self.cell(c, w) for c, w in zip(row.cells, wide)]
            tall = max((h for h, _d in cells), default=0) + 2 * pad
            fresh = i == 0
            if fresh:
                self.need(tall + 24 * S)
            elif self.y + tall > self.bottom:
                self.new_page()
                fresh = True
            if fresh:
                head()
            else:
                self.rule(xs[1] if row.more and len(xs) > 1 else self.left, self.right, self.y)
            for k, (_h, draw) in enumerate(cells):
                if k or fresh or not row.more:                       # (a new page says again whose row it is)
                    draw(xs[k], self.y + pad)
            self.y += tall
        self.gap(5)

    def cell(self, c, width):
        """(height, draw(x, y)) of one cell."""
        body, small = self.font(BODY), self.font(8)
        if isinstance(c, D.Chip):
            return small[1].height() + 2 * S, lambda x, y: self.chip(x, y - .6 * S, c.status, c.word)
        if isinstance(c, D.Meter):
            bar = min(width * .45, 70 * S)
            lines = self.wrap(c.text, body, width - bar - 7 * S)

            def meter(x, y):
                self.segments(x, y + body[1].height() / 2 - 3 * S, bar, 6 * S, c.parts, 1.2 * S, 1.2 * S, 2 * S)
                self.lines(x + bar + 7 * S, y, lines, body)
            return len(lines) * body[1].height(), meter
        if isinstance(c, D.Level):
            told = max(body[1].horizontalAdvance(c.text), 30 * S)
            bar = min(max(20 * S, width - told - 7 * S), 190 * S)

            def level(x, y):
                top = y + body[1].height() / 2 - 3 * S
                self.box(x, top, bar, 6 * S, D.TRACK, 3 * S)
                if c.value > 0:
                    self.box(x, top, max(6 * S, bar * min(c.value, 100) / 100), 6 * S, ink(c.status) if c.status else D.LINK, 3 * S)
                if c.mark is not None:
                    self.box(x + bar * min(max(c.mark, 0), 100) / 100 - .7 * S, top - 2 * S, 1.4 * S, 10 * S, D.TEXT)
                self.words(x + bar + 7 * S, y, c.text, body)
            return body[1].height(), level
        c = c if isinstance(c, D.Text) else D.Text(str(c))
        main = self.font(BODY, SEMI) if c.bold else body
        colour = ink(c.status) if c.status else D.LINK if c.url else D.TEXT
        lines, subs = self.wrap(c.text, main, width) if c.text else [], self.wrap(c.sub, small, width) if c.sub else []
        most = int((self.bottom - (EDGE + 60) * S) / main[1].height()) - len(subs[:20])        # a cell longer than a page is cut, and says so
        if len(lines) > most:
            lines = lines[:most - 1] + ["(cut: the HTML report has it all)"]
        if len(subs) * small[1].height() > (self.bottom - (EDGE + 60) * S) - len(lines) * main[1].height():
            subs = subs[:int(((self.bottom - (EDGE + 60) * S) - len(lines) * main[1].height()) / small[1].height()) - 1] + ["(cut: the HTML report has it all)"]

        def text(x, y):
            self.lines(x, y, lines, main, colour, c.url)
            self.lines(x, y + len(lines) * main[1].height(), subs, small, D.MUTED)
        return len(lines) * main[1].height() + len(subs) * small[1].height(), text

    def lines(self, x, y, lines, font, colour=D.TEXT, url=""):
        for line in lines:
            self.words(x, y, line, font, colour, url=url)
            y += font[1].height()

    def section(self, p):
        """A device: its name, status and note, then its parts."""
        self.gap(16)
        self.need(76 * S)
        self.rule(self.left, self.right, self.y - 6 * S)
        font = self.font(11.5, SEMI)
        for line in self.wrap(p.name, font, self.right - self.left - 60 * S):
            self.words(self.left, self.y, line, font, anchor=p.anchor)
            end, top = self.left + font[1].horizontalAdvance(line), self.y
            self.y += font[1].height()
        if p.status:
            self.chip(end + 8 * S, top + 1.6 * S, p.status, p.word)
        if p.note:
            self.paragraph(p.note, 8.5, colour=D.MUTED)
        self.gap(6)
        for part in p.parts:
            self.part(part)

    def chart(self, g):
        tall, small = 150 * S, self.font(8)
        self.need(tall)
        left, right, top, low = self.left + 28 * S, self.right - 96 * S, self.y + 6 * S, self.y + tall - 18 * S
        lo = D.span([v for _n, vs, _c in g.series for v in vs] + [g.before])
        fx = lambda i: left + (right - left) * (i / (len(g.days) - 1) if len(g.days) > 1 else .5)
        fy = lambda v: top + (low - top) * (100 - v) / (100 - lo)
        half = small[1].height() / 2
        for v in (lo, (lo + 100) / 2, 100):
            self.rule(left, right, fy(v))
            word = f"{v:g}%"
            self.words(left - 6 * S - small[1].horizontalAdvance(word), fy(v) - half, word, small, D.MUTED)
        step = max(1, -(-len(g.days) // 8))
        for i, d in enumerate(g.days):
            if i % step == 0:
                word = D.day_name(d)
                self.words(fx(i) - small[1].horizontalAdvance(word) / 2, low + 5 * S, word, small, D.MUTED)
        ends = []
        if g.before is not None:
            pen = QPen(QColor(D.MUTED), .8 * S, Qt.PenStyle.CustomDashLine)
            pen.setDashPattern([4, 3])
            self.add(lambda p, y=fy(g.before): (p.setPen(pen), p.drawLine(QPointF(left, y), QPointF(right, y))))
            ends.append((fy(g.before), g.before_name, D.MUTED))
        for k, (name, vals, colour) in enumerate(g.series):
            for run in D.runs(vals):
                pts = [QPointF(fx(i), fy(vals[i])) for i in run]
                self.add(lambda p, pts=pts, colour=colour, fill=k == 0: _line(p, pts, colour, low if fill else None))
            last = next((v for v in reversed(vals) if v is not None), None)
            if last is not None:
                ends.append((fy(last), name, D.TEXT))
        for y, name, colour in D.apart(ends, small[1].height() + S, top, low):
            self.words(right + 7 * S, y - half, name, small, colour)
        self.y += tall

    def part(self, p):
        if isinstance(p, D.Web):
            return
        if isinstance(p, D.Heading):
            self.heading(p)
        elif isinstance(p, D.Para):
            self.paragraph(p.text, colour=D.MUTED if p.muted else D.TEXT)
            self.gap(6)
        else:
            {D.Share: self.share, D.Grid: self.grid, D.Table: self.table, D.Lines: self.chart, D.Section: self.section}[type(p)](p)

    def all(self, parts):
        """Every part in order, a heading kept with the device under it."""
        i = 0
        while i < len(parts):
            both = isinstance(parts[i], D.Heading) and i + 1 < len(parts) and isinstance(parts[i + 1], D.Section)
            if both or isinstance(parts[i], D.Section):
                self.whole(parts[i:i + 1 + both])
            else:
                self.part(parts[i])
            i += 1 + both

    def whole(self, parts):
        """These on one page when they take less than half of one, so a device's last line is not alone on the next."""
        at, steps, y = len(self.pages), len(self.pages[-1]), self.y

        def lay():
            for p in parts:
                self.heading(p, keep=150) if isinstance(p, D.Heading) else self.section(p)
        lay()
        if len(self.pages) == at + 1 and y > EDGE * S and (self.bottom - y) + (self.y - EDGE * S) < (self.bottom - EDGE * S) * .5:
            del self.pages[at:]
            del self.pages[-1][steps:]
            self.new_page()
            lay()

    def feet(self):
        """Under every page: whose report it is, and the page of how many."""
        font, y = self.font(7.5), self.height - 30 * S
        for i, page in enumerate(self.pages, 1):
            self.pages.append(page)                                  # (add() writes to the last page)
            self.rule(self.left, self.right, y - 5 * S)
            self.words(self.left, y, ", ".join(x for x in (self.r.title, self.r.org) if x), font, D.MUTED)
            word = f"Page {i} of {len(self.pages) - 1}"
            self.words(self.right - font[1].horizontalAdvance(word), y, word, font, D.MUTED)
            self.pages.pop()


def _line(p, pts, colour, floor):
    if floor is not None:
        fill = QColor(colour)
        fill.setAlphaF(.1)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(fill)
        p.drawPolygon(QPolygonF([QPointF(pts[0].x(), floor), *pts, QPointF(pts[-1].x(), floor)]))
    if len(pts) == 1:
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(colour))
        p.drawEllipse(pts[0], 2 * S, 2 * S)
        return
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.setPen(QPen(QColor(colour), 1.5 * S, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    p.drawPolyline(QPolygonF(pts))


def _logo(p, x, y, height):
    """The logo without its tile (reportdoc.LOGO), its box 96..416 by 56..444."""
    p.save()
    p.translate(x, y)
    p.scale(height / 388, height / 388)
    p.translate(-96, -56)
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.setPen(QPen(QColor(D.CYAN), 27, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
    p.drawArc(QRectF(117, 77, 278, 278), int(40.3 * 16), int(99.4 * 16))
    p.drawArc(QRectF(177, 137, 158, 158), int(40.6 * 16), int(98.8 * 16))
    plug = QPainterPath()
    plug.addRoundedRect(QRectF(192, 196, 128, 90), 16, 16)
    body = QPainterPath()
    body.addRoundedRect(QRectF(107, 247, 298, 188), 36, 36)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QBrush(QColor("#ffffff")))
    p.drawPath(plug.united(body))
    for px, w, c in ((141, 21, D.NAVY), (188, 21, D.NAVY), (241, 30, D.CYAN), (303, 21, D.NAVY), (350, 21, D.NAVY)):
        pin = QPainterPath()
        pin.addRoundedRect(QRectF(px, 350, w, 110), w / 2, w / 2)
        square = QPainterPath()
        square.addRect(QRectF(px, 340, w, 95))
        p.setBrush(QColor(c))
        p.drawPath(pin.intersected(square))
    p.restore()


def save(report, path):
    w = QPdfWriter(path)
    w.setResolution(DPI)
    w.setTitle(report.title)
    w.setCreator(report.maker or "Toner")
    w.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
    w.setPageOrientation(QPageLayout.Orientation.Landscape if report.landscape else QPageLayout.Orientation.Portrait)
    w.setPageMargins(QMarginsF(0, 0, 0, 0))
    page = _Page(w, report)
    page.head()
    page.all(report.parts)
    page.feet()
    p = QPainter(w)
    if not p.isActive():
        raise OSError(f"Could not write {path}")
    try:
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        for i, steps in enumerate(page.pages):
            if i:
                w.newPage()
            for step in steps:
                step(p)
    finally:
        p.end()
