"""What a report is made of, and the HTML it becomes. core/reports.py and core/trends.py put a report together from the parts here;
html() writes it as one web page with nothing to download, and core/reportpdf.py draws the same parts as a PDF. No Qt here: the
background service has none."""
from dataclasses import dataclass, field
from html import escape

from core.statuscolors import chip, ink

NAVY, CYAN = "#12304c", "#22d3ee"                                  # the logo's own
TEXT, MUTED, RULE, HAIR, TRACK, LINK = "#1b1b1b", "#5d5d5d", "#8a9aa8", "#e0e0e0", "#e8ebee", "#005fb8"


# ---------------------------------------------------------------- what goes in a table's cell (or a plain string)
@dataclass
class Text:
    text: str
    sub: str = ""                    # a quieter line under it
    url: str = ""                    # a web page, or '#anchor' for a place in the report
    bold: bool = False
    status: str = ""                 # written in that status' colour


@dataclass
class Chip:
    status: str
    word: str = ""                   # another word than the status itself


@dataclass
class Meter:
    """How a number of things divide by status: a small bar, then the words."""
    parts: list                      # [(status, count)]
    text: str = ""


@dataclass
class Level:
    """A share of 100 as a bar, `mark` a tick on it (what it was before, or its peak)."""
    value: float
    text: str
    status: str = ""                 # '' is the plain blue
    mark: float = None


# ---------------------------------------------------------------- the parts of a page
@dataclass
class Heading:
    text: str
    note: str = ""
    page: bool = False               # starts a new page


@dataclass
class Para:
    text: str
    muted: bool = False


@dataclass
class Share:
    """The report's main figure: one bar divided by status, with each part's count and name under it."""
    parts: list                      # [(status, name, count)]


@dataclass
class Item:
    status: str
    name: str
    value: str = ""
    sub: str = ""
    url: str = ""


@dataclass
class Grid:
    items: list
    columns: int = 3


@dataclass
class Row:
    cells: list
    more: bool = False               # belongs with the row above it (the same device): its first cell is not shown again


@dataclass
class Table:
    columns: list                    # [(heading, share of the width)]
    rows: list                       # [Row]


@dataclass
class Lines:
    """Per cent, day by day."""
    days: list                       # ['2026-12-01', ...]
    series: list                     # [(name, [per cent or None], colour)], the first one filled
    before: float = None             # a dashed line: the average of the period before
    before_name: str = ""


@dataclass
class Section:
    """A device and its parts. In HTML it folds; `open` says how it starts."""
    name: str
    anchor: str
    status: str = ""
    note: str = ""
    parts: list = field(default_factory=list)
    open: bool = True
    word: str = ""                   # another word than the status itself


@dataclass
class Web:
    """Parts for the web page only: there they fold away; a PDF of a large network leaves them out (and so does printing the page)."""
    parts: list


@dataclass
class Report:
    title: str
    org: str
    facts: list                      # when it was made, what it covers
    verdict: str                     # the answer, in a sentence
    detail: str
    parts: list
    landscape: bool = False
    maker: str = ""                  # the company that makes it, instead of Toner (core/brand.py)
    logo: dict = None                # its logo, instead of Toner's


def logo_size(logo, high, wide):
    """(width, height) of a logo inside high x wide, in the units of those."""
    k = min(high / logo["h"], wide / logo["w"])
    return logo["w"] * k, logo["h"] * k


def span(values):
    """The bottom of a per cent axis that shows these values: a round number a little under the lowest, 100 at the top."""
    low = min((v for v in values if v is not None), default=0)
    return next(b for b in (95, 90, 80, 60, 40, 20, 0) if low >= b + (100 - b) * 0.05 or b == 0)


def day_name(day, year=False):
    """'3 Dec' for '2026-12-03'."""
    from datetime import datetime
    return datetime.strptime(day, "%Y-%m-%d").strftime("%d %b %Y" if year else "%d %b").lstrip("0")


# ---------------------------------------------------------------- HTML
CSS = f"""
*{{box-sizing:border-box}}
html{{-webkit-text-size-adjust:100%}}
body{{margin:0;background:#fff;color:{TEXT};font:14px/1.45 "Segoe UI Variable Text","Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif}}
.in{{max-width:1120px;margin:0 auto;padding:0 32px}}
header{{background:{NAVY};color:#fff;padding:30px 0 26px;print-color-adjust:exact;-webkit-print-color-adjust:exact}}
header .in{{display:flex;justify-content:space-between;align-items:center;gap:24px}}
header svg{{flex:none;width:64px;height:64px}}header img{{flex:none;display:block;height:auto;max-width:40%}}header img.plate{{background:#fff;padding:10px 14px;border-radius:8px}}
h1{{font-size:30px;line-height:1.2;font-weight:600;margin:0}}
header p{{margin:4px 0 0;color:#c9dcea}}
header .org{{font-size:17px;color:#fff}}
.verdict{{font-size:23px;line-height:1.3;font-weight:600;margin:30px 0 4px;max-width:42em;text-wrap:balance}}
.detail{{margin:0;color:{MUTED};font-size:15px;max-width:90ch}}
h2{{font-size:20px;font-weight:600;margin:40px 0 4px}}
h2+.table,h2+.grid,h2+figure{{margin-top:12px}}
p.note{{margin:0 0 12px;color:{MUTED};max-width:80ch}}
a{{color:{LINK};text-decoration:none}}a:hover{{text-decoration:underline}}
a:focus-visible,summary:focus-visible{{outline:2px solid {LINK};outline-offset:2px;border-radius:3px}}
.share{{display:flex;gap:3px;height:16px;margin:24px 0 12px}}
.share i{{min-width:6px;border-radius:3px}}
.keys{{display:flex;flex-wrap:wrap;gap:10px 40px;margin:0;padding:0;list-style:none}}
.keys b{{display:block;font-size:26px;line-height:1.15;font-weight:600}}
.keys span{{display:flex;align-items:center;gap:6px;color:{MUTED}}}
.dot{{flex:none;width:11px;height:11px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:10px 28px}}
.grid div{{display:grid;grid-template-columns:11px 1fr;gap:0 9px;align-items:baseline;min-width:0;overflow-wrap:anywhere}}
.grid .dot{{align-self:start;margin-top:5px}}
.grid small,td small{{display:block;color:{MUTED};font-size:13px}}
.grid div>span>b{{font-weight:600}}
.table{{overflow-x:auto}}
table{{border-collapse:collapse;width:100%;min-width:780px;table-layout:fixed}}
th{{text-align:left;font-weight:600;color:{MUTED};font-size:13px;padding:0 14px 6px 0;border-bottom:1.5px solid {RULE};vertical-align:bottom}}
td{{padding:8px 14px 8px 0;vertical-align:top;border-top:1px solid {HAIR};overflow-wrap:anywhere}}
tr:first-child>td{{border-top:0}}
tr.more>td:first-child{{border-top-color:transparent}}
td b{{font-weight:600}}
.chip{{display:inline-block;border-radius:4px;padding:1px 8px;font-size:12px;font-weight:600;white-space:nowrap;print-color-adjust:exact;-webkit-print-color-adjust:exact}}
.meter,.level{{display:flex;align-items:center;gap:10px}}
.meter span:first-child{{display:flex;gap:2px;flex:0 0 96px;height:8px}}
.meter{{min-height:1.45em}}.meter i{{min-width:3px;border-radius:2px}}
.level span:first-child{{position:relative;flex:1 1 auto;max-width:260px;height:8px;border-radius:4px;background:{TRACK}}}
.level i{{position:absolute;inset:0 auto 0 0;border-radius:4px}}
.level u{{position:absolute;top:-3px;bottom:-3px;width:2px;background:{TEXT}}}
.level span:last-child{{flex:0 0 5.5em}}
.share i,.meter i,.level *,svg{{print-color-adjust:exact;-webkit-print-color-adjust:exact}}
details{{border-top:1px solid {HAIR};padding:12px 0}}
details[open]{{padding-bottom:24px}}
summary{{cursor:pointer;display:flex;align-items:center;gap:10px;list-style:none;font-size:16px;font-weight:600}}
summary::-webkit-details-marker{{display:none}}
summary::before{{content:"";flex:none;width:7px;height:7px;border:solid {MUTED};border-width:0 2px 2px 0;transform:rotate(-45deg)}}
details[open]>summary::before{{transform:rotate(45deg)}}
details details{{margin-left:18px}}details details:last-child{{padding-bottom:0}}
h2.page{{margin-top:64px;padding-top:32px;border-top:3px solid {NAVY}}}
summary small{{font-size:13px;font-weight:400;color:{MUTED}}}
details>p.note{{margin-top:6px}}
details .table,details .grid{{margin-top:12px}}
figure{{margin:0;overflow-x:auto}}figure svg{{display:block;width:100%;min-width:640px;height:auto}}
footer{{margin:48px 0 32px;color:{MUTED};font-size:13px}}
@media (max-width:640px){{.in{{padding:0 18px}}h1{{font-size:24px}}.verdict{{font-size:20px}}header svg{{width:44px;height:44px}}}}
@media print{{@page{{margin:14mm}}.in{{padding:0;max-width:none}}header .in{{padding:0 20px}}tr,.grid div{{break-inside:avoid}}h2,summary{{break-after:avoid}}h2.page{{break-before:page;margin-top:0;border:0;padding:0}}.web{{display:none}}
.table{{overflow:visible}}table{{min-width:0}}summary::before{{display:none}}details::details-content{{content-visibility:visible;height:auto}}}}
"""

LOGO = (f'<svg viewBox="96 56 320 388" aria-hidden="true"><g fill="none" stroke="{CYAN}" stroke-width="27" stroke-linecap="round">'
        '<path d="M150 126A139 139 0 0 1 362 126"/><path d="M196 165A79 79 0 0 1 316 165"/></g>'
        '<path fill="#fff" d="M208 196h96a16 16 0 0 1 16 16v35h49a36 36 0 0 1 36 36v116a36 36 0 0 1-36 36H143a36 36 0 0 1-36-36V283a36 36 0 0 1 36-36h49v-35a16 16 0 0 1 16-16z"/>'
        + "".join(f'<path fill="{c}" d="M{x} 435v-{85 - w / 2:g}a{w / 2:g} {w / 2:g} 0 0 1 {w} 0v{85 - w / 2:g}z"/>'
                  for x, w, c in ((141, 21, NAVY), (188, 21, NAVY), (241, 30, CYAN), (303, 21, NAVY), (350, 21, NAVY))) + "</svg>")


def _dot(status):
    """A status as a shape, so it reads without its colour: a disc, a triangle, a square, a ring."""
    c = ink(status)
    shape = {"OK": f'<circle cx="6" cy="6" r="5" fill="{c}"/>', "WARN": f'<path d="M6 .8 11.6 11H.4z" fill="{c}"/>',
             "FAIL": f'<rect x="1" y="1" width="10" height="10" rx="1.5" fill="{c}"/>',
             "ERROR": f'<circle cx="6" cy="6" r="4" fill="none" stroke="{c}" stroke-width="3"/>'}
    return f'<svg class="dot" viewBox="0 0 12 12" aria-hidden="true">{shape.get(status) or f"""<rect x="1" y="4.5" width="10" height="3" rx="1.5" fill="{c}"/>"""}</svg>'


def _chip(status, word=""):
    bg, fg = chip(status)
    return f'<span class="chip" style="background:{bg};color:{fg}">{escape(word or status)}</span>'


def _linked(text, url):
    return f'<a href="{escape(url)}">{escape(text)}</a>' if url else escape(text)


def _cell(c):
    if isinstance(c, Text):
        out = _linked(c.text, c.url)
        if c.status:
            out = f'<span style="color:{ink(c.status)}">{out}</span>'
        return (f"<b>{out}</b>" if c.bold else out) + (f"<small>{escape(c.sub)}</small>" if c.sub else "")
    if isinstance(c, Chip):
        return _chip(c.status, c.word)
    if isinstance(c, Meter):
        bar = "".join(f'<i style="flex:{n} 0 0;background:{ink(s)}"></i>' for s, n in c.parts if n)
        return f'<span class="meter"><span>{bar}</span><span>{escape(c.text)}</span></span>'
    if isinstance(c, Level):
        tick = "" if c.mark is None else f'<u style="left:calc({min(max(c.mark, 0), 100):.1f}% - 1px)"></u>'
        return (f'<span class="level"><span><i style="width:{min(max(c.value, 0), 100):.1f}%;background:{ink(c.status) if c.status else LINK}"></i>{tick}</span>'
                f"<span>{escape(c.text)}</span></span>")
    return escape(str(c))


def _table(t):
    total = sum(w for _h, w in t.columns)
    cols = "".join(f'<col style="width:{w / total * 100:.1f}%">' for _h, w in t.columns)
    head = "".join(f'<th scope="col">{escape(h)}</th>' for h, _w in t.columns)
    body = "".join(f"<tr{' class=more' if r.more else ''}>" + "".join("<td></td>" if r.more and not i else f"<td>{_cell(c)}</td>" for i, c in enumerate(r.cells)) + "</tr>" for r in t.rows)
    return f'<div class="table"><table><colgroup>{cols}</colgroup><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def _lines(g):
    w, h, left, right, top, bottom = 1056, 250, 44, 130, 12, 28
    lo = span([v for _n, vs, _c in g.series for v in vs] + [g.before])
    x = lambda i: left + (w - left - right) * (i / (len(g.days) - 1) if len(g.days) > 1 else 0.5)
    y = lambda v: top + (h - top - bottom) * (100 - v) / (100 - lo)
    out = [f'<line x1="{left}" x2="{w - right}" y1="{y(v):.1f}" y2="{y(v):.1f}" stroke="{HAIR}"/><text x="{left - 8}" y="{y(v) + 4:.1f}" text-anchor="end">{v:g}%</text>'
           for v in (lo, (lo + 100) / 2, 100)]
    step = max(1, -(-len(g.days) // 8))
    out += [f'<text x="{x(i):.1f}" y="{h - 6}" text-anchor="middle">{day_name(d)}</text>' for i, d in enumerate(g.days) if i % step == 0]
    if g.before is not None:
        out.append(f'<line x1="{left}" x2="{w - right}" y1="{y(g.before):.1f}" y2="{y(g.before):.1f}" stroke="{MUTED}" stroke-dasharray="4 4"/>')
    ends = []
    for k, (name, vals, colour) in enumerate(g.series):
        for run in runs(vals):
            pts = " ".join(f"{x(i):.1f},{y(vals[i]):.1f}" for i in run)
            if k == 0:
                out.insert(0, f'<polygon points="{x(run[0]):.1f},{y(lo):.1f} {pts} {x(run[-1]):.1f},{y(lo):.1f}" fill="{colour}" fill-opacity=".1"/>')
            out.append(f'<polyline points="{pts}" fill="none" stroke="{colour}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>' if len(run) > 1
                       else f'<circle cx="{x(run[0]):.1f}" cy="{y(vals[run[0]]):.1f}" r="3" fill="{colour}"/>')
        last = next((v for v in reversed(vals) if v is not None), None)
        if last is not None:
            ends.append((y(last), name, TEXT))
    if g.before is not None:
        ends.append((y(g.before), g.before_name, MUTED))
    for at, name, colour in apart(ends, 17, top + 4, h - bottom):
        out.append(f'<text x="{w - right + 10}" y="{at + 4:.1f}" fill="{colour}">{escape(name)}</text>')
    half = (w - left - right) / max(1, len(g.days) - 1) / 2
    for i, d in enumerate(g.days):                                  # hover a day for its numbers
        said = ", ".join(f"{n} {vs[i]:.1f}%" for n, vs, _c in g.series if vs[i] is not None) or "no runs"
        out.append(f'<rect x="{x(i) - half:.1f}" y="{top}" width="{2 * half:.1f}" height="{h - top - bottom}" fill="transparent"><title>{day_name(d, True)}: {escape(said)}</title></rect>')
    names = " and ".join(n for n, _v, _c in g.series)
    return f'<figure><svg viewBox="0 0 {w} {h}" role="img" aria-label="{escape(names)}, per cent by day" font-size="12.5" fill="{MUTED}">{"".join(out)}</svg></figure>'


def runs(vals):
    """The unbroken stretches of a line, as lists of positions: a day without a value is a gap."""
    out, cur = [], []
    for i, v in enumerate(vals):
        if v is None:
            out, cur = out + ([cur] if cur else []), []
        else:
            cur.append(i)
    return out + ([cur] if cur else [])


def apart(labels, gap, low, high):
    """[(y, name, colour)] moved so no two labels at a chart's edge overlap, inside low..high."""
    out = []
    for y, name, colour in sorted(labels):
        out.append((max(y, low, out[-1][0] + gap if out else low), name, colour))
    over = out[-1][0] - high if out else 0
    return [(y - max(0, over), n, c) for y, n, c in out]


def _part(p):
    if isinstance(p, Heading):
        return f"<h2{' class=page' if p.page else ''}>{escape(p.text)}</h2>" + (f'<p class="note">{escape(p.note)}</p>' if p.note else "")
    if isinstance(p, Para):
        return f'<p{" class=note" if p.muted else ""}>{escape(p.text)}</p>'
    if isinstance(p, Share):
        shown = [(s, name, n) for s, name, n in p.parts if n]
        return ('<div class="share">' + "".join(f'<i style="flex:{n} 0 0;background:{ink(s)}"></i>' for s, _name, n in shown) + '</div><ul class="keys">'
                + "".join(f"<li><b>{n:,}</b><span>{_dot(s)}{escape(name)}</span></li>" for s, name, n in shown) + "</ul>")
    if isinstance(p, Grid):
        return '<div class="grid">' + "".join(
            f'<div>{_dot(i.status)}<span><b>{_linked(i.name, i.url)}</b>{" " + escape(i.value) if i.value else ""}{f"<small>{escape(i.sub)}</small>" if i.sub else ""}</span></div>'
            for i in p.items) + "</div>"
    if isinstance(p, Table):
        return _table(p)
    if isinstance(p, Lines):
        return _lines(p)
    if isinstance(p, Section):
        return (f'<details id="{escape(p.anchor)}"{" open" if p.open else ""}><summary>{escape(p.name)}{_chip(p.status, p.word) if p.status else ""}</summary>'
                + (f'<p class="note">{escape(p.note)}</p>' if p.note else "") + "".join(map(_part, p.parts)) + "</details>")
    if isinstance(p, Web):
        return f'<div class="web">{"".join(map(_part, p.parts))}</div>'
    raise TypeError(p)


def _logo(r):
    """The company's logo; nothing when it has a name and no logo; Toner's otherwise."""
    if not r.logo:
        return "" if r.maker else LOGO
    w, _h = logo_size(r.logo, 64, 240)
    pad = 28 if r.logo["plate"] else 0
    return (f'<img{" class=plate" if pad else ""} src="data:image/png;base64,{escape(r.logo["png"])}" width="{r.logo["w"]}" height="{r.logo["h"]}" style="width:{w + pad:.0f}px"'
            f' alt="{escape(r.maker or "Logo")}">')


def html(r):
    """The report as one page of HTML."""
    org = f'<p class="org">{escape(r.org)}</p>' if r.org else ""
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{escape(r.title)}</title>'
            f'<style>{CSS}</style></head><body><header><div class="in"><div><h1>{escape(r.title)}</h1>{org}<p>{"<br>".join(map(escape, r.facts))}</p></div>{_logo(r)}</div></header>'
            f'<main class="in"><p class="verdict">{escape(r.verdict)}</p>' + (f'<p class="detail">{escape(r.detail)}</p>' if r.detail else "")
            + "".join(map(_part, r.parts)) + f'<footer>{"Prepared by " + escape(r.maker) if r.maker else "Made by Toner"}</footer></main></body></html>')
