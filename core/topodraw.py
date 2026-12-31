"""Where the topology map's tiles, lines and port labels go: a tree with each device under the one it hangs from, right-angled lines, and
labels that keep clear of the names. A position is the centre of a tile; its name is written to the right. Nothing here touches the window."""
import math
import re

TILE = 40                            # a tile's side
TEXT = 30                            # a tile's centre -> where its name starts
GAP = 36                             # between two tiles' names, side by side
LEAD = 22                            # a tile's bottom -> the first line that turns
STEP = 12                            # between two lines that turn under the same tile
DROP = 84                            # the last turn -> the tile below: room for a label at each end, and a line between tiles of one row
LEVELS = 8                           # more lines than this under one tile share the last turn
FOLD = 6                             # a device with more single neighbours than this has them in columns
COLUMN = 8                           # the most tiles in a column
COLUMN_STEP = 58
STUB = 124                           # a column's upright line -> its tiles' left side: room for both ports
SHARE = 72                           # ... and that much more for each further router of a column of networks
HALF = TILE / 2


def _natural(text):
    return [(0, int(x), "") if x.isdigit() else (1, 0, x) for x in re.findall(r"\d+|\D+", (text or "").lower())]


def tree(nodes, links, roles, pinned=(), widths=None):
    """The Tiers layout: the pinned tiles (else the routers and firewalls, else the best-connected device) on top, every other device under
    the one it hangs from, in the order of that one's ports; parts of the network that are not linked stand side by side. `widths`: {node:
    how wide its name is}. Returns ({node: (x, y)}, {node: x of the upright line it is reached from}) - the second for tiles in a column."""
    names, widths = sorted(nodes, key=lambda n: (n.lower(), n)), widths or {}
    if not names:
        return {}, {}
    near, port = {n: set() for n in names}, {}
    for l in links:
        a, b = l["a"], l["b"]
        if a in near and b in near and a != b:
            near[a].add(b)
            near[b].add(a)
            port.setdefault((a, b), l.get("a_port") or "")
            port.setdefault((b, a), l.get("b_port") or "")
    under = lambda n: sorted(near[n], key=lambda m: (_natural(port.get((n, m))), m.lower(), m))
    top = [n for n in names if n in pinned]
    if not top:
        cabled = {l[s] for l in links if not l.get("guest") for s in "ab"}
        inside = {l["b"] for l in links if l.get("guest") and l["a"] in cabled}      # a virtual firewall stands under its host, where that has a cable, unless there is no other
        edge = [n for n in names if roles.get(n) in ("router", "firewall")]
        top = [n for n in edge if n not in inside] or edge
    left, start = [n for n in names if n not in set(top)], []
    for n in top:                                                      # tops that are linked stand next to each other
        stack = [n]
        while stack:
            m = stack.pop()
            if m not in start:
                start.append(m)
                stack.extend(x for x in reversed(under(m)) if x in set(top) and x not in start)
    tier, kids, order, roots, parent = {}, {n: [] for n in names}, [], [], {}
    nets = {n for n in names if (nodes[n] or {}).get("net")} if isinstance(nodes, dict) else set()

    def beside(n):
        """The routers that are in at least two networks this one is in: a pair stands side by side, not one under a network of the other."""
        met = [q for m in near[n] & nets for q in near[m]]
        return sorted({q for q in met if q not in tier and q not in nets and met.count(q) > 1}) if n not in nets else []

    def grow(frontier):
        roots.extend(frontier)
        for n in frontier:
            tier[n] = 0
        while frontier:
            below = []
            for n in frontier:                                         # grows while it is gone through: a router's pair comes right after it
                for q in beside(n):
                    tier[q] = tier[n]
                    row = kids[parent[n]] if n in parent else roots
                    row.insert(row.index(n) + 1, q)
                    if n in parent:
                        parent[q] = parent[n]
                    frontier.insert(frontier.index(n) + 1, q)
                order.append(n)
                for m in under(n):
                    if m not in tier:
                        tier[m] = tier[n] + 1
                        parent[m] = n
                        kids[n].append(m)
                        below.append(m)
            frontier = below

    if start:
        grow(start)
    held = {l["b"] for l in links if l.get("guest")}                          # virtual machines and Wi-Fi clients: a host with many is not the middle of the network
    for n in sorted(left, key=lambda n: (n in held, -len(near[n] - held), -len(near[n]), n.lower(), n)):          # a part with none on top hangs from its best-connected device
        if n not in tier:
            grow([n])
    reach = lambda n: TEXT + max(60, widths.get(n, 60))
    alone = lambda m: not kids[m] and (len(near[m]) == 1 or m in nets and len(near[m]) < 5)      # a network can hang from several routers
    wide, blocks = {}, {}                                              # node -> (how far left, how far right its own part goes); what hangs under it
    for n in reversed(order):
        same = {}
        for m in kids[n]:
            if alone(m):
                same.setdefault(frozenset(near[m]), []).append(m)
        fold = {m for ms in same.values() if len(ms) > FOLD for m in ms}
        row = [([m], *wide[m], 0) for m in kids[n] if m not in fold]
        for ups, folded in same.items():
            if folded[0] not in fold:
                continue
            stub = STUB + SHARE * (len(ups) - 1)
            size = math.ceil(len(folded) / math.ceil(len(folded) / COLUMN))      # columns of about the same height
            for i in range(0, len(folded), size):
                col = folded[i:i + size]
                row.append((col, 0.0, stub + HALF + max(reach(m) for m in col), stub))
        x, placed = 0.0, []
        for what, l, r, stub in row:
            placed.append((what, x + l, x, x + l + r, stub))
            x += l + r + GAP
        mid = (placed[0][1] + placed[-1][1]) / 2 if placed else 0
        blocks[n] = [(what, at - mid, stub) for what, at, _l, _r, stub in placed]
        wide[n] = (max([HALF] + [mid - l for _w, _a, l, _r, _s in placed]), max([reach(n)] + [r - mid for _w, _a, _l, r, _s in placed]))
    ys = {t: 1000.0 * t for t in range(max(tier.values()) + 1)}       # where the lines turn says how far apart the tiers have to be
    pos, columns, x = {}, {}, 0.0
    for n in roots:
        pos[n] = (x + wide[n][0], ys[0])
        x += sum(wide[n]) + GAP * 2
    for n in order:
        for what, dx, stub in blocks[n]:
            for i, m in enumerate(what):
                if stub:
                    columns[m] = pos[n][0] + dx
                    pos[m] = (pos[n][0] + dx + stub + HALF, ys[tier[m]] + i * COLUMN_STEP)
                else:
                    pos[m] = (pos[n][0] + dx, ys[tier[m]])
    linked = [l for l in links if l["a"] in pos and l["b"] in pos]
    deepest = {}
    for (up, _x), (_leave, lane) in _turns(_runs(linked, pos, columns)[0], pos, columns).items():
        deepest[tier[up]] = max(deepest.get(tier[up], 0), lane)
    y, moved = 60.0, {}
    for t in ys:
        moved[t] = y - ys[t]
        y += TILE + LEAD + STEP * deepest.get(t, 0) + DROP
    return {n: (px, py + moved[tier[n]]) for n, (px, py) in pos.items()}, columns


def _runs(links, pos, columns):
    """The cables between two devices as one run each: ([(upper, lower, link numbers)], [(left, right, link numbers)] for two in one row)."""
    groups = {}
    for i, l in enumerate(links):
        if l["a"] != l["b"]:
            groups.setdefault(frozenset((l["a"], l["b"])), []).append(i)
    down, level = [], []
    for k, idx in groups.items():
        ends = sorted(k, key=lambda n: (pos[n][1], pos[n][0], n))
        if abs(pos[ends[0]][1] - pos[ends[1]][1]) <= TILE and ends[1] not in columns:
            level.append((*sorted(ends, key=lambda n: (pos[n][0], n)), idx))
        else:
            down.append((*ends, idx))
    return down, level


def _spread(count, i, room):
    return 0.0 if count < 2 else -room + 2 * room * i / (count - 1)


def _landings(down, pos, columns):
    """{lower: its upper tiles, left to right} and {(upper, lower): x where that line comes down}."""
    into, land = {}, {}
    for up, low, _idx in down:
        into.setdefault(low, []).append(up)
    for low, ups in into.items():
        ups.sort(key=lambda n: (pos[n][0], n))
        for i, up in enumerate(ups):
            land[up, low] = columns[low] if low in columns else pos[low][0] + _spread(len(ups), i, 14)
    return into, land


def _turns(down, pos, columns):
    """{(upper, x where a line comes down): (x where it leaves, its lane)}. Lines leave a tile in the order they come down; the outer ones
    turn first, so they do not cross, and lines of different tiles that would run over each other take a lane each."""
    below, out, rows = {}, {}, {}
    for (up, _low), x in _landings(down, pos, columns)[1].items():
        below.setdefault(up, set()).add(round(x, 1))
    for up, xs in below.items():
        xs, ux = sorted(xs), pos[up][0]
        west, east = [x for x in xs if x < ux - 16], [x for x in xs if x > ux + 16][::-1]
        for i, x in enumerate(xs):
            out[up, x] = (x if ux - 16 <= x <= ux + 16 else ux + _spread(len(xs), i, 16), 0)
        for side in (west, east):
            for depth, x in enumerate(side):
                rows.setdefault(round(pos[up][1]), []).append((depth, up, x, side[depth - 1] if depth else None))
    for row in rows.values():
        lanes = {}
        for depth, up, x, outer in sorted(row, key=lambda r: (r[0], pos[r[1]][0], r[2])):
            leave = out[up, x][0]
            a, b = min(leave, x), max(leave, x)
            lane = out[up, outer][1] + 1 if outer is not None else 0
            while lane < LEVELS - 1 and any(who != up and a < q and b > p for p, q, who in lanes.get(lane, ())):
                lane += 1
            lane = min(lane, LEVELS - 1)
            lanes.setdefault(lane, []).append((a, b, up))
            out[up, x] = (leave, lane)
    return out


def _both(a, b):
    return " ⇄ ".join(x for x in (a, b) if x)


def _joined(texts):
    return ", ".join(dict.fromkeys(x for x in texts if x))


def elbows(links, pos, texts, columns=None):
    """Right-angled lines for tiles in tiers. `texts`: (port at a, port at b) as written, per link. Returns per link {'points': [(x, y)],
    'labels': [(text, x, y, side)]}: side -1 has the label end at x, 0 centres it there, 1 starts it there. Cables between the same two
    devices run side by side, and the first of them has the labels of all."""
    columns, out = columns or {}, [None] * len(links)
    down, level = _runs(links, pos, columns)
    into, land = _landings(down, pos, columns)
    turn = _turns(down, pos, columns)
    said = lambda n, idx: _joined(texts[i][0] if links[i]["a"] == n else texts[i][1] for i in idx)
    for up, low, idx in down:
        x = land[up, low]
        leave, depth = turn[up, round(x, 1)]
        top, foot = pos[up][1] + HALF, pos[low][1] - HALF
        bend = top + LEAD + STEP * depth
        a, b = said(up, idx), said(low, idx)
        if low in columns:
            y, side = pos[low][1], pos[low][0] - HALF
            for j, i in enumerate(idx):
                dy = (j - (len(idx) - 1) / 2) * 7
                out[i] = {"points": [(leave, top), (leave, bend), (x, bend), (x, y + dy), (side, y + dy)], "labels": []}
            if len(into[low]) > 1:                                     # they come in as one line, with what each of them would say
                a, b = _joined(said(n, [i for u, m, ids in down if (u, m) == (n, low) for i in ids]) for n in into[low]) if up == into[low][0] else "", ""
            out[idx[0]]["labels"] = [(_both(a, b), (x + side) / 2, y, 0)] if a or b else []
        else:
            if bend > foot - 12:
                bend = (top + foot) / 2
            for j, i in enumerate(idx):
                dx = (j - (len(idx) - 1) / 2) * 7
                pts = [(leave + dx, top), (x + dx, foot)] if abs(leave - x) < 1 else [(leave + dx, top), (leave + dx, bend), (x + dx, bend), (x + dx, foot)]
                out[i] = {"points": pts, "labels": []}
            n = into[low].index(up)
            side = 0 if len(into[low]) < 2 else -1 if n < (len(into[low]) - 1) / 2 else 1 if n > (len(into[low]) - 1) / 2 else 0
            at = x + (-8 * side)
            if foot - bend >= 50:
                out[idx[0]]["labels"] = [t for t in ((a, at, bend + 16, side), (b, at, foot - 14, side)) if t[0]]
            elif a or b:
                out[idx[0]]["labels"] = [(_both(a, b), at, (bend + foot) / 2, side)]
        for i in idx:
            if links[i]["a"] != up:
                out[i]["points"].reverse()
    lanes = {}
    for a, b, idx in level:                                            # two tiles of one row: over the top, clear of the names between them
        row = round(min(pos[a][1], pos[b][1]) / TILE)
        x1, x2 = pos[a][0] + 17, pos[b][0] - 17
        if x2 <= x1:
            x1, x2 = pos[a][0], pos[b][0]
        lane = next(k for k in range(len(links) + 1) if all(x2 < p or x1 > q for p, q in lanes.get((row, k), ())))
        lanes.setdefault((row, lane), []).append((x1, x2))
        y = min(pos[a][1], pos[b][1]) - HALF - 40 - 20 * lane
        for j, i in enumerate(idx):
            d = (j - (len(idx) - 1) / 2) * 6
            pts = [(x1 - d, pos[a][1] - HALF), (x1 - d, y + d), (x2 + d, y + d), (x2 + d, pos[b][1] - HALF)]
            out[i] = {"points": pts if links[i]["a"] == a else pts[::-1], "labels": []}
        one, two = said(a, idx), said(b, idx)
        if x2 - x1 > 260:
            out[idx[0]]["labels"] = [t for t in ((one, x1 + 14, y, 1), (two, x2 - 14, y, -1)) if t[0]]
        elif one or two:
            out[idx[0]]["labels"] = [(_both(one, two), (x1 + x2) / 2, y, 0)]
    return [r or {"points": [pos[l["a"]], pos[l["b"]]], "labels": []} for r, l in zip(out, links)]


class _Room:
    """The room taken on the map, to find a free place for a label."""
    CELL = 80

    def __init__(self):
        self.cells = {}

    def _at(self, box):
        x1, y1, x2, y2 = (int(v // self.CELL) for v in box)
        return [(i, j) for i in range(x1, x2 + 1) for j in range(y1, y2 + 1)]

    def free(self, box):
        return not any(box[0] < q[2] and box[2] > q[0] and box[1] < q[3] and box[3] > q[1] for c in self._at(box) for q in self.cells.get(c, ()))

    def take(self, box):
        for c in self._at(box):
            self.cells.setdefault(c, []).append(box)


def straight(links, pos, texts, widths=None, char=6.6):
    """Straight lines from tile to tile, for a map that is not in tiers; cables between the same two run side by side. A label stands on the
    line at the first place, from its own end, where it covers no name, tile or other label. Returns what elbows does."""
    widths, seen, out = widths or {}, {}, []
    room, count = _Room(), {}
    for n, (x, y) in pos.items():
        room.take((x - HALF, y - HALF, x + TEXT + widths.get(n, 60), y + HALF))
    for l in links:
        k = frozenset((l["a"], l["b"]))
        count[k] = count.get(k, 0) + 1
    for l, (ta, tb) in zip(links, texts):
        k = frozenset((l["a"], l["b"]))
        seen[k] = j = seen.get(k, -1) + 1
        (x1, y1), (x2, y2) = pos[l["a"]], pos[l["b"]]
        size = math.hypot(x2 - x1, y2 - y1) or 1.0
        ux, uy = (x2 - x1) / size, (y2 - y1) / size
        d = (j - (count[k] - 1) / 2) * 9 * (1 if l["a"] <= l["b"] else -1)
        x1, y1, x2, y2 = x1 - uy * d, y1 + ux * d, x2 - uy * d, y2 + ux * d

        labels = []
        for text, sx, sy, dx, dy in ((ta, x1, y1, ux, uy), (tb, x2, y2, -ux, -uy)):
            if not text:
                continue
            half = len(text) * char / 2 + 7
            box = lambda t: (sx + dx * t - half, sy + dy * t - 10, sx + dx * t + half, sy + dy * t + 10)
            t = next((t for t in range(30, int(size * 0.8), 8) if room.free(box(t))), min(48, size * 0.3))
            room.take(box(t))
            labels.append((text, sx + dx * t, sy + dy * t, 0))
        out.append({"points": [(x1, y1), (x2, y2)], "labels": labels})
    return out
