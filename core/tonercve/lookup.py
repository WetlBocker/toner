"""The reference reader: what the database says about one product and version. The pre-publish checks use it, and Toner should give the
same answers. Read only; needs nothing outside the standard library."""
import re
from collections import defaultdict
from typing import NamedTuple

from .versions import line, parse

FORMAT = 1


class Hit(NamedTuple):
    cve: str
    sources: tuple          # 'nvd', 'vendor' or both
    confirmed: bool         # False: no matching statement settles it for this version; show it as 'may be affected'
    conditions: tuple       # hardware or setup it is limited to; empty: none stated, by at least one matching statement
    fixed: tuple            # releases in this version's branch that fix it, as published; empty: none stated
    fixed_elsewhere: tuple  # later releases in other branches that fix it


class Answer(NamedTuple):
    state: str              # 'affected', 'clean' or 'unconfirmed'
    hits: list
    uncheckable: list       # CVEs of this product that did not match, but whose version data neither source gives in full


_LINES = re.compile(r"([A-Z]{1,2}(?:/[A-Z]{1,2})*)(?:: .*)?", re.S)      # HPE switches: a statement about some hardware lines only


def check_format(db):
    got = db.execute("PRAGMA user_version").fetchone()[0]
    if got != FORMAT:
        raise ValueError(f"database format {got}, this reader knows {FORMAT}")


def _covers(row, v):
    """Whether one `affected` row holds version `v`. An inclusive end without a Junos build number holds every build of that release."""
    if row["branch"] is not None:
        return row["branch"] in v.trains
    if row["start"] is not None and (v.key < row["start"] or v.key == row["start"] and not row["start_incl"]):
        return False
    if row["end"] is not None:
        return v.base <= row["end"] if row["end_incl"] else v.key < row["end"]
    return True


ROWS = """
SELECT a.cve_id, a.source, a.status, a.precise, a.branch, a.start_incl, a.end_incl, s.sort_key AS start, e.sort_key AS end, c.text AS condition
FROM affected a LEFT JOIN versions s ON s.id = a.start_id LEFT JOIN versions e ON e.id = a.end_id
LEFT JOIN conditions c ON c.id = a.condition_id
WHERE a.product_id = :p AND """


def lookup(db, product, version):
    """The Answer for `product` (NVD's vendor:product) at `version`. ValueError for a product the database does not hold."""
    cur = db.cursor()
    cur.row_factory = lambda c, r: {d[0]: x for d, x in zip(c.description, r)}
    p = cur.execute("SELECT * FROM products WHERE name = ?", (product,)).fetchone()
    if not p:
        raise ValueError(f"no such product: {product}")
    blind = [r["cve"] for r in cur.execute("SELECT cve FROM cve_products JOIN cves ON id = cve_id WHERE product_id = ? AND nvd_data <> 'full' AND vendor_data <> 'full'"
                                           " AND nvd_status IS NOT 'Rejected' ORDER BY id DESC", (p["id"],))]
    v = parse(p["scheme"], version)
    if v is None:
        return Answer("unconfirmed", [], blind)
    rows = cur.execute(ROWS + "a.exact_id IN (SELECT id FROM versions WHERE scheme = :s AND sort_key IN (:k, :b))",
                       {"p": p["id"], "s": p["scheme"], "k": v.key, "b": v.base}).fetchall()
    rows += [r for r in cur.execute(ROWS + "a.exact_id IS NULL", {"p": p["id"]}) if _covers(r, v)]
    mine = line(p["scheme"], version)
    rows = [r for r in rows if not mine or not (m := _LINES.fullmatch(r["condition"] or "")) or mine in m[1].split("/")]
    yes, no = defaultdict(list), set()
    for r in rows:
        if r["status"] == "affected":
            yes[r["cve_id"]].append(r)
        elif r["condition"] is None and r["precise"]:                      # 'not affected on this model' says nothing about the other models
            no.add((r["cve_id"], r["source"]))
    hits = []
    for cve_id, found in yes.items():
        found = [r for r in found if (cve_id, r["source"]) not in no]      # a source's 'unaffected' overrides only that source
        name = cur.execute("SELECT cve, nvd_status FROM cves WHERE id = ?", (cve_id,)).fetchone()
        if not found or name["nvd_status"] == "Rejected":
            continue
        firm = [r for r in found if r["precise"]]
        if not firm and _settled(cur, p["id"], cve_id, {r["source"] for r in found}):
            continue
        limits = {r["condition"] for r in firm or found}
        hits.append(Hit(name["cve"], tuple(sorted({r["source"] for r in found})), bool(firm),
                        () if None in limits else tuple(sorted(limits)), *_fixes(cur, p["id"], cve_id, v)))
    matched = {h.cve for h in hits}
    blind = [c for c in blind if c not in matched]
    hits.sort(key=lambda h: [-int(x) for x in h.cve.split("-")[1:]])
    if any(h.confirmed for h in hits):
        state = "affected"
    elif any(r["precise"] for r in rows) or p["no_match_means"] == "clean":
        state = "clean"
    else:
        state = "unconfirmed"
    return Answer(state, hits, blind)


def _settled(cur, product_id, cve_id, vague):
    """Whether another source than the `vague` ones gives readable ranges for this CVE. None of them matched, so they answer the question.
    A list of exact versions does not: it cannot speak for a release newer than itself."""
    got = cur.execute("""SELECT DISTINCT source FROM affected a JOIN cve_products USING (product_id, cve_id)
                         WHERE product_id = ? AND cve_id = ? AND kind = 'range' AND precise AND status = 'affected' AND iif(a.source = 'nvd', nvd_data, vendor_data) = 'full'
                         AND NOT EXISTS (SELECT 1 FROM affected x WHERE x.product_id = a.product_id AND x.cve_id = a.cve_id
                                         AND x.source = a.source AND x.kind = 'exact')""", (product_id, cve_id))
    return any(r["source"] not in vague for r in got)


def _fixes(cur, product_id, cve_id, v):
    """(in this branch, in others): later releases named as fixed, lowest first. One that is itself listed as affected is left out."""
    here, other, last = [], [], None
    for r in cur.execute("""SELECT DISTINCT raw, sort_key, branch FROM fixed f JOIN versions ON id = version_id
                            WHERE f.product_id = :p AND f.cve_id = :c AND sort_key > :k AND NOT EXISTS (
                                SELECT 1 FROM affected a JOIN versions x ON x.id = a.exact_id
                                WHERE a.product_id = :p AND a.cve_id = :c AND a.status = 'affected' AND x.sort_key = versions.sort_key)
                            ORDER BY sort_key, raw""", {"p": product_id, "c": cve_id, "k": v.key}):
        if r["sort_key"] != last:                          # two sources may write the same release differently
            (here if r["branch"] == v.branch else other).append(r["raw"])
        last = r["sort_key"]
    return tuple(here), tuple(other)
