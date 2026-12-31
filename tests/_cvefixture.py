"""A small CVE database in the real format (_cve_schema.sql is toner-cve-data's own), and a signed release of it, for the tests."""
import base64
import hashlib
import json
import lzma
import os
import sqlite3
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from core.tonercve.versions import parse

HERE = os.path.dirname(os.path.abspath(__file__))
PRODUCTS = {"fortinet:fortios": ("Fortinet FortiOS", "numeric", "unconfirmed"), "cisco:ios_xe": ("Cisco IOS XE", "iosxe", "unconfirmed"), "cisco:ios": ("Cisco IOS", "ios", "unconfirmed"),
            "cisco:adaptive_security_appliance_software": ("Cisco ASA", "asa", "unconfirmed"), "paloaltonetworks:pan-os": ("Palo Alto PAN-OS", "panos", "unconfirmed"),
            "juniper:junos": ("Juniper Junos", "junos", "unconfirmed"), "mikrotik:routeros": ("MikroTik RouterOS", "numeric", "unconfirmed"),
            "arubanetworks:arubaos": ("HPE Aruba ArubaOS", "numeric", "unconfirmed"), "hpe:arubaos-cx": ("HPE Aruba AOS-CX", "hpe", "unconfirmed"),
            "hpe:arubaos-switch": ("HPE Aruba AOS-S (ProCurve)", "hpe", "unconfirmed"), "vmware:esxi": ("VMware ESXi", "esxi", "unconfirmed"),
            "vmware:vcenter_server": ("VMware vCenter Server", "vcenter", "unconfirmed"), "ui:unifi_network_application": ("UniFi Network", "unifi", "unconfirmed"),
            "ui:unifi_os": ("UniFi OS", "unifi", "unconfirmed"), "ui:unifi_express_7_firmware": ("UniFi OS on UniFi Express 7", "unifi", "unconfirmed"),
            "microsoft:windows_server_2022": ("Windows Server 2022", "numeric", "clean")}


def key():
    return Ed25519PrivateKey.generate()


def public(k):
    return base64.b64encode(k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


def key_id(k):
    return hashlib.sha256(base64.b64decode(public(k))).hexdigest()[:16]


def database(cves, built_at="2026-12-22T10:00:00Z", read_at=None, user_version=1, without=(), schemes=None):
    """The file's bytes. cves: [{cve, product, start, end (excluded), exact, fixed, condition, precise, data, status, cvss, kev, title, summary}];
    without a product the CVE is only in the list of every CVE. `without` leaves these products out; `schemes` {product: name} gives one a
    version scheme this Toner may not know."""
    path = os.path.join(tempfile.mkdtemp(prefix="cvefix_"), "x.db")
    c = sqlite3.connect(path)
    with open(os.path.join(HERE, "_cve_schema.sql"), encoding="utf-8") as f:
        c.executescript(f.read())
    c.execute(f"PRAGMA user_version = {user_version}")
    c.execute("INSERT INTO meta VALUES ('built_at', ?)", (built_at,))
    for name, notice in (("nvd", "This product uses the NVD API but is not endorsed or certified by the NVD."), ("cve", "Copyright © The MITRE Corporation."), ("kev", "CISA, public domain.")):
        c.execute("INSERT INTO sources VALUES (?, ?, 1, 0, ?)", (name, read_at or built_at, notice))
    for name, rest in ((n, r) for n, r in PRODUCTS.items() if n not in without):
        c.execute("INSERT INTO products (name, label, scheme, no_match_means) VALUES (?, ?, ?, ?)", (name, *rest))

    def version(scheme, raw):
        if raw is None:
            return None
        v = parse(scheme, raw)
        c.execute("INSERT OR IGNORE INTO versions (scheme, raw, sort_key, branch) VALUES (?, ?, ?, ?)", (scheme, raw, v.key, v.branch))
        return c.execute("SELECT id FROM versions WHERE scheme = ? AND raw = ?", (scheme, raw)).fetchone()[0]
    for x in cves:
        score = x.get("cvss")
        c.execute("INSERT OR IGNORE INTO cves (cve, nvd_status, nvd_analysed, published, modified, cvss, cvss_vector, cvss_source, kev_added, title, summary) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                  (x["cve"], x.get("status", "Analyzed"), int(x.get("status", "Analyzed") == "Analyzed"), "2026-01-01", "2026-01-02", score, score and "CVSS:3.1/x", score and "nvd@nist.gov",
                   x.get("kev"), x.get("title"), x.get("summary")))
        if not x.get("product"):
            continue
        cid = c.execute("SELECT id FROM cves WHERE cve = ?", (x["cve"],)).fetchone()[0]
        pid, scheme = c.execute("SELECT id, scheme FROM products WHERE name = ?", (x["product"],)).fetchone()
        c.execute("INSERT INTO cve_products VALUES (?, ?, ?, 'absent')", (cid, pid, x.get("data", "full")))
        if x.get("data") == "none":
            continue
        cond = None
        if x.get("condition"):
            c.execute("INSERT OR IGNORE INTO conditions (text) VALUES (?)", (x["condition"],))
            cond = c.execute("SELECT id FROM conditions WHERE text = ?", (x["condition"],)).fetchone()[0]
        exact, start, end = (version(scheme, x.get(k)) for k in ("exact", "start", "end"))
        kind = "exact" if exact else "range" if start or end else "all"
        c.execute("INSERT INTO affected (cve_id, product_id, source, status, kind, precise, exact_id, start_id, start_incl, end_id, end_incl, condition_id) VALUES (?,?,'nvd','affected',?,?,?,?,?,?,?,?)",
                  (cid, pid, kind, int(x.get("precise", True)), exact, start, 1 if start else None, end, 0 if end else None, cond))
        for raw in x.get("fixed", []):
            c.execute("INSERT INTO fixed VALUES (?, ?, ?, 'nvd', 'range_end')", (cid, pid, version(scheme, raw)))
    c.execute("PRAGMA ignore_check_constraints = ON")
    for name, scheme in (schemes or {}).items():
        c.execute("UPDATE products SET scheme = ? WHERE name = ?", (scheme, name))
    c.commit()
    c.close()
    with open(path, "rb") as f:
        return f.read()


def release(data, k, sequence, base, built_at="2026-12-22T10:00:00Z", signers=None, **over):
    """(manifest bytes, the .xz) of a release signed by `k` (or by `signers`); `over` changes manifest fields before signing."""
    packed = lzma.compress(data, preset=0)
    m = {"schema": 1, "sequence": sequence, "built_at": built_at, "url": f"{base}/cve.sqlite.xz", "sha256": hashlib.sha256(packed).hexdigest(), "size": len(packed),
         "unpacked_size": len(data), "sources": {n: {"read_at": built_at, "records": 1, "carried": False} for n in ("cve", "kev", "nvd")}, "rows": {}, "products": {}, **over}
    text = json.dumps(m)
    return json.dumps({"payload": text, "signatures": {key_id(s): base64.b64encode(s.sign(text.encode())).decode() for s in signers or [k]}}).encode(), packed


def install(data, sequence=1766397600, built_at="2026-12-22T10:00:00Z"):
    """Put a database in place as if it had been downloaded, with a key of its own that Toner then trusts."""
    from core import cvedb
    k = key()
    manifest, _packed = release(data, k, sequence, "https://github.com/x", built_at)
    cvedb.KEYS = (public(k),)
    cvedb.folder().mkdir(parents=True, exist_ok=True)
    (cvedb.folder() / f"toner-cve-{sequence}.db").write_bytes(data)
    (cvedb.folder() / f"toner-cve-{sequence}.json").write_bytes(manifest)
