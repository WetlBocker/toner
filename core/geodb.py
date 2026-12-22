"""Where a public address is, without an API key: DB-IP's free City Lite database, kept on this computer.

DB-IP publishes one file a month in the MaxMind DB format (about 60 MB to download, 125 MB unpacked). Toner fetches it when the
person asks for it, reads it here (Reader), and fetches the next one in the background when it is used in a later month. The
address is not sent to anyone for it. With an API key saved under Settings > Connections that provider is asked instead (core/iplookup.py).

The licence is CC BY 4.0: wherever a result is shown, CREDIT is shown with it, and About names the licence. The file is used as
published, not changed."""
import ipaddress
import logging
import mmap
import os
import re
import struct
import threading
import zlib
from datetime import datetime, timezone

import requests

from core import db, updates

log = logging.getLogger("toner")
HOST = "db-ip.com"
URL = "https://download.db-ip.com/free/dbip-city-lite-{month}.mmdb.gz"
CREDIT = "<a href='https://db-ip.com'>IP Geolocation by DB-IP</a>"
LICENCE = ("IP location data: <a href='https://db-ip.com'>DB-IP City Lite</a>, by DB-IP.com, licensed under "
           "<a href='https://creativecommons.org/licenses/by/4.0/'>CC BY 4.0</a>")
KIND = "DBIP-City"                          # how the file names itself
MAX_SIZE = 1024 * 1024 * 1024               # unpacked: far above what it is, far below what would fill a disk
_FILE = re.compile(r"dbip-city-lite-(\d{4})-(\d{2})\.mmdb")
_lock = threading.Lock()                    # one download at a time
_refresher = None                           # the background refresh: one try each time Toner runs


def today():
    return datetime.now(timezone.utc).date()


# ---------------------------------------------------------------- reading a MaxMind DB file
class Reader:
    """The parts of the MaxMind DB format (maxmind.github.io/MaxMind-DB) a look-up needs: a tree of address bits, then the records.
    Raises ValueError for a file it can't read."""
    MARK = b"\xab\xcd\xefMaxMind.com"

    def __init__(self, path):
        self.file = open(path, "rb")
        try:
            self.map = mmap.mmap(self.file.fileno(), 0, access=mmap.ACCESS_READ)
        except (ValueError, OSError):                           # an empty file
            self.file.close()
            raise ValueError("not a location database") from None
        try:
            at = self.map.rfind(self.MARK, max(0, len(self.map) - 128 * 1024))
            if at < 0:
                raise ValueError("not a location database")
            self.base = at + len(self.MARK)
            self.meta = self._read(0)
            self.nodes, self.bits = self.meta["node_count"], self.meta["record_size"]
            if self.bits not in (24, 28, 32) or self.meta["ip_version"] != 6:
                raise ValueError("a kind of location database Toner doesn't read")
            self.base = self.nodes * self.bits // 4 + 16        # the records start after the tree and 16 empty bytes
            if self.base > at:
                raise ValueError("the location database is cut short")
        except (KeyError, TypeError) as e:
            self.close()
            raise ValueError(f"not a location database ({e})") from None
        except ValueError:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        self.map.close()
        self.file.close()

    @property
    def kind(self):
        return str(self.meta.get("database_type") or "")

    def _read(self, at):
        try:
            return self._value(at)[0]
        except (IndexError, struct.error, RecursionError, UnicodeDecodeError, TypeError) as e:
            raise ValueError(f"the location database is damaged ({type(e).__name__})") from None

    def _bytes(self, at, n):
        got = self.map[self.base + at:self.base + at + n]
        if len(got) != n:
            raise IndexError(at)
        return got

    def _value(self, at):
        """(value, where the next one starts) of the value `at` bytes into the section."""
        first = self._bytes(at, 1)[0]
        kind, at = first >> 5, at + 1
        if kind == 1:                                           # a pointer to a value stored once
            n = (first >> 3 & 3) + 1
            rest = int.from_bytes(self._bytes(at, n), "big")
            to = rest if n == 4 else ((first & 7) << 8 * n | rest) + (0, 2048, 526336)[n - 1]
            return self._value(to)[0], at + n
        if kind == 0:
            kind, at = self._bytes(at, 1)[0] + 7, at + 1
        size = first & 31
        if size > 28:
            n = size - 28
            size, at = int.from_bytes(self._bytes(at, n), "big") + (29, 285, 65821)[n - 1], at + n
        if kind == 7:
            out = {}
            for _ in range(size):
                key, at = self._value(at)
                out[key], at = self._value(at)
            return out, at
        if kind == 11:
            out = []
            for _ in range(size):
                item, at = self._value(at)
                out.append(item)
            return out, at
        if kind == 14:                                          # true or false: the size is the value
            return bool(size), at
        raw = self._bytes(at, size)
        if kind == 2:
            return raw.decode("utf-8"), at + size
        if kind in (3, 15):
            return struct.unpack(">d" if kind == 3 else ">f", raw)[0], at + size
        if kind in (5, 6, 8, 9, 10):
            return int.from_bytes(raw, "big"), at + size
        if kind == 4:
            return raw, at + size
        raise TypeError(f"type {kind}")

    def _child(self, node, right):
        size = self.bits // 4
        raw = self.map[node * size:node * size + size]
        if self.bits == 28:
            return ((raw[3] & 15) << 24 | int.from_bytes(raw[4:], "big")) if right else ((raw[3] >> 4) << 24 | int.from_bytes(raw[:3], "big"))
        return int.from_bytes(raw[size // 2:] if right else raw[:size // 2], "big")

    def get(self, ip):
        """The record for an address, or None when the file has none."""
        ip = ipaddress.ip_address(str(ip))
        bits, node = int(ip), 0                                 # (IPv4 is stored as ::a.b.c.d)
        for i in range(127, -1, -1):
            node = self._child(node, bits >> i & 1)
            if node >= self.nodes:
                break
        return self._read(node - self.nodes - 16) if node > self.nodes else None


# ---------------------------------------------------------------- the file on this computer
def folder():
    return db.base_path().parent / "ipdata"


def installed():
    """The newest file here, or None."""
    d = folder()
    found = sorted(p for p in d.iterdir() if _FILE.fullmatch(p.name)) if d.is_dir() else []
    return found[-1] if found else None


def _month():
    p = installed()
    return tuple(int(x) for x in _FILE.fullmatch(p.name).groups()) if p else None


def month_name():
    """'December 2026', or '' without a file."""
    m = _month()
    return f"{('January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December')[m[1] - 1]} {m[0]}" if m else ""


def stale():
    """True when a file is here and a later month has begun."""
    m = _month()
    return bool(m) and m < (today().year, today().month)


def remove():
    p = installed()
    while p is not None:
        os.remove(p)
        p = installed()


def lookup(ip):
    """[(label, value)] for an address, from the file here; [] when the file doesn't have it. Raises ValueError (unreadable) or OSError."""
    p = installed()
    if p is None:
        raise ValueError("The location data has not been downloaded.")
    with Reader(p) as r:
        rec = r.get(ip) or {}

    def name(part):
        return ((part or {}).get("names") or {}).get("en") or ""
    country, place = rec.get("country") or {}, rec.get("location") or {}
    code = country.get("iso_code") or ""
    where = f"{place['latitude']:.4f}, {place['longitude']:.4f}" if "latitude" in place and "longitude" in place else ""
    rows = [("City", name(rec.get("city"))), ("Region", ", ".join(filter(None, map(name, rec.get("subdivisions") or [])))),
            ("Country", f"{name(country)} ({code})" if name(country) and code else name(country) or code),
            ("Continent", name(rec.get("continent"))), ("Coordinates", where)]
    return [(k, v) for k, v in rows if v]


# ---------------------------------------------------------------- fetching it
def download(progress=None, cancel=None):
    """Fetch this month's file, or last month's in the days before this month's is published. Returns its path. Raises
    updates.UpdateError, leaving the file that was here in place."""
    with _lock:
        now = today()
        before = (now.year, now.month - 1) if now.month > 1 else (now.year - 1, 12)
        for year, month in ((now.year, now.month), before):
            target = folder() / f"dbip-city-lite-{year}-{month:02}.mmdb"
            if target.exists():                                  # (a month's file doesn't change once it is out)
                return target
            if _fetch(URL.format(month=f"{year}-{month:02}"), target, progress, cancel):
                for p in folder().iterdir():
                    if p != target:
                        try:
                            os.remove(p)
                        except OSError:                          # being read at this moment: the next download takes it
                            pass
                return target
        raise updates.UpdateError("The location data could not be found at DB-IP. Try again later.")


def _fetch(url, target, progress, cancel):
    """Download and unpack one month's file. False when DB-IP has none for that month."""
    updates._check_url(url, (HOST,))
    part = target.with_name(target.name + ".part")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with requests.get(url, stream=True, timeout=30, headers={"User-Agent": "Toner"}, **updates._proxies(url)) as r:
            if r.status_code == 404:
                return False
            r.raise_for_status()
            updates._check_url(r.url, (HOST,))
            total, got, size = int(r.headers.get("Content-Length") or 0), 0, 0
            unzip = zlib.decompressobj(31)
            with open(part, "wb") as out:
                for block in r.raw.stream(updates.CHUNK, decode_content=False):
                    if cancel is not None and cancel.is_set():
                        raise updates.UpdateError("cancelled")
                    got += len(block)
                    while block:                                 # a piece at a time: a hostile file can't fill the memory
                        data = unzip.decompress(block, 4 * 1024 * 1024)
                        size += len(data)
                        if size > MAX_SIZE:
                            raise updates.UpdateError("The location data is larger than it should be. It was discarded.")
                        out.write(data)
                        block = unzip.unconsumed_tail
                    if progress:
                        progress(got, total)
        if not unzip.eof:
            raise updates.UpdateError("The download of the location data was cut short. Try again.")
        with Reader(part) as r:
            if not r.kind.startswith(KIND):
                raise ValueError(f"it calls itself {r.kind[:40]!r}")
            r.get("8.8.8.8")
        os.replace(part, target)
        return True
    except (zlib.error, ValueError) as e:
        raise updates.UpdateError(f"The location data could not be read, so it was discarded: {e}") from None
    except requests.exceptions.SSLError as e:
        raise updates.UpdateError(f"The download from DB-IP failed its security check: {updates._ssl_reason(e)}. {updates.trust.SSL_HINT}") from None
    except requests.RequestException as e:
        raise updates.UpdateError(f"The location data could not be downloaded: {type(e).__name__}: {str(e)[:100]}") from None
    except OSError as e:
        raise updates.UpdateError(f"The location data could not be saved in {target.parent}: {e.strerror or e}") from None
    finally:
        if part.exists():
            try:
                os.remove(part)
            except OSError:
                pass


def refresh():
    """After a look-up: when a new month has begun, fetch its file in the background. One try each time Toner runs; the file here
    keeps working if it fails."""
    global _refresher
    if _refresher is not None or not stale():
        return

    def run():
        try:
            download()
        except Exception as e:
            log.info("location data: not refreshed: %s", e)
    _refresher = threading.Thread(target=run, daemon=True)
    _refresher.start()
