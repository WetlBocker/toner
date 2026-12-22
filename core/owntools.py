"""Command-line tools Toner fetches for itself on Windows: iperf3, the Bitwarden CLI and the 1Password CLI.

Each is one zip from the people who publish it. Its version, address, size and SHA-256 are written here, so a download that is
not exactly the file this version of Toner was released with is thrown away. The program is unpacked into Toner's own data folder
(tools\\<tool>\\<version>) and run from there: PATH is not touched, nothing is installed for anyone else, and no administrator is
needed. A newer Toner that knows a newer version offers Update..., which replaces the old copy.

nmap is not here on purpose: its licence does not let another program fetch or carry it without permission, so it comes from its
own installer (core/installer.py).

To move a tool to a new version: change its version, take the size and SHA-256 from the publisher's release page, and compare them
with a copy you downloaded yourself."""
import os
import shutil
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

from core import db, platforms, updates


@dataclass(frozen=True)
class Download:
    version: str
    url: str
    sha256: str
    size: int
    files: tuple            # what is kept from the zip: the program first, then what it needs beside it
    host: str               # the site it comes from (named in the window); redirects must stay with it, or with GitHub's own storage


DOWNLOADS = {
    "iperf3": Download("3.22.2", "https://github.com/ar51an/iperf3-win-builds/releases/download/3.22.2/iperf-3.22.2-win64.zip",
                       "9f72d0526ce9c8768a3ec5b3fc2e6ed4ec2a45412c5522a9e267941d429c25af", 1214289, ("iperf3.exe", "cygwin1.dll"), "github.com"),
    # the open-source (GPL) build, signed by Bitwarden Inc.
    "bw": Download("2026.11.2", "https://github.com/bitwarden/clients/releases/download/cli-v2026.11.2/bw-oss-windows-2026.11.2.zip",
                   "3df4c909169089a7dae44e7b023ddf6a256720535129e1d105181ac728afcf5e", 42630783, ("bw.exe",), "github.com"),
    # signed by AgileBits (1Password)
    "op": Download("2.42.0", "https://cache.agilebits.com/dist/1P/op2/pkg/v2.42.0/op_windows_amd64_v2.42.0.zip",
                   "8c457a0dc852c15beb35af77717ed32294345a300e15c444ed42c79ebc4330e9", 16234486, ("op.exe",), "cache.agilebits.com"),
}


def folder():
    return db.base_path().parent / "tools"


def _program(tool, version_dir):
    """The program in one version's folder, or '' when any of its files is missing."""
    files = DOWNLOADS[tool].files
    return str(version_dir / files[0]) if all((version_dir / f).is_file() for f in files) else ""


def find(tool):
    """Toner's own copy of a tool: this Toner's version, else the one an earlier Toner fetched. '' when there is none."""
    if not platforms.WINDOWS or tool not in DOWNLOADS:
        return ""
    home = folder() / tool
    wanted = _program(tool, home / DOWNLOADS[tool].version)
    if wanted or not home.is_dir():
        return wanted
    others = sorted((d for d in home.iterdir() if d.is_dir() and updates.parse(d.name)), key=lambda d: updates.parse(d.name), reverse=True)
    return next((p for p in (_program(tool, d) for d in others) if p), "")


def outdated(tool, path):
    """True when `path` (the program in use) is Toner's own copy, of another version than the one this Toner knows."""
    if tool not in DOWNLOADS or not path:
        return False
    version_dir = Path(path).parent
    return version_dir.parent == folder() / tool and version_dir.name != DOWNLOADS[tool].version


def install(tool, progress=None, cancel=None):
    """Fetch, check and unpack a tool. Returns the program's path. Raises updates.UpdateError, leaving any earlier copy in place."""
    d, home = DOWNLOADS[tool], folder() / tool
    target = home / d.version
    hosts = (d.host, "githubusercontent.com") if d.host == "github.com" else (d.host,)
    work = None
    try:
        home.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix="new-", dir=home))
        archive, unpacked = work / "download.zip", work / "files"
        updates.fetch(d.url, str(archive), d.sha256, d.size, hosts=hosts, progress=progress, cancel=cancel)
        unpacked.mkdir()
        with zipfile.ZipFile(archive) as z:
            for name in d.files:                                  # by name: nothing else in the zip is written anywhere
                with z.open(name) as src, open(unpacked / name, "wb") as out:
                    shutil.copyfileobj(src, out)
        if target.exists():                                       # an incomplete copy of the same version
            shutil.rmtree(target)
        os.replace(unpacked, target)
    except KeyError as e:
        raise updates.UpdateError(f"The download is not what Toner expected: {e.args[0]}") from None
    except zipfile.BadZipFile:
        raise updates.UpdateError("The download could not be unpacked. It was discarded.") from None
    except OSError as e:
        raise updates.UpdateError(f"The tool could not be saved in {home}: {e.strerror or e}") from None
    finally:
        if work is not None:
            shutil.rmtree(work, ignore_errors=True)
    for old in home.iterdir():                                    # earlier versions; one that is running stays until next time
        if old.is_dir() and old != target:
            shutil.rmtree(old, ignore_errors=True)
    return str(target / d.files[0])
