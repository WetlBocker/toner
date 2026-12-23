"""Logic behind the Tools tab: input validation, nmap profiles, SSH session, fallback scanner."""
import errno
import ipaddress
import itertools
import math
import os
import re
import selectors
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import paramiko
from PySide6.QtCore import Signal
from core import legacyssh  # noqa: F401  (ssh-rsa and SHA-1 key exchange for older devices; see Settings > Security)
from core import pinger, platforms, quiet, sealedfile
from core.threads import Thread

# ---------- input validation ----------
# Targets must start with a letter or digit so they can never be read as a command-line option
# (e.g. "-oN file"). Processes are always started with an argument list, never through a shell.
_TARGET = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/\-]{0,252}$")
_PORTS = re.compile(r"^\d{1,5}([,\-]\d{1,5})*$")


def check_target(text):
    t = (text or "").strip()
    if not _TARGET.match(t):
        raise ValueError("Enter a hostname, IP address, CIDR (10.0.0.0/24) or range (10.0.0.1-50).")
    return t


_LABEL = re.compile(r"^(?!-)[A-Za-z0-9_-]{1,63}(?<!-)$")


def check_host(text):
    """A device address: an IP address or a DNS name (short names and FQDNs). Returns it cleaned."""
    t = (text or "").strip().rstrip(".")
    try:
        ipaddress.ip_address(t)
        return t
    except ValueError:
        pass
    if re.fullmatch(r"[0-9.]+", t):
        # numbers and dots only is meant as an IP address (10.0.025, 10.0.0, 10.0.0.256), never a name, so no DNS lookup is worth making
        raise ValueError(f"'{t}' is not a valid IP address. An IPv4 address is four numbers from 0 to 255, without leading zeros, separated by dots, e.g. 10.0.0.25.")
    if ":" in t and re.fullmatch(r"[0-9A-Fa-f:.%]+", t):
        raise ValueError(f"'{t}' is not a valid IPv6 address.")
    if t and len(t) <= 253 and all(_LABEL.match(label) for label in t.split(".")):
        return t
    raise ValueError("Host must be an IP address or DNS name, e.g. 10.0.0.2 or core-sw1.corp.example.com "
                     "(no http://, port or path).")


def resolve_host(host):
    """Resolve through the system resolver (honours DNS suffixes and the hosts file). Returns the IP."""
    try:
        return socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)[0][4][0]
    except socket.gaierror:
        raise ValueError(f"DNS lookup failed for '{host}'. Check the name, or use the IP address.") from None


def check_ports(text):
    p = (text or "").replace(" ", "")
    if not _PORTS.match(p):
        raise ValueError("Ports look like: 22,80,443 or 1-1024 or 22,8000-8100.")
    return p


def parse_ports(text):
    ports = set()
    for part in check_ports(text).split(","):
        lo, _, hi = part.partition("-")
        lo, hi = int(lo), int(hi or lo)
        if not (1 <= lo <= hi <= 65535):
            raise ValueError("Ports must be between 1 and 65535.")
        ports.update(range(lo, hi + 1))
    return sorted(ports)


# ---------- nmap ----------
NMAP_PROFILES = {
    "Quick scan (top 100 ports)": ["-T4", "-F"],
    "Default scan (top 1000 ports)": ["-T4"],
    "Service and version detection": ["-T4", "-sV"],
    "Ping sweep (find live hosts)": ["-sn"],
    "All TCP ports": ["-T4", "-p-"],
    "Custom ports": ["-T4", "-p", "{ports}"],
}


def find_nmap():
    path = platforms.which("nmap")
    if path:
        return path
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
        if base:
            cand = os.path.join(base, "Nmap", "nmap.exe")
            if os.path.exists(cand):
                return cand
    return None


def nmap_args(profile, target, ports=""):
    args = [check_ports(ports) if a == "{ports}" else a for a in NMAP_PROFILES[profile]]
    return args + [check_target(target)]


# ---------- built-in TCP connect scanner (used when nmap is not installed) ----------
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 123, 135, 139, 143, 161, 389, 443, 445, 465, 514, 587,
                636, 993, 995, 1433, 1521, 3306, 3389, 5060, 5432, 5900, 8080, 8443]
# name: (the ports tried when none are typed, whether each open port is asked what it is)
BUILTIN_PROFILES = {
    "Quick scan (30 common ports)": (COMMON_PORTS, False),
    "Well-known ports (1 to 1024)": (range(1, 1025), False),
    "Service and version detection": (COMMON_PORTS, True),
    "Ping sweep (find live hosts)": ((), False),
    "All TCP ports": (range(1, 65536), False),
    "Custom ports": (None, False),
}
MAX_HOSTS = 65536                       # a /16
MAX_DIRECT = 20000                      # up to this many connections every address is tried; above it only those that answer
MAX_CONNECTIONS = 2000000               # about an hour and a half when nothing answers
WAIT = 1.0                              # seconds one connection gets
LIVE_PORTS = (443, 80, 22, 445, 3389)   # tried on an address that does not answer a ping
TLS_PORTS = {443, 465, 636, 993, 995, 4443, 8443, 9443}
WEB_PORTS = {80, 443, 4443, 8000, 8008, 8080, 8081, 8443, 8888, 9443}
_OCTETS = re.compile(r"\d{1,3}(?:-\d{1,3})?(?:\.\d{1,3}(?:-\d{1,3})?){3}")
_FROM_TO = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3})")


def builtin_ports(profile, text=""):
    """The ports a built-in scan tries: those typed, else the profile's own. [] for a ping sweep. Raises ValueError."""
    ports, _banners = BUILTIN_PROFILES[profile]
    if ports is not None and not ports:
        return []
    return parse_ports(text) if (text or "").strip() or ports is None else ports


def _ranges(t):
    """What an address range covers: (first, last) as two addresses, or the four numbers' own ranges. None when `t` is not a
    range. Raises ValueError for one that is backwards or goes over 255."""
    if "-" not in t or not re.fullmatch(r"[\d.\-]+", t):
        return None
    m = _FROM_TO.fullmatch(t)
    if m:
        first, last = ipaddress.IPv4Address(m.group(1)), ipaddress.IPv4Address(m.group(2))
        if last < first:
            raise ValueError(f"The range {t} runs backwards.")
        return first, last
    if not _OCTETS.fullmatch(t):
        raise ValueError("A range looks like 10.0.0.1-50, 10.0.1-4.1-254 or 10.0.0.1-10.0.0.50.")
    out = []
    for part in t.split("."):
        lo, _, hi = part.partition("-")
        lo, hi = int(lo), int(hi or lo)
        if hi > 255:
            raise ValueError(f"The range {t} has a number over 255.")
        if hi < lo:
            raise ValueError(f"The range {t} runs backwards.")
        out.append(range(lo, hi + 1))
    return out


def _range_size(ranges):
    return int(ranges[1]) - int(ranges[0]) + 1 if isinstance(ranges, tuple) else math.prod(len(r) for r in ranges)


def expand_hosts(target):
    """Every address a target covers. Raises ValueError for more than MAX_HOSTS (before listing them)."""
    t = check_target(target)
    net = ipaddress.ip_network(t, strict=False) if "/" in t else None
    ranges = None if net else _ranges(t)
    if (net.num_addresses if net else _range_size(ranges) if ranges else 1) > MAX_HOSTS:
        raise ValueError(f"The built-in scanner handles up to {MAX_HOSTS:,} addresses (a /16). Scan a smaller part at a time, or install nmap.")
    if net:
        return [str(h) for h in net.hosts()] or [str(net.network_address)]
    if isinstance(ranges, tuple):
        return [str(ipaddress.IPv4Address(n)) for n in range(int(ranges[0]), int(ranges[1]) + 1)]
    return [".".join(map(str, p)) for p in itertools.product(*ranges)] if ranges else [t]


def count_addresses(target):
    """How many addresses a scan target covers: a host is 1, 10.0.0.0/16 is 65536, 10.0.0.1-50 is 50."""
    t = check_target(target)
    try:
        if "/" in t:
            return ipaddress.ip_network(t, strict=False).num_addresses
        ranges = _ranges(t)
        return _range_size(ranges) if ranges else 1
    except ValueError:
        return 1


def service_name(port):
    try:
        return socket.getservbyport(port)
    except OSError:
        return ""


def alive(host):
    """True when a host answers a ping, or answers on one of LIVE_PORTS (refusing the connection counts: something is there)."""
    if pinger.ping_once(host, int(WAIT * 1000)) is not None:
        return True
    answered = (0, errno.ECONNREFUSED)
    socks = []
    try:
        family, _type, _proto, _name, addr = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)[0]
        with selectors.DefaultSelector() as sel:
            for port in LIVE_PORTS:
                s = socket.socket(family, socket.SOCK_STREAM)
                socks.append(s)
                s.setblocking(False)
                code = s.connect_ex((addr[0], port) + tuple(addr[2:]))
                if code in answered:
                    return True
                if code in (errno.EINPROGRESS, errno.EWOULDBLOCK):
                    sel.register(s, selectors.EVENT_WRITE)
            until = time.monotonic() + WAIT
            while sel.get_map() and time.monotonic() < until:
                for key, _events in sel.select(max(0.0, until - time.monotonic())):
                    if key.fileobj.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) in answered:
                        return True
                    sel.unregister(key.fileobj)
    except OSError:
        pass
    finally:
        for s in socks:
            s.close()
    return False


def banner(sock, host, port):
    """What the service on an open connection says it is: its first words, or a web server's Server header. '' when it says nothing.
    Only web ports are sent anything (a printer prints whatever arrives on its port)."""
    try:
        sock.settimeout(1.5)
        if port in TLS_PORTS:
            ctx = ssl.create_default_context()                     # (only its name is read, nothing is trusted or sent in confidence)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
        if port in WEB_PORTS:
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode("ascii", "ignore"))
        data = sock.recv(2048)
    except (OSError, ValueError):
        return ""
    server = re.search(rb"^server:[ \t]*([\x20-\x7e]+)", data, re.I | re.M)
    words = server.group(1) if server else next(iter(re.findall(rb"[\x20-\x7e]{3,}", data)), b"")
    return words.decode("ascii").strip()[:100]


class TcpScan(Thread):
    """A TCP connect scan: `ports` on every address of `target`, or with no ports a sweep for live hosts. A scan of more than
    MAX_DIRECT connections looks for live hosts first and scans those."""
    line = Signal(str)

    def __init__(self, target, ports, banners=False):
        super().__init__()
        self.target, self.ports, self.banners = target, ports, banners
        self._stop = False

    def stop(self):
        self._stop = True

    def _probe(self, host, port):
        """(host, port, what it says) for an open port, else None."""
        if self._stop:
            return None
        try:
            with socket.create_connection((host, port), timeout=WAIT) as s:
                return host, port, banner(s, host, port) if self.banners else ""
        except OSError:
            return None

    def _alive(self, host):
        return host if not self._stop and alive(host) else None

    def _each(self, fn, items, total, workers):
        """fn's results that are not None, in order, a batch at a time (a scan can be a million items). Says how far it is."""
        items, done, told = iter(items), 0, time.monotonic()
        with ThreadPoolExecutor(max_workers=workers) as pool:
            while not self._stop:
                batch = list(itertools.islice(items, workers * 10))
                if not batch:
                    return
                for got in pool.map(fn, batch):
                    if got is not None:
                        yield got
                done += len(batch)
                if time.monotonic() - told > 15 and done < total:
                    told = time.monotonic()
                    self.line.emit(f"... {done * 100 // total}% done")

    def run(self):
        try:
            hosts = expand_hosts(self.target)
        except ValueError as e:
            self.line.emit(f"Error: {e}")
            return
        if not self.ports:
            self.line.emit(f"Looking for live hosts: {len(hosts):,} address(es)")
            up = 0
            for host in self._each(self._alive, hosts, len(hosts), 100):
                up += 1
                self.line.emit(f"{host}  up")
            self.line.emit("Stopped." if self._stop else f"Done. {up:,} of {len(hosts):,} host(s) answered.")
            return
        if len(hosts) > 1 and len(hosts) * len(self.ports) > MAX_DIRECT:
            self.line.emit(f"Looking for live hosts first: {len(hosts):,} addresses. One that answers neither a ping nor a common port is skipped.")
            every = len(hosts)
            hosts = list(self._each(self._alive, hosts, every, 100))
            if not self._stop:
                self.line.emit(f"{len(hosts):,} of {every:,} answered.")
        total = len(hosts) * len(self.ports)
        if total > MAX_CONNECTIONS:
            self.line.emit(f"Error: that is {total:,} connections, too many for the built-in scanner. Narrow the targets or ports, or install nmap.")
            return
        workers = 150 if total <= MAX_DIRECT else 400
        self.line.emit(f"Built-in TCP connect scan: {len(hosts):,} host(s), {len(self.ports):,} port(s) each")
        if total * WAIT / workers > 90:
            self.line.emit(f"This can take up to about {math.ceil(total * WAIT / workers / 60)} minutes.")
        found = 0
        for host, port, says in self._each(lambda hp: self._probe(*hp), ((h, p) for h in hosts for p in self.ports), total, workers):
            found += 1
            self.line.emit(f"{host}:{port}/tcp  open  {service_name(port)}" + (f"  {says}" if says else ""))
        self.line.emit("Stopped." if self._stop else f"Done. {found:,} open port(s) found.")


# ---------- subnet calculator ----------
def subnet_info(text):
    t = (text or "").strip()
    if not t:
        raise ValueError("Enter an address with a prefix, e.g. 192.168.1.10/24 or 10.0.0.0/255.255.255.0")
    iface = ipaddress.ip_interface(t)
    net = iface.network
    lines = [f"Address:      {iface.ip}", f"Network:      {net.network_address}/{net.prefixlen}",
             f"Netmask:      {net.netmask}"]
    if net.version == 4:
        lines += [f"Wildcard:     {net.hostmask}", f"Broadcast:    {net.broadcast_address}"]
        hosts = net.num_addresses - 2 if net.prefixlen < 31 else net.num_addresses
        if hosts > 0:
            first = net.network_address + (1 if net.prefixlen < 31 else 0)
            last = net.broadcast_address - (1 if net.prefixlen < 31 else 0)
            lines.append(f"Host range:   {first} - {last}")
        lines.append(f"Usable hosts: {max(hosts, 0):,}")
        lines.append(f"Private:      {'yes' if net.is_private else 'no'}")
    else:
        lines.append(f"Addresses:    {net.num_addresses:,}")
    return "\n".join(lines)


# ---------- SSH host keys ----------
HOSTKEY_MODES = ["Trust on first use", "Always trust", "Reject unknown hosts"]


def known_hosts_path():
    from core import db
    return db.base_path().parent / "known_hosts"


def _read_host_keys(path, hk=None):
    """paramiko's HostKeys.load, from text Toner reads itself: the file may be sealed, which paramiko can't open."""
    hk = paramiko.HostKeys() if hk is None else hk
    if not os.path.exists(path):
        return hk
    for lineno, line in enumerate(sealedfile.read_text(path).splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            entry = paramiko.hostkeys.HostKeyEntry.from_line(line, lineno)
        except paramiko.SSHException:
            continue
        if entry is not None:
            for host in entry.hostnames:
                hk.add(host, entry.key.get_name(), entry.key)
    return hk


def _write_host_keys(path, hk):
    sealedfile.save_text(path, "".join(f"{host} {ktype} {key.get_base64()}\n" for host, keys in hk.items() for ktype, key in keys.items()))


def list_host_keys():
    """[(host, key type, SHA256 fingerprint)] for every key Toner has saved."""
    out = []
    for host, keys in _read_host_keys(known_hosts_path()).items():
        for ktype, key in keys.items():
            out.append((host, ktype, key.fingerprint))
    return sorted(out)


def forget_host_key(host=None):
    """Forget one host's saved key, or all of them (host=None)."""
    path = known_hosts_path()
    if not path.exists():
        return
    with _hostkeys_lock:
        hk = paramiko.HostKeys() if host is None else _read_host_keys(path)
        if host is None or host in hk:
            if host is not None:
                del hk[host]
            _write_host_keys(path, hk)


HOSTKEY_CHANGED = ("The device's SSH host key has changed. If it was replaced or reinstalled, forget its old key under Settings > Security, "
                   "then run the checks again.")
HOSTKEY_UNKNOWN = ("Unknown SSH host key, and Settings > Security rejects unknown hosts. Connect once from the console to save it, or "
                   "change the setting.")


def hostkey_mode():
    try:
        from core import db
        return db.get_setting("hostkey_mode") or HOSTKEY_MODES[0]
    except Exception:
        return HOSTKEY_MODES[0]


def netmiko_hostkey_args(mode=None):
    """What a netmiko connection (the checks, config backups, the Command Runner, Detect Vendors) needs to check the device's SSH
    host key the way Settings > Security says, with the same known_hosts file as the console and jump hosts. Trust on first use
    saves a new key and refuses a changed one; Reject unknown hosts refuses a new one too; Always trust checks nothing."""
    mode = mode or hostkey_mode()
    if mode == "Always trust":
        return {}
    path = known_hosts_path()
    path.touch(exist_ok=True)              # netmiko reads the file only when it exists, and paramiko saves new keys only to a file it read
    out = {"alt_host_keys": True, "alt_key_file": str(path)}
    if mode == "Reject unknown hosts":
        out["ssh_strict"] = True
    return out


def host_key_problem(e):
    """'changed' when an SSH connection failed because the device's host key differs from the saved one, 'unknown' when the key
    isn't saved and Settings > Security rejects unknown hosts, else None. (netmiko wraps paramiko's words in its own.)"""
    text = str(e)
    if "does not match" in text and "host key" in text.lower():
        return "changed"
    if "not found in known_hosts" in text:
        return "unknown"
    return None


_hostkeys_lock = threading.Lock()


def _save_host_keys_merged(self, filename):
    """paramiko writes the whole known_hosts file from one client's view. With ten checks running at once, two could each drop
    the other's new key (the next run would save it again, but a change in between would go unnoticed). Under a lock, merge
    the client's keys into what the file holds now, then write."""
    with _hostkeys_lock:
        merged = _read_host_keys(filename)          # unreadable (signed out, damaged): raise rather than write over every saved key
        for host, keys in self._host_keys.items():
            for ktype, key in keys.items():
                merged.add(host, ktype, key)
        _write_host_keys(filename, merged)


def _load_host_keys(self, filename):
    """SSHClient.load_host_keys, through _read_host_keys (netmiko calls it with Toner's known_hosts)."""
    self._host_keys_filename = filename
    _read_host_keys(filename, self._host_keys)


paramiko.SSHClient.save_host_keys = _save_host_keys_merged
paramiko.SSHClient.load_host_keys = _load_host_keys


# ---------- SSH session ----------
def configure_hostkeys(client, mode):
    """Host-key policy shared by the console and jump hosts: keys are remembered in a file; a known host whose key
    changed is always refused; an unknown one is saved on first use, or refused in 'Reject unknown hosts' mode."""
    if mode == "Always trust":
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        return
    path = known_hosts_path()
    path.touch(exist_ok=True)
    client.load_host_keys(str(path))
    client.set_missing_host_key_policy(paramiko.RejectPolicy() if mode == "Reject unknown hosts"
                                       else paramiko.AutoAddPolicy())


_ANSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]|\r")
PROMPT_WAIT = 12.0                           # the longest a session waits for the device's first prompt before sending its first command


def last_line(raw):
    """The last line the device printed, without escape sequences: what a prompt looks like to us."""
    text = _ANSI.sub(b"", raw or b"").decode("utf-8", "replace").rstrip()
    return text.rsplit("\n", 1)[-1].strip()


def looks_like_prompt(line):
    """A command prompt ('switch>', 'switch#', 'user@host:~$', '[admin@MikroTik] >') or a password prompt."""
    low = line.lower()
    return line.endswith((">", "#", "$")) or low.endswith(("password:", "password", "passwd:"))


class SshSession(Thread):
    """Interactive shell over SSH. Emits raw bytes for a terminal emulator to interpret. Waits for the device's first prompt
    before its first command; on a Cisco device that lands at a '>' prompt it enters enable mode with the enable password first."""
    data = Signal(bytes)
    closed = Signal(str)

    def __init__(self, host, port, user, password, init_cmd="", cols=100, rows=30,
                 hostkey_mode="Trust on first use", timeout=15, jump_dev=None, enable=None):
        super().__init__()
        self.jump_dev = jump_dev                 # inventory device that is reached through a jump host
        self.host, self.port, self.user, self.password = host, port, user, password
        self.init_cmd = init_cmd
        self.enable = enable                     # the password for enable mode, when the device may need it (Cisco); None = never try
        self.hostkey_mode, self.timeout = hostkey_mode, timeout
        self.cols, self.rows = cols, rows
        self.chan = None
        self.client = None                       # the paramiko client while connected: the Files panel opens SFTP on it
        self._stop = False
        self.entered_enable = False              # for the tests and the status line: `enable` was sent and a '#' prompt followed

    def _until_prompt(self, budget=PROMPT_WAIT):
        """Pass the shell's output on to the terminal until the device shows a prompt (or the budget runs out); the prompt line."""
        buf, end, quiet_since = b"", time.time() + budget, None
        while not self._stop and self.chan is not None and not self.chan.closed and time.time() < end:
            try:
                chunk = self.chan.recv(65536)
            except socket.timeout:
                if buf and quiet_since is not None and time.time() - quiet_since > 0.5 and looks_like_prompt(last_line(buf)):
                    return last_line(buf)
                continue
            if not chunk:
                break
            self.data.emit(chunk)
            buf = (buf + chunk)[-8192:]
            quiet_since = time.time()
            if looks_like_prompt(last_line(buf)) and not chunk.endswith(b"\n"):
                return last_line(buf)
        return last_line(buf)

    def _sign_in_steps(self):
        """After the shell opens: wait for the first prompt; a Cisco '>' prompt gets `enable` and the enable password; then the
        first command (turning paging off), if there is one."""
        if self.enable is None and not self.init_cmd:
            return
        line = self._until_prompt()
        if self.enable is not None and line.endswith(">") and not self._stop:
            self.chan.send(b"enable\r")
            line = self._until_prompt(8.0)
            if "assw" in line.lower():
                self.chan.send(self.enable.encode("utf-8", "replace") + b"\r")
                line = self._until_prompt(8.0)
            self.entered_enable = line.endswith("#")
        if self.init_cmd and not self._stop:
            self.chan.send(self.init_cmd + "\r")

    def ready(self):
        """Logged in, with the shell open."""
        return self.client is not None and self.chan is not None and not self.chan.closed

    def open_sftp(self):
        """An SFTP channel on this login (no second login; the jump host, if any, is already in place). Raises when the
        session is not connected or the device has no SFTP subsystem."""
        if not self.ready():
            raise paramiko.SSHException("not connected")
        return self.client.open_sftp()

    def send(self, data: bytes):
        try:
            if self.chan and not self.chan.closed:
                self.chan.send(data)
        except (OSError, EOFError, paramiko.SSHException):
            pass                                    # connection already dropped; run() reports it

    def resize(self, cols, rows):
        self.cols, self.rows = cols, rows
        try:
            if self.chan and not self.chan.closed:
                self.chan.resize_pty(width=cols, height=rows)
        except (OSError, EOFError, paramiko.SSHException):
            pass

    def stop(self):
        """Disconnect now. Closing the channel wakes the read loop immediately."""
        self._stop = True
        try:
            if self.chan:
                self.chan.close()
        except Exception:
            quiet.ignored()

    def run(self):
        client = paramiko.SSHClient()
        reason = "Connection closed by the remote host."
        extra = []
        try:
            configure_hostkeys(client, self.hostkey_mode)
            sock = None
            if self.jump_dev:
                from core import jump
                sock, extra = jump.open_channel(self.jump_dev, self.timeout)
            client.connect(self.host, port=self.port, username=self.user, password=self.password,
                           timeout=self.timeout, banner_timeout=self.timeout, auth_timeout=self.timeout,
                           allow_agent=False, look_for_keys=False, sock=sock)
            if self._stop:                                  # cancelled while connecting
                raise InterruptedError
            client.get_transport().set_keepalive(30)
            self.chan = client.invoke_shell(term="xterm-256color", width=self.cols, height=self.rows)
            self.chan.settimeout(0.3)
            self.client = client
            self._sign_in_steps()
            while not self._stop and not self.chan.closed:
                try:
                    chunk = self.chan.recv(65536)
                except socket.timeout:
                    continue
                if not chunk:
                    break
                self.data.emit(chunk)
        except InterruptedError:
            pass
        except paramiko.BadHostKeyException:
            reason = (f"HOST KEY CHANGED for {self.host}. It does not match the key saved earlier: the "
                      "device may have been replaced or reset, or something is impersonating it. "
                      "Connection refused. If the change is expected, forget the saved key under "
                      "Settings > Security.")
        except Exception as e:
            if self._stop:
                reason = "Disconnected by user."
            elif "not found in known_hosts" in str(e):
                reason = (f"{self.host} is not a known host and the policy is 'Reject unknown hosts'. "
                          "Connect once with 'Trust on first use' to save its key.")
            else:
                reason = f"Connection failed: {type(e).__name__}: {e}"
        finally:
            if self._stop:
                reason = "Disconnected by user."
            self.client = None
            client.close()
            for c in extra:
                try:
                    c.close()
                except Exception:
                    quiet.ignored()
            self.closed.emit(reason)
