"""Whether Windows Firewall keeps other computers away from a port this program listens on. PowerShell reads the networks this computer
is on and the firewall's rules (any user may), and blocked() goes through them as the firewall does. It can't know everything (rules
that a domain sets, another maker's firewall), so what it finds is said as likely, never as certain."""
import json
import os
import ntpath

from core import platforms, winmon

DOMAIN, PRIVATE, PUBLIC = 1, 2, 4                            # the firewall's numbers for the three kinds of network
KINDS = {0: PUBLIC, 1: PRIVATE, 2: DOMAIN}                   # Get-NetConnectionProfile's numbers -> those
NAMES = {DOMAIN: "domain", PRIVATE: "private", PUBLIC: "public"}
TCP, ANY = 6, 256

# Only incoming rules that are on and can be about TCP. A Store app's rule is left out: it looks as if it let everything in, but is for that
# app alone (its package's field is often empty, the user it belongs to is always there). The firewall's own object lists the rules in a
# second; Get-NetFirewallRule with its filters takes far longer.
SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$fw = New-Object -ComObject HNetCfg.FwPolicy2
$kinds = @{}
foreach ($k in 1, 2, 4) {
    $kinds["$k"] = @{ on = [bool]$fw.FirewallEnabled($k); all = [bool]$fw.BlockAllInboundTraffic($k); open = ($fw.DefaultInboundAction($k) -eq 1) }
}
$ways = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0', '::/0' -ErrorAction SilentlyContinue | ForEach-Object { $_.InterfaceIndex })
$nets = @(Get-NetConnectionProfile | ForEach-Object { @{ name = [string]$_.Name; kind = [int]$_.NetworkCategory; gateway = ($ways -contains $_.InterfaceIndex) } })
$rules = @(foreach ($r in $fw.Rules) {
    if ($r.Enabled -and $r.Direction -eq 1 -and ($r.Protocol -eq 6 -or $r.Protocol -eq 256) -and -not $r.LocalAppPackageId -and -not $r.LocalUserOwner) {
        @{ name = [string]$r.Name; allow = ($r.Action -eq 1); kinds = [int]$r.Profiles; ports = [string]$r.LocalPorts; remote = [string]$r.RemoteAddresses
           program = [Environment]::ExpandEnvironmentVariables([string]$r.ApplicationName); service = [string]$r.ServiceName }
    }
})
@{ program = [string](Get-Process -Id @@PID@@).Path; kinds = $kinds; networks = $nets; rules = $rules } | ConvertTo-Json -Depth 4 -Compress
"""


def read(timeout=30):
    """What the firewall is set to, as SCRIPT prints it. Takes seconds: call it on a thread. Raises when it can't be read."""
    return winmon.collect_local(timeout=timeout, script=SCRIPT.replace("@@PID@@", str(os.getpid())), parser=json.loads)


def _has_port(ports, port):
    """Whether a rule's ports ("" or "*" for all, "8750", "80,8000-9000", or words such as "RPC") hold this one."""
    if ports.strip() in ("", "*"):
        return True
    for part in ports.split(","):
        first, _, last = part.strip().partition("-")
        if first.isdigit() and int(first) <= port <= int(last if last.isdigit() else first):
            return True
    return False


def _about(rule, kind, port, program):
    """Whether a rule is about this port of this program on this kind of network."""
    path = lambda p: ntpath.normcase(ntpath.normpath(p))
    return (bool(rule["kinds"] & kind) and not rule["service"] and _has_port(rule["ports"], port)
            and (not rule["program"] or path(rule["program"]) == path(program)))


def _shut(state, kind, port):
    """Why another computer can't reach the port on this kind of network: "all" (nothing is let in), "rule: <its name>" (a rule blocks
    it), "none" (no rule lets it in), or None when it can."""
    has = state["kinds"][str(kind)]
    if not has["on"]:
        return None
    if has["all"]:
        return "all"
    rules = [r for r in state["rules"] if _about(r, kind, port, state["program"])]
    stop = next((r for r in rules if not r["allow"] and r["remote"] in ("", "*")), None)      # (a block wins over every rule that allows)
    if stop:
        return "rule: " + stop["name"]
    return None if has["open"] or any(r["allow"] for r in rules) else "none"


def blocked(state, port):
    """{'why', 'networks': [(name, "public"...)]} for the networks other computers can't reach the port from, else None. Only networks
    with a way out (a gateway) count when there are any: VMware's and WSL's own, which are always public, have none."""
    nets = [n for n in state["networks"] if n["gateway"]] or state["networks"]
    found = [(n["name"], KINDS.get(n["kind"], PUBLIC)) for n in nets]
    shut = [(name, kind, _shut(state, kind, port)) for name, kind in found]
    why = next((w for _n, _k, w in shut if w), None)
    return {"why": why, "networks": list(dict.fromkeys((name, NAMES[kind]) for name, kind, w in shut if w == why))} if why else None


def check(port):
    """blocked() for this computer now; None where there is no Windows Firewall."""
    return blocked(read(), port) if platforms.WINDOWS else None


def allow_command(port):
    """What lets other computers reach the port, on every kind of network (PowerShell, as an administrator)."""
    return f'New-NetFirewallRule -DisplayName "Toner agent receiver" -Direction Inbound -Protocol TCP -LocalPort {port} -Action Allow'


def explain(found):
    """What is in the way and what to do about it, to follow "Windows Firewall is probably keeping other computers out"."""
    where = " and ".join(f"{name} (a {kind} network)" for name, kind in found["networks"])
    if found["why"] == "all":
        return f"it is set to block every incoming connection on {where}. Change that in Windows Security > Firewall & network protection, then press Check again."
    if found["why"].startswith("rule: "):
        return f"its rule '{found['why'][6:]}' blocks them on {where}. Turn that rule off in Windows Defender Firewall > Inbound Rules, then press Check again."
    return f"no rule lets them in on {where}. Press Copy command, run it in PowerShell as an administrator, then press Check again."
