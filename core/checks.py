"""The checks each vendor driver runs, so they can be switched on and off in Settings."""
from core import vendors

# the checks a manager reached through its API also gets by SNMP, once SNMP is set up on it and in the device's SNMP tab (core/runner.snmp_extras)
SNMP_EXTRA = [("cpu", "CPU (via SNMP, when set up)"), ("memory", "Memory (via SNMP)"), ("storage", "Disk and storage (via SNMP)"),
              ("uptime", "Uptime and recent reboots (via SNMP)"), ("interfaces", "Interface status (via SNMP)"), ("interface errors", "Interface errors (via SNMP)")]

# vendor -> [(key, label)]. The key is what the driver tests with Driver.enabled(key).
CATALOG = {
    "cisco": [("reachability", "Reachable (TCP to the management port)"), ("cpu", "CPU"), ("memory", "Memory"), ("uptime", "Uptime and recent reboots"),
              ("interfaces", "Interfaces and error counters"), ("bgp", "BGP peers"),
              ("ospf", "OSPF adjacencies"), ("eigrp", "EIGRP neighbors"),
              ("environment", "Fans, power supplies and temperature"), ("ntp", "Clock synchronised with NTP"), ("unsaved config", "Running configuration not saved"),
              ("flash", "Flash space"), ("stack", "Switch stack members"), ("hsrp", "HSRP / VRRP state"), ("port-channels", "Port-channels and their members"),
              ("failover", "ASA failover state")],
    "fortinet": [("reachability", "Reachable (TCP to the management port)"), ("resources", "CPU and memory"), ("uptime", "Uptime and recent reboots"), ("firmware", "Firmware version"),
                 ("wan links", "WAN links"), ("ha", "HA members"), ("vpn", "IPsec tunnels"), ("bgp", "BGP peers"), ("ospf", "OSPF adjacencies"),
                 ("licenses", "FortiCare and FortiGuard subscriptions"), ("certificates", "Certificates you manage"), ("interfaces", "Interface status and errors"),
                 ("ha sync", "HA configuration in sync"), ("fortiaps", "Managed FortiAPs online"), ("fortiswitches", "Managed FortiSwitches online"),
                 ("log disk", "Disk used by logs"), ("wan usage", "WAN usage")],
    "juniper": [("reachability", "Reachable (TCP to the management port)"), ("cpu", "CPU"), ("memory", "Memory"), ("uptime", "Uptime and recent reboots"),
                ("alarms", "Chassis alarms"), ("interfaces", "Interfaces"), ("bgp", "BGP peers"),
                ("ospf", "OSPF adjacencies"), ("environment", "Fans, power supplies and temperature"), ("ntp", "Clock synchronised with NTP"),
                ("uncommitted", "Uncommitted configuration changes"), ("core dumps", "Crashed processes (core dumps)"), ("bfd", "BFD sessions"),
                ("storage", "Storage space"), ("virtual chassis", "Virtual chassis members")],
    "arista": [("reachability", "Reachable (TCP to the management port)"), ("cpu", "CPU"), ("memory", "Memory"), ("uptime", "Uptime and recent reboots"),
               ("temperature", "Temperature"), ("interfaces", "Interfaces"), ("bgp", "BGP peers"),
               ("ospf", "OSPF adjacencies"), ("environment", "Fans and power supplies"), ("mlag", "MLAG state"), ("ntp", "Clock synchronised with NTP"),
               ("flash", "Flash space")],
    "hpe": [("reachability", "Reachable (TCP to the management port)"), ("cpu", "CPU"), ("memory", "Memory"), ("uptime", "Uptime and recent reboots"),
            ("interfaces", "Interfaces"), ("bgp", "BGP peers"), ("ospf", "OSPF adjacencies"), ("environment", "Fans, power supplies and temperature"), ("ntp", "Clock synchronised with NTP")],
    "mikrotik": [("reachability", "Reachable (TCP to the management port)"), ("cpu", "CPU"), ("memory", "Memory"), ("uptime", "Uptime and recent reboots"),
                 ("firmware", "RouterOS version"), ("interfaces", "Interfaces"), ("bgp", "BGP peers"), ("ospf", "OSPF adjacencies"),
                 ("health", "Temperature and voltage"), ("disk", "Flash space"), ("routerboard", "RouterBOARD firmware"), ("ntp", "Clock synchronised with NTP")],
    "paloalto": [("reachability", "Reachable (TCP to the management port)"), ("resources", "CPU and memory"), ("uptime", "Uptime and recent reboots"),
                 ("firmware", "PAN-OS version"), ("sessions", "Session table"), ("ha", "HA state"),
                 ("interfaces", "Interfaces"), ("bgp", "BGP peers"), ("ospf", "OSPF adjacencies"), ("licenses", "Subscriptions and licences"), ("content", "Content updates (application, threat, antivirus)"),
                 ("disk", "Disk space"), ("panorama", "Panorama connection"), ("last commit", "Last commit succeeded")],
    "meraki": [("devices", "Device status"), ("uplinks", "Appliance uplinks"), ("licenses", "License status"),
               ("alerts", "Dashboard alerts (critical and warning)"), ("config changes", "Configuration changes in the last 24 hours"),
               ("vpn", "Site-to-site VPN peers"), ("uplink quality", "Uplink loss and latency")],
    "snmp": [("reachability", "Reachability and identity"), ("cpu", "CPU"), ("memory", "Memory"), ("storage", "Disk and storage"),
             ("uptime", "Uptime and recent reboots"), ("temperature", "Temperature sensors"), ("interfaces", "Interface status"),
             ("interface errors", "Interface errors"), ("bandwidth", "Interface utilization"), ("wan usage", "WAN usage"),
             ("environment", "Fans, power supplies and sensors"), ("load", "Load average (Linux, BSD, NAS)"), ("ups", "UPS battery, runtime and load"),
             ("printer", "Printer toner and paper"), ("nas", "NAS disks and volumes (Synology, QNAP)")],
    "cloud": [("status", "Overall status"), ("components", "Components (or only those in the device's 'watch' field)"), ("incidents", "Open incidents"),
              ("maintenance", "Planned maintenance in the next two days")],
    "windows": [("reachability", "Reachability and agent reports"), ("cpu", "CPU"), ("memory", "Memory"),
                ("disks", "Disk space"), ("uptime", "Uptime and recent reboots"), ("pending reboot", "Pending reboot"),
                ("services", "Services"), ("events", "Event log errors"), ("certificates", "Certificate expiry"),
                ("patches", "Update age"), ("changes", "Changes: software, administrators, open ports"),
                ("disk health", "Physical disk and volume health"), ("bitlocker", "BitLocker protection"), ("antivirus", "Antivirus (Defender or another product)"),
                ("firewall", "Windows Firewall profiles"), ("clock", "Clock difference from Toner"), ("logons", "Failed sign-ins and account lockouts"),
                ("activation", "Windows activation"), ("sessions", "Remote Desktop sessions left disconnected"), ("tasks", "Failed scheduled tasks"),
                ("ad replication", "Active Directory replication (domain controllers)"), ("hyper-v", "Hyper-V virtual machines"),
                ("backup", "Windows Server Backup age")],
    "wifi": [("connection", "Connection"), ("signal", "Signal strength"), ("link speed", "Link speed")],
    "proxmox": [("reachability", "API reachable and version"), ("cluster", "Cluster quorum and nodes"), ("nodes", "Node state, CPU and memory"), ("uptime", "Uptime and recent reboots"),
                ("storage", "Storage space and availability"), ("guests", "Virtual machines and containers"), ("tasks", "Failed tasks in the last 24 hours"),
                ("backups", "Backup jobs in the last 24 hours")],
    "truenas": [("reachability", "API reachable and version"), ("pools", "Pool health, errors and space"), ("alerts", "Active system alerts"),
                ("load", "Load average"), ("uptime", "Uptime and recent reboots"), ("disks", "Disks: SMART results and temperature"),
                ("datasets", "Dataset space"), ("services", "Services set to start that are not running")],
    "ciscoise": [("reachability", "ISE reachable and version"), ("nodes", "Deployment nodes connected"), ("patches", "Patches installed"),
                 ("licensing", "Licensing"), ("sessions", "Active sessions (MnT)")] + SNMP_EXTRA,
    "ciscosdwan": [("reachability", "Manager reachable and version"), ("devices", "Devices reachable"), ("control connections", "Control connections on the edges"),
                   ("bfd", "BFD sessions"), ("alarms", "Open alarms"), ("resources", "Manager CPU and memory")] + SNMP_EXTRA,
    "ciscofmc": [("reachability", "FMC reachable and version"), ("devices", "Managed devices: health and software"), ("deployment", "Deployments waiting"),
                 ("ha", "HA pairs")] + SNMP_EXTRA,
    "vmware": [("reachability", "vCenter reachable and version"), ("hosts", "Hosts connected and powered on"), ("vms", "Virtual machines powered on"),
               ("datastores", "Datastore space"), ("health", "Appliance health (system, memory, load, storage, database)")] + SNMP_EXTRA,
    "esxi": [("reachability", "Reachability and identity"), ("cpu", "CPU"), ("memory", "Memory"), ("storage", "Datastores and disks"),
             ("uptime", "Uptime and recent reboots"), ("interfaces", "Interface status"), ("interface errors", "Interface errors"),
             ("bandwidth", "Interface utilization"), ("version", "ESXi version"), ("vms", "Virtual machines powered on")],
    "dell": [("reachability", "Reachable (TCP to the management port)"), ("cpu", "CPU"), ("memory", "Memory"), ("uptime", "Uptime and recent reboots"),
             ("interfaces", "Interfaces"), ("environment", "Fans and power supplies")],
    "sophos": [("reachability", "Reachability and identity"), ("cpu", "CPU"), ("memory", "Memory"), ("storage", "Storage"),
               ("uptime", "Uptime and recent reboots"), ("interfaces", "Interface status"), ("interface errors", "Interface errors"),
               ("bandwidth", "Interface utilization"), ("version", "Firmware version"), ("disk", "Disk used"), ("services", "Services"),
               ("ha", "HA state"), ("licenses", "Licences")],
    "sonicwall": [("reachability", "API reachable and firmware"), ("uptime", "Uptime and recent reboots"), ("resources", "CPU and memory"),
                  ("interfaces", "Interfaces"), ("ha", "HA state"), ("licenses", "Licences")] + SNMP_EXTRA,
    "extreme": [("reachability", "Reachable (TCP to the management port)"), ("cpu", "CPU"), ("memory", "Memory"), ("uptime", "Uptime and recent reboots"),
                ("interfaces", "Ports"), ("bgp", "BGP peers"), ("ospf", "OSPF adjacencies"), ("environment", "Fans and power supplies")],
    "mist": [("reachability", "Mist reachable"), ("devices", "Devices connected and version"), ("uptime", "Uptime and recent reboots"), ("alarms", "Open alarms"),
             ("resources", "CPU and memory on switches and gateways")],
    "opnsense": [("reachability", "API reachable and version"), ("firmware", "Updates available"), ("memory", "Memory"), ("disk", "Disk space"),
                 ("uptime", "Uptime and recent reboots"), ("gateways", "Gateways online, delay and loss"), ("bgp", "BGP peers"), ("ospf", "OSPF adjacencies")],
    "unifi_network": [("reachability", "API reachable and version"), ("devices", "Device state"), ("uptime", "Uptime and recent reboots"),
                      ("cpu", "CPU"), ("memory", "Memory"), ("firmware", "Firmware updates"), ("retries", "Wi-Fi transmit retries"),
                      ("pending", "Devices waiting to be adopted"), ("clients", "Client count")],
    "unifi_protect": [("reachability", "API reachable and version"), ("nvr", "NVR and alarm arm mode"),
                      ("devices", "Device state (cameras, lights, sensors, chimes and others)"), ("battery", "Sensor batteries"),
                      ("alarms", "Sensor alarms (leak, tamper, smoke)")],
    "unifi_cloud": [("reachability", "API reachable and number of consoles"), ("devices", "Device status, per console"),
                    ("firmware", "Firmware updates, per console"), ("uptime", "Uptime and recent reboots"), ("consoles", "Console backups and blocked consoles"), ("sites", "Site health and WAN uptime"),
                    ("isp latency", "ISP latency"), ("isp loss", "ISP packet loss"), ("sd-wan", "SD-WAN configurations")],
    "unifi": [("site health", "Site health"), ("uptime", "Uptime and recent reboots"), ("cpu", "CPU"),
              ("memory", "Memory"), ("temperature", "Temperature"), ("firmware", "Firmware updates"),
              ("uplink", "Uplink state"), ("port errors", "Port errors"), ("clients", "AP client counts"),
              ("channel util", "Channel utilization")],
    "all": [("support", "Support, warranty and licence dates kept in a device's custom fields")],
}
# every network device can have WAN interfaces: Cisco reads their traffic from `show interface`, the others by SNMP once it is set up
# (Fortinet and the SNMP device list it above, where their run reads it)
for _vendor in ("arista", "cisco", "dell", "extreme", "hpe", "juniper", "mikrotik", "paloalto", "sonicwall", "sophos"):
    CATALOG[_vendor] = CATALOG[_vendor] + [("wan usage", "WAN usage")]

SUBJECTS = ("cpu", "memory", "storage", "uptime", "interfaces", "interface errors")
ERRORS_IN_INTERFACES = {"cisco", "fortinet"}      # their `interfaces` check reads the error counters


def governs(vendor, subject):
    """The catalogue key whose tick box switches this subject for the vendor."""
    own = {k for k, _ in CATALOG.get(vendor, [])}
    if subject in own: return subject
    if subject in ("cpu", "memory") and "resources" in own: return "resources"
    if subject == "interface errors" and vendor in ERRORS_IN_INTERFACES: return "interfaces"
    if subject == "storage": return next((k for k in ("disk", "flash") if k in own), subject)     # its own disk check (Fortinet's log disk is not one)
    return subject


# SSH and API devices get the SNMP entry for each subject no check of their own covers
for _vendor in list(CATALOG):
    if vendors.fills(_vendor):
        _own = {k for k, _ in CATALOG[_vendor]}
        CATALOG[_vendor] = CATALOG[_vendor] + [e for e in SNMP_EXTRA if governs(_vendor, e[0]) == e[0] and e[0] not in _own]


def key(vendor, check):
    return f"{vendor}:{check}"


# checks the vendor's driver runs on some of its platforms only: (vendor, platform) -> the ones it skips there
NOT_ON = {("cisco", "cisco_ios"): {"failover"}, ("cisco", "cisco_xe"): {"failover"},
          ("cisco", "cisco_nxos"): {"ntp", "unsaved config", "stack", "failover"},
          ("cisco", "cisco_asa"): {"unsaved config", "stack", "hsrp", "port-channels"},
          ("hpe", "aruba_osswitch"): {"ntp"}}


def listed(vendor, platform=""):
    """[(key, label)] of the checks that fit one kind of device: its vendor's, without the ones its platform never runs. No platform
    (a monitoring profile, which covers them all): every check of the vendor. A key is listed once, by the vendor's own label."""
    skip, out = NOT_ON.get((vendor, platform), ()), {}
    for k, label in CATALOG.get(vendor, []):
        if k not in skip:
            out.setdefault(k, label)
    return list(out.items())


# the limits (db.DEFAULT_THRESHOLDS) each check is graded by: what a check of this name reads on any vendor, then what one vendor's reads
LIMITS = {"cpu": ("cpu",), "memory": ("memory",), "resources": ("cpu", "memory"), "uptime": ("uptime",), "wan usage": ("wan_usage",),
          "storage": ("disk",), "disk": ("disk",), "flash": ("disk",), "temperature": ("temperature",), "load": ("load_per_core",),
          "bandwidth": ("utilization",)}
VENDOR_LIMITS = {
    "fortinet": {"certificates": ("cert_days",), "log disk": ("disk",)},
    "paloalto": {"sessions": ("sessions",), "content": ("content_age",)},
    "mikrotik": {"health": ("temperature",)},
    "meraki": {"uplink quality": ("isp_latency", "isp_loss")},
    "proxmox": {"nodes": ("cpu", "memory")},
    "truenas": {"pools": ("disk",), "datasets": ("disk",), "disks": ("temperature",)},
    "vmware": {"datastores": ("disk",)},
    "snmp": {"ups": ("ups_battery", "ups_runtime", "ups_load"), "printer": ("toner",), "nas": ("temperature",)},
    "unifi": {"port errors": ("port_errors",), "channel util": ("channel_util",)},
    "unifi_network": {"retries": ("tx_retries",)},
    "unifi_protect": {"battery": ("sensor_battery",)},
    "unifi_cloud": {"consoles": ("backup_days",), "sites": ("wan_uptime",), "isp latency": ("isp_latency",), "isp loss": ("isp_loss",)},
    "wifi": {"signal": ("wifi_signal",)},
    "windows": {"reachability": ("agent_silent",), "disks": ("disk",), "events": ("win_events",), "certificates": ("cert_days",),
                "patches": ("patch_days",), "antivirus": ("av_age",), "clock": ("clock_offset",), "logons": ("failed_logons", "lockouts"),
                "sessions": ("rdp_disconnected",), "backup": ("backup_days",)},
}


def limits(vendor, platform=""):
    """The limits (keys of db.DEFAULT_THRESHOLDS) that the checks of one kind of device are graded by; none for no vendor. The
    certificate check of every device (tls_sweep) is not a vendor's own, so its limit is not among them."""
    if vendor not in vendors.VENDORS:
        return set()
    own = VENDOR_LIMITS.get(vendor, {})
    out = {"support_days"}                                    # the dates in any device's custom fields
    for k, _label in listed(vendor, platform):
        out.update(own.get(k, LIMITS.get(k, ())))
    if vendor == "windows" and platform and platform != "agent":
        out.discard("agent_silent")                           # nothing reports by itself: Toner asks
    return out
