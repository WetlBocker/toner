# Scanning: hardening and vulnerabilities apart

**Why.** The Scanning page lists a device's CVEs and its hardening rules in one list. With many devices that is hard to read, and a
device's closed row names one finding only, so on a Cisco device "Hardening: Telnet" could stand in front of an exploited advisory.

**What.** Two tabs on the page, Vulnerabilities and Hardening, with the number of devices each has a problem on. One scan fills both. Each
tab is listed by what was found (the default: each advisory or rule once, its devices under it) or by device, and remembers which. The
chips, the search box and the filter work on the open tab. Export asks which to write: Vulnerabilities, Hardening or Both. Charts and Check CVEs belong to Vulnerabilities.

**Approaches considered.** Joshua picked the first.

- *Two tabs with grouping.* Grouping is what makes a long list short: in a sample of 150 devices, 5,189 rows become 14 lines and 73.
- *Two tabs by device only.* A smaller change, but still a row per device in each.
- *One list with a column for each kind.* Both at a glance, still a row per device.
- *Devices beside a panel.* Good for one device at a time, poor for "who has this", tight on small screens.

**Rules that matter.**

- What could not be looked up or read is a line of its own, never left out: such a device is not known to be clean.
- The CVEs one Windows build fixes are one line, then the computers, then each one's CVEs, made only when opened.
- A rule counts the devices it was checked on ("14 of 62"). Where it is accepted or could not be told, the device is listed but not counted.
- Scans are stored as before; only the page changes. The scheduled reports were already apart.

The grouping is `core/scanfindings.py`, without Qt; the page is `ui/scanning.py`.
