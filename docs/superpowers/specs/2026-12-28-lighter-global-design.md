# A lighter Global for Toner: design

**Status:** approved by the owner (2026-12-28), built in five parts, a pull request each (Order of work).

Global becomes a list of organizations and how each one is doing. It no longer loads every organization's devices, so it opens in seconds with 100 organizations and 50,000 devices.

## Why change it

Today, picking Global makes every section read every organization's devices and results. In the load test of 2026-12-28 (100 organizations, 50,000 devices, made-up data), 10 organizations took 37 seconds to open and 40 took over two minutes. With 100, the window had not opened after nearly 9 minutes.

The new Global has to:

- show at a glance which organizations need attention, and why
- open and stay quick with 100 organizations of 500 devices
- keep each organization's data in its own file, with no shared index of devices, results or tokens
- leave the work inside a single organization as it is today

It gives up three things: one list of every device, selecting devices across organizations, and one report that covers every device.

## What Global shows

The Overview is the list of organizations, worst first. The names and numbers here are made up.

| Organization | Status | Down | Failing | Warnings | Devices | Last run |
|---|---|---|---|---|---|---|
| Contoso | ERROR | 4 | 2 | 11 | 512 | 12 min ago |
| Fabrikam | FAIL | 0 | 3 | 8 | 498 | 9 min ago |
| Litware | Overdue | 0 | 0 | 2 | 505 | 3 hours ago |
| Northwind | WARN | 1 | 0 | 5 | 520 | 14 min ago |
| Adventure Works | OK | 0 | 0 | 0 | 476 | 11 min ago |

- Clicking a row opens that organization, as today.
- Unfolding a row shows its five worst problems, such as "edge-fw: down for 2 hours".
- The cards at the top (Devices, OK, Warnings, Failing) add up every organization.
- While an organization is being checked, its row shows the progress.
- Archived organizations are hidden until **Show archived** is ticked. Opening one lets you look at it, and its schedules stay off.

### Where the numbers come from

Each organization keeps a short summary of itself in its own file: the counts, its five worst problems and its last run. Global reads only those summaries.

Toner works a summary out again after a run, and when a device is added, changed, removed, acknowledged or snoozed. If a summary no longer matches its file, Toner redoes that one organization in the background and shows the old numbers until it's done.

In a trial on the load-test data, reading a small record from all 100 files took under 0.1 seconds. Working out one organization of 500 devices took about 1 second.

### What each status means

The worst line that applies wins. Acknowledged and snoozed devices are left out, as today.

| Status | When |
|---|---|
| ERROR | A server, firewall, switch or other shared equipment is down |
| FAIL | Shared equipment has a failing check |
| Overdue | Scheduled checks are more than half an interval late (an hourly schedule: 90 minutes since the last one) |
| WARN | A PC has a failing check, or anything has a warning |
| OK | None of the above. Some PCs may be down |
| Not checked | No results yet |

- **PCs that are down never change the status.** They are counted in the Down column, and come last among the five worst problems.
- **Shared equipment** is everything except PCs. Windows PCs and Macs count as PCs; Toner tells them from servers by the system version it has already read. Linux computers count as servers, because a Linux desktop and server look alike. So does a computer Toner has never read, so a server is not missed.
- **Each device gets a setting**, "Can turn its organization red", for the exceptions: off for a printer that sleeps, on for a PC that runs a front desk. It starts on Automatic, which follows the rules above.
- **A silent agent counts as down.** Today a PC whose agent has not reported for an hour is counted under Failing.

Settled while planning part 2:

- The file itself counts the changes a summary depends on (database triggers), so a change made by the window, the service or the command line is noticed alike.
- A silent agent is down since its last report.
- **Overdue**, the progress in a row and **Check organizations** come with the queue (part 3). The cards adding up the summaries, and **Show archived**, come with part 4: until then the cards count the devices as before, and archived organizations are looked at through the filters.
- Needs attention keeps listing every organization's devices until part 4. Its headings use these rules already.
- Finding each device's newest results no longer reads an organization's whole history. Working a summary out takes about 12 ms for 500 devices once the file has been read, and under a second from a slow disk the first time.

Settled while planning part 3:

- Overdue is worked out when the list is read, from the last checks that went well, so it is right even when no program has run for days.
- A row shows a percentage in Last run, with the numbers in its tooltip. Longer words left no room for the names.
- An organization that has none of the groups its schedule names has nothing to check, so it is not overdue.

## What changes in each section

With an organization picked, nothing in this table changes.

| Section | With Global picked |
|---|---|
| Overview | The organization list above. Panels about single devices cover Global's own and Shared devices, and are hidden when there are none |
| Inventory, Configs, Results, History | Global's own and Shared devices only. The Organization column and filter go away |
| Scanning | The same, for Global's own and Shared devices. Check CVEs can still cover every organization (below) |
| Tools, with Topology | Global's own map and devices |
| Sessions | Global's own and Shared sessions |
| Automation | Playbooks run on Global's own and Shared devices |
| Ctrl+K | Sections, tools and organizations at once; devices of every organization by searching (below) |
| Settings | Global's settings, as today. Audit log, credential profiles, custom checks and maintenance windows still list every organization's. The group pickers still offer every organization's groups, gathered one organization at a time in the background |
| Settings > Agents | A count of agents per organization, not a row per computer |

Adding a device from Global can still put it in any organization, and so can importing a file. Moving devices to another organization starts from the organization they are in.

Settled while planning part 4:

- An archived organization can still be looked at: **Show archived** above the list, then a click. Nothing in it can be changed, checked, backed up or scanned, and its schedules stay off while it is on screen. Tools and playbooks still work there, because they act on a device and not on what Toner has stored. The two that do write there, adding what Find devices found and Topology's Discover, are off. While one is on screen, Global's scheduled reports are made as if Global was picked. Toner opens on Global after a restart.
- When devices are added or imported into another organization, the section says where they went and offers to open it. They would otherwise seem to vanish.
- A group that a setting names stays ticked when no organization has it any more. Dropping it could turn "these groups" into "every device".
- Pages in Settings that read every organization's file (the audit log, the organizations and their device counts, the agents) are read when they are opened, not when Toner starts.
- Switching organization while a run, scan, discovery, backup, playbook or CVE check is going leaves it running. What it finds is kept in its own organization and never shown in the other. Discoveries used to be saved in whichever organization was on screen when they ended.
- An import looks up profiles and jump hosts in the organization each device goes to.
- Runs that end at the same moment are stored one after another. Five at once took 3.6 seconds and held the window for up to 0.3 seconds; in turn they take 0.6 seconds and hold it for less than 0.05.

### Searching every organization

**Find a device** in Global looks for a name or address in one organization's file after another and lists matches as they turn up. Opening a match switches to its organization. A trial over all 100 files took 0.4 seconds the first time and about 0.01 seconds after that.

**Check CVEs** works the same way: one organization at a time, in the background. The answer is a line per organization with how many of its devices are affected.

Both keep only what they show, so memory does not grow with the number of organizations. The list of matches stops at 200.

## How checks and scans run

Every check run, backup and scan becomes a job for one organization. Jobs wait in a queue, and 10 organizations run at once.

1. An organization's schedule comes due, and its job joins the queue. Each organization keeps its own schedule or follows Global's, as today.
2. When a place is free, Toner reads that organization's devices, does the work, saves the results in its file and sends its alerts.
3. Toner updates that organization's summary, and one row changes in Global.

|  | Today | New |
|---|---|---|
| Scheduled checks, window open | Every organization that is due starts at once | 10 at once, the rest wait their turn |
| Scheduled checks, background service | One organization at a time | The same queue, 10 at once |
| Scheduled scan | One job loads every organization's devices | One job per organization, 2 at once |
| Config backups | As scheduled checks | The same queue as checks |

In the load test, 20 organizations took 127 seconds at 10 at once, so 100 should take about 11 minutes. The window does them in under 4 minutes today, but with about 2,600 threads; the new way needs about 260. The service would take about 91 minutes today.

- **The number at once is a setting** in Global, under Settings > Checks > Schedule, from 1 to 25.
- **The organization you're looking at goes first.** A run you start by hand never waits in the queue.
- **A job never overlaps itself.** If an organization is still queued or running when it comes due again, the second one is skipped.
- **One organization's failure stays its own.** It is logged, its row becomes Overdue in time, and the others carry on.
- **Late organizations run first when Toner starts.** Today each one waits a full interval after Toner opens.
- **The scan keeps one schedule for all**, under Settings > Scanning. Toner remembers the last scan per organization, so a scan cut short continues with the ones that are left. Two at once is because the vendors' sites limit how often they can be asked.
- **Topology discovery** already runs one organization at a time and stays that way.

**Run checks** in Global covers Global's own and Shared devices. A new **Check organizations** button on the Overview queues the organizations you tick, or all of them.

### The window and the background service

Only one of them runs the schedules at a time, as today. Each organization's file notes its current job: waiting or running, how far along, and which program has it. That way the list shows progress whichever one is working, and the two never check the same organization at once. When the service has the schedules, **Check organizations** leaves the request in each organization's file, and the service picks it up within a few seconds.

Settled while planning part 3:

- A program that takes over the schedules clears the marks the other one left, and runs again what was cut short. No program has to report that it is still alive.
- After a failed run the next try waits an interval, as before.
- A scheduled backup that comes due while one started by hand is going runs right after it. It used to be skipped, which could cost a day.
- After the update nothing runs at once: each organization starts its first interval then.

### The command line

`run`, `backup` and `status` keep covering every organization, so existing scheduled tasks carry on. They go through one organization after another in the same way, 10 at once. A new `--org` option limits them to the ones you name.

## Reports, alerts and agents

### Reports

Global's scheduled reports become a summary of every organization, one row each. Toner makes it by going through the organizations one at a time and keeping only the totals.

| Report | Each organization's row |
|---|---|
| Trend | Healthy % and reachable % for the period, and the change from the period before |
| Vulnerability | Devices with findings, counted by severity, and the last scan |
| Hardening | Devices that fail a rule, rules failed, and the last scan |

**Also one report per organization**, which only the trend report has today, is added to the vulnerability and hardening reports.

- The summary goes to Global's email addresses. The per-organization reports are saved in the reports folder with the organization's code in the name, and each is emailed only to addresses set in that organization.
- An organization with its own report schedule follows that one, whether or not it is picked, and is left out of Global's per-organization reports. Today its schedule only runs while it is the one on screen.

### Alerts, Demarc and metrics

- **Alerts** don't change. They are already sent per organization with its own settings.
- **Demarc** doesn't change. It keeps receiving every organization, so it is the place to see everything together.
- **The metrics page** for Prometheus keeps its names and numbers. Toner keeps each organization's part and rebuilds it only after that organization's results change.

### Assistant

In Global it can read the organization list, Global's own devices and the device search. For anything deeper it is given one organization to look in.

The Assistant's web search must keep blocking searches that contain a device name or address from **any** organization. That check reads names one organization at a time.

Settled while planning part 5:

- The person picks the organization the Assistant looks into. It can't pick one itself: a conversation belongs to one organization's file, so nothing read in one ends up in another's.
- An organization with nothing to report on gets no report in Global's round: no checks in the period, or never scanned.
- A round that Toner's closing cut short is finished after the next start, and no organization gets its report twice. A report that fails is tried again about half an hour later. An organization added or restored after a round waits for the next one.
- An organization's page in Settings > Reports says **As Global** when it has no schedule of its own, and shows only its own addresses. Before, it showed Global's as if they were its own. An organization with its own schedule and no address is no longer emailed to Global's.
- An organization that can't be read keeps its row in Global's report, and the report says so at the top.
- The reports are made on a thread of their own, one at a time. They used to be made in the window, which a report per organization would have held up for minutes.
- A trend report names its organization in the file, the subject and the text of the email. Two organizations' reports could not be told apart before.
- `run` and `backup` on the command line name each device's organization, as `status` did. An organization that can't be done makes the exit code 1.
- The metrics page keeps each organization's part compressed.

### Windows agents

This replaces the shared index of tokens. Each agent's token starts with its organization's number, so Toner opens that one file and looks for the token there. A token that isn't in that organization's file is refused.

- **Nothing is shared between organizations**, and one organization's agent no longer makes Toner open the others' files.
- **Installed agents need no update.** They keep whatever token Toner gives them. An agent with an old token gets a new one in the answer to its next report, and the old one works for 7 more days, as token replacement does today.
- **Old PowerShell scripts can't take a new token**, because it is written into the script. They keep working, found the slow way. Settings > Agents counts them and offers a new script.
- **A computer that moves to another organization keeps reporting.** Its old organization's file keeps a note of where that one computer went, until its agent has taken a new token.
- **Sign-up keys** get the same number in front. Packages already downloaded keep working.

Settled while planning part 1:

- The old token's 7 days start when the new one is first used, not when it is handed out. A laptop that lost the answer and was then switched off for a week would otherwise be locked out.
- Old tokens are replaced at most 10 a second. Every replacement writes the vault, which takes about 32 ms with 50,000 entries, and 50,000 agents asking at once would hold up everything else that reads a password.
- A token is replaced only while it is still the one in the table, and not while its device is being moved. A report that arrives in the middle of a move, a revoke or a second report would otherwise lock the computer out, or let a revoked one back in.
- Restoring an older copy of Toner's data turns away the computers that were given a new token since. That cannot be avoided when tokens change; the README says what to do.
- An organization's number is never used again after it is removed. The next one created could otherwise be given tokens that name the old one.

A trial with 99 organizations took 274 reports a second, against 1.1 today and 94 needed.

## Approaches considered

| Approach | What you'd get | What it costs |
|---|---|---|
| **Organization list (picked)** | Global opens quickly at any size, and each organization's data stays apart | No list, selection or report across every device |
| Combine a few | Tick up to five organizations and see them as one | Slow again at five (23 seconds to open), and every section has to handle both ways |
| Page today's Global | Keeps one list of every device, a page at a time | Sorting, counting and filtering still read all 100 files, or need the shared index that was ruled out |

## Order of work

Each step is its own pull request and leaves Toner working.

1. **Agent tokens.** Needed first for production, and independent of the rest.
2. **Summaries and statuses.** Each organization's summary, the new status rules, and the organization list reading them.
3. **The queue.** Checks, backups and scans as one job per organization, with Overdue and Check organizations.
4. **Global shows its own devices only.** The section changes, Find a device and Check CVEs. This is the step that makes Global quick.
5. **Reports, metrics, the command line and the Assistant.** Steps 4 and 5 go out in the same release, so nothing that relied on the old Global is left without its replacement.

After the update, the first start works out every organization's summary in the background. For 100 organizations of 500 devices that is about 2 minutes, and each row fills in as it's done. No results, devices or settings are changed or removed.

### Speed it has to reach

Measured on the load-test machine with 100 organizations and 50,000 devices, before the last step is merged.

| What | Today | Must be |
|---|---|---|
| Toner opens on Global | Not open after 8 min 49 s | 10 seconds or less |
| Memory once open | Over 12.5 GB | 1 GB or less |
| Freeze when another organization's checks finish | About 30 seconds (estimate) | Under 0.1 seconds |
| First result from Find a device | Not possible at this size | Under 1 second |
| Scheduled checks for all 100, by the service | About 91 minutes (estimate) | 15 minutes or less |
| Agent reports accepted per second | 1.1 | At least 94 |

Tests also have to show that:

- a token from one organization is refused when it names another, and a moved computer's token still works
- a summary always equals a full count of its organization's file, after every kind of change listed above
- with Global picked, no section reads another organization's devices except the two searches, the short Settings lists and the group names
- a stopped scan continues where it left off, and a failed organization doesn't stop the rest

## Decided so far

- Global no longer loads every organization's devices, even though that limits what it can do.
- No index of tokens or devices is shared between organizations.
- PCs going down is not a concern, so it never changes an organization's status, however many are down.
