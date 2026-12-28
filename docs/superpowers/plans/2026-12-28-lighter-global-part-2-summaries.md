# Lighter Global, part 2: summaries and statuses. Implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** each organization keeps a short summary of itself in its own file, by the new status rules, and the Overview's organization list reads only those.

**Architecture:** a one-row table `org_summary` holds the summary and two counters: `changes`, raised by SQLite triggers whenever something the summary is made from changes (whoever changes it: the window, the service, the command line), and `made`, the value of `changes` the summary was worked out at. The summary matches its file when the two are equal. `core/orgsummary.py` works it out; a thread owned by the list reads all summaries and redoes the ones that no longer match.

**Tech stack:** Python 3.13, SQLite through `core/db.py`, PySide6. Tests are plain scripts with `check(name, cond, extra)`.

**Spec:** `docs/superpowers/specs/2026-12-28-lighter-global-design.md`, sections "What Global shows" and "What each status means".

## Left for later parts, on purpose

- Overdue, a row's progress and **Check organizations** need the queue: part 3.
- The cards at the top, and **Show archived** with opening an archived organization: part 4, when the Overview stops reading every device (until then the funnels still show archived ones). The summary already holds the numbers the cards need.
- Needs attention still lists every organization's devices until part 4. Its headings use the new rules now, so the two never disagree.

## Global constraints

- A summary is stored in its own organization's file only. Nothing about an organization's devices is written to Global's file.
- Status, worst first: ERROR shared equipment is down; FAIL shared equipment has a failing check; WARN a PC has a failing check, or anything has a warning; OK none of these; "Not checked" no results yet. Acknowledged and snoozed devices are left out.
- A PC that is down never changes the status. It is counted under Down and comes last among the five worst problems.
- PCs: Windows computers whose system version names Windows and not a server, and Macs. Linux, and computers never read, count as servers.
- A silent agent counts as down.
- The window's own thread never works a summary out. Reading them is on the list's thread too.
- A list row shows its old numbers until the new ones are ready.

## Review focus

A fresh reviewer read the first version and found these, which all have tests now: an acknowledgement made within two seconds by another program (or another thread) was missed for good, because settings are kept in memory that long; an organization removed while its summary was worked out came back as an empty file; the list kept old numbers for a minute when something changed during the work; a click was lost when the list was redrawn under it.

- A device changes while its summary is being worked out: the summary must be redone, not kept as current. (Task 1)
- A snooze runs out with nothing else changing: the summary must stop matching at that moment. (Task 1)
- Working a summary out ends an acknowledgement (a new problem): that must not make it go round for ever. (Task 1)
- An organization is removed while the thread is on its way to it: no empty file may appear, and the thread carries on. (Task 3)
- Toner closes or signs out during the first start's two minutes of work: it must not wait for the rest. (Task 3)

---

### Task 1: the summary

**Files:** create `core/orgsummary.py`, `tests/test_org_summary.py`; modify `core/db.py` (migration 20, `DEVICE_FIELDS`, `own_health`), `core/acks.py` (`in_file(c)`, `_aside_here(health, now, data=None)`), `core/service.py`.

**Interfaces, produces:**

- device field `turns_red`: `""` (Automatic), `"on"`, `"off"`
- `db._newest_runs(c, exclude) -> {device: run id}`: goes back from the newest run instead of through every result (added while measuring: the longest history took 8 s)
- `db.own_health() -> dict`: `_device_health_here()`, read without keeping it (100 files' worth would fill the memory)
- `orgsummary.is_pc(dev) -> bool`, `turns_red(dev) -> bool`, `is_down(dev, health) -> bool`
- `orgsummary.tally(pairs) -> (down, failing, warned)` and `status_of(pairs, checked) -> str`, `pairs` = `[(dev, health)]` without the put-aside ones; `RANK = {"ERROR": 3, "FAIL": 2, "WARN": 1, "OK": 0, "Not checked": -1}`
- `orgsummary.make(now=None) -> dict` with `v, status, down, failing, warned, devices, enabled, ok, any_warning, bad, both, last_run, until, problems`; a problem is `{device, kind: "down"|"failing"|"warning", check, message, since, more, red, pc}`
- `orgsummary.read(now=None) -> (summary | None, matches: bool)`, `update(now=None) -> dict`, `after_run(orgs)` (never raises)

- [x] Tests: every row of the status table; `is_pc` for "Microsoft Windows 11 Pro (build 26100)", "Microsoft Windows Server 2022 Standard (build 20348)", "macOS 15.1", "Ubuntu 24.04 LTS", "" and a switch; the setting on and off; the order and content of the five problems; a silent agent; put aside.
- [x] Tests: after each of run, backup run, add, rename, vendor, version read, setting, disable, delete, acknowledge, clear, snooze, snooze over, move in, move out, `DELETE FROM runs`, `read()` says it does not match; after `update()` it matches and equals a count made from `db.device_health()` and `db.list_devices()` by the test itself.
- [x] Tests: a change made between reading and storing leaves it not matching; two writers, the older one never replaces the newer; a change that does not matter (details, folder) leaves it matching.
- [x] Implement, run, commit.

### Task 2: the setting on a device

**Files:** modify `ui/devicedialog.py` (General page, and bulk edit), `core/bulk.py`, `core/importer.py`; tests in `tests/test_org_summary_ui.py`.

- [x] A list "Can turn its organization red": Automatic (yes) or Automatic (no: it is a PC), Always, Never. Hidden while there are no organizations. In bulk edit too. In import and export as `turns_red` (`on`, `off`, empty).
- [x] Tests: saved and shown again; bulk; export then import keeps it. Commit.

### Task 3: the list reads the summaries

**Files:** rewrite `ui/orgboard.py` (a `QTreeWidget`); modify `ui/dashboard.py`, `app.py`; adapt `tests/test_org_view.py`.

**Interfaces, produces:**

- `orgboard.Reader(Thread)`: `ask(orgs) -> bool` (False once it has ended), signal `summary(int, object)`; reads every asked one first, then redoes those that do not match, one at a time; `requestInterruption()` ends it after the one it is on
- `OrgBoard.fill()` (no arguments), `OrgBoard.look(orgs)`, `OrgBoard.busy() -> bool`, `OrgBoard.shutdown()`

- [x] Rows unfold to the five worst problems (arrow, or the Right key), stay unfolded through a refresh, and stay under their row whatever the sort. A click or Enter on either opens the organization.
- [x] Tests: the statuses; a PC down leaves its organization OK with 1 under Down; old numbers stay until the new ones arrive; `list_devices` is not called by the list; removed organization; shutdown during work. Commit.

### Task 4: finish

- [x] README, the spec's "Settled while planning part 2", screenshots looked at in light and dark.
- [x] 100 organizations: time to read all summaries, to redo one, to redo all, and the window's longest freeze meanwhile.
- [x] Affected tests, then a fresh reviewer, then the pull request.
