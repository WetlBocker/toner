# Lighter Global, part 4: Global shows its own devices only. Implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** with Global picked, every section reads Global's own and Shared devices only, and what is about all organizations comes from their summaries or from searches that go through one file at a time. Toner opens on Global in 10 seconds with 100 organizations of 500 devices.

**Architecture:** one place decides which files a list reads, `db._files()`. Today "no `within` and Global picked" means every file; from now on it means Global's file. A new context, `with db.everywhere():`, asks for every file, and only the few callers that need it use it. `db.everything()` and `db.several()` are then true only inside it, so what the sections did for "every organization" (columns, branches, filters, keys with `@@`) stops by itself and is removed.

**Tech stack:** Python 3.13, SQLite through `core/db.py`, PySide6. Tests are plain scripts with `check(name, cond, extra)`.

**Spec:** `docs/superpowers/specs/2026-12-28-lighter-global-design.md`, sections "What Global shows", "What changes in each section", "Searching every organization".

## Left for part 5, on purpose

- Reports keep covering every organization's devices, inside `everywhere()`, as slow as today.
- So does the metrics page. `run`, `backup` and `status` go through the organizations one after another; 10 at once and `--org` come in part 5.
- The Assistant in Global sees Global's own devices. The organization list and the device search as its tools come in part 5. Its check that a web search names nothing of the network covers every organization from this part on.
- Parts 4 and 5 go out in one release.

## Global constraints

- With Global picked, no section reads another organization's devices or results, except Find a device, Check CVEs, the Settings lists (audit log, credential profiles, custom checks, maintenance windows, agents) and the group names.
- With an organization picked, nothing changes.
- The window's own thread never goes through the organizations' files for devices or groups: a background thread does, one file at a time, keeping only what is shown.
- Nothing about an organization's devices is kept in Global's file.
- Find a device stops at 200 matches; the first one is there within a second.
- After a background run the window updates one row, and freezes for less than 0.1 seconds.

## Decisions

- **The cards** add up the summaries: Devices, OK, Warnings, Failing. Config changes is hidden in Global once there are organizations, as no summary has it. While a summary is missing, the card says how many organizations are still being counted.
- **Needs attention** and the other panels about single devices cover Global's own and Shared devices, and are hidden when there are none.
- **Find a device** is one search in two places: a button beside Check organizations opens it as a small window, and Ctrl+K lists its matches under the sections and tools from two letters on. Ctrl+K lists the organizations too.
- **Opening a match** switches to its organization, asking about unsaved settings as the switcher does, and opens the device.
- **Archived organizations:** Show archived above the list. They have their status in grey and the word "archived", are left out of the cards and the "need attention" count, and open to be looked at. Nothing in one can be changed or run, by hand or by schedule, until it is restored. Starting Toner again opens Global, as today.
- **A device or file added from Global to an organization** isn't in Global's list, so the message names the organization and offers to open it.
- **Threshold rules in Global** can pick any organization's groups. Single devices to pick are Global's own and Shared ones; a saved rule that names another stays and is shown.
- **What Global remembered about the organizations' devices** (its topology map, open branches) is left out when read. The map's rows go at Global's next discovery.

## Review focus

- A thread started inside `everywhere()` does not have it: each caller is checked for work it hands to other threads. (Task 1)
- An organization is archived, removed or renamed while a search goes through the files, or while its row is being opened. (Tasks 4, 5)
- A device added to an organization from Global with a name Global already has: no clash, and the right one opens. (Task 3)
- Global with no organizations at all works exactly as before this part. (Tasks 1, 2)
- Unsaved settings when a match in another organization is opened, and the person says stay. (Task 4)

---

### Task 1: which files a list reads

**Files:** modify `core/db.py`, `core/service.py`, `core/trends.py`, `core/scanreports.py`, `core/audit.py`, `core/profiles.py`, `core/custom.py`, `core/maintenance.py`, `core/agents.py`, `core/topology.py`, `core/assistant/tools.py`, the command line; test `tests/test_everywhere.py` (new).

**Interfaces, produces:**

- `db.everywhere()`: context for this thread. Lists cover every organization that isn't archived; a `within` inside it wins.
- `db.everything()`: true only inside `everywhere()`. `db.several()`: that, and there are organizations.
- `db.in_global()`: Global is picked and no `within` narrows it (what `everything()` meant).
- `db.each_org(archived=False) -> [ids]`, Global first.
- `db.listing(here)`: in Global, every organization's rows, as today.

- [x] Tests: in Global `list_devices`, `latest_results`, `list_runs`, `device_health`, `availability`, `last_run`, `problems`, `list_sessions` open Global's file and no other (count the files `connect` opens); inside `everywhere()` they cover all, with keys as today; `within` inside it; it ends after an exception; another thread doesn't have it; the metrics page, the trend report and the scan reports give what they gave before; `run`, `backup` and `status` cover every organization; the Settings lists too; a web search that names a device of an organization not picked is refused; a Global map kept with `edge@@3` rows is read without them.
- [x] Implement; go through every caller of `everything`, `several`, `gather`, `list_devices` and `latest_results` (the list in the pull request).
- [x] Commit.

### Task 2: the Overview

**Files:** modify `ui/dashboard.py`, `ui/orgboard.py`, `app.py`; test `tests/test_global_overview.py` (new).

- [x] Tests: the cards equal the sum of full counts of every file; "3 organizations still being counted"; the panels are hidden without own devices and there with them; Config changes hidden; no organizations at all: as today; `on_background_run` for another organization reads that organization's summary and nothing else.
- [x] Implement: `OrgBoard.totals` (signal: devices, enabled, ok, any_warning, bad, both, still to count); remove the headings, folds and "Show n more" of Needs attention per organization; `_refresh_global` only when the organization is the one being looked at, else `org_board.look([org])`.
- [x] Commit.

### Task 3: the sections

**Files:** modify `ui/inventory.py`, `ui/results.py`, `ui/configs.py`, `ui/history.py`, `ui/scanning.py`, `ui/sessions.py`, `ui/finder.py`, `ui/columns.py`, `ui/firmware.py`, `ui/tools.py`, `ui/topology.py`, `ui/devicedialog.py`, `ui/inventoryfiles.py`, `ui/orgassign.py`.

- [x] Tests: no Organization column, filter or branch in Global; saved column choices still apply; a device added to Acme from Global is in Acme's file and the message offers to open it; the same for an import; "Move to organization..." for Global's own devices as before, and in an organization's own list.
- [x] Implement, removing what only served "every organization".
- [x] Commit.

### Task 4: Find a device, Ctrl+K and Check CVEs

**Files:** create `core/findall.py`, `ui/finddevice.py`; modify `ui/palette.py`, `ui/cvecheck.py`, `ui/scanning.py`, `app.py`; test `tests/test_findall.py` (new).

**Interfaces, produces:** `findall.devices(text, limit=200, stop=None)` yields `{org, id, name, host, vendor, location}` one file after another, Global first, matching every word in the name, address, vendor, location, details and tags (as the lists' search box). `app.Main.open_found(org, device_id)`.

- [x] Tests: matches in name and address; several words; the 200th match ends it; `stop` ends it within one file; a file that can't be read is skipped and logged; `%`, `_` and quotes in the text are ordinary characters; typing on replaces the search and no old match appears; opening switches and shows the device; a refused switch opens nothing; Ctrl+K lists organizations; Check CVEs in Global gives a line per organization (affected, may be affected, checked) and keeps no device rows; closing Toner stops both.
- [x] Implement.
- [x] Commit.

### Task 5: archived organizations

**Files:** modify `core/orgs.py`, `ui/orgboard.py`, `ui/nav.py`, `ui/inventory.py`, `ui/results.py`, `ui/configs.py`, `ui/scanning.py`, `app.py`; test `tests/test_archived_view.py` (new).

- [x] Tests: hidden until Show archived; left out of the cards; opens; the switcher and the titles say "(archived)"; add, edit, move, delete, run checks, back up and scan are off; schedules don't run for it while it is on screen; restarting opens Global; archiving the organization on screen goes to Global.
- [x] Implement.
- [x] Commit.

### Task 6: Settings

**Files:** create `ui/groupnames.py`; modify `ui/settings_pages/{general,scanning,network,checks,monitoring}.py`, `core/db.py`, `core/agents.py`; test `tests/test_group_names.py` (new).

- [x] Tests: the pickers show Global's own groups at once and the organizations' when they arrive; what was ticked stays ticked, saved or not; a group that only one organization has can be picked for Global's schedule; no device of an organization is offered; Settings > Agents shows a row per organization with its agents, silent ones and old scripts, counted on a thread.
- [x] Implement.
- [x] Commit.

### Task 7: measure, describe, check

- [x] Measure with 100 organizations of 500 (limits in the spec, "Speed it has to reach"): opening on Global, memory, the longest freeze while another organization's run ends, the first match.
- [x] README, the help pages and the spec ("Settled while planning part 4").
- [x] Light and dark screenshots of the Overview, Find a device, Check CVEs, Settings > Agents.
- [x] One fresh reviewer on the whole branch; fix what is found, each with a test.
- [x] The full suite.
