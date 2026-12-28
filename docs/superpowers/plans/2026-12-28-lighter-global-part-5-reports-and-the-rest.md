# Lighter Global, part 5: reports, metrics, the command line and the Assistant. Implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** the last four things that still read every organization's devices at once go through one organization at a time and keep only totals, so parts 4 and 5 can be released.

**Architecture:** `core/globalreports.py` makes Global's summary reports, `core/schedreports.py` decides which report of which organization is due and makes them on a thread, `core/metrics.py` keeps each organization's part of the metrics page. The command line runs organizations side by side. The Assistant gets two tools that only exist in Global. After this part nothing but Settings' short lists uses `db.everywhere()`.

**Tech stack:** Python 3.13, SQLite through `core/db.py`, PySide6. Tests are plain scripts with `check(name, cond, extra)`.

**Spec:** `docs/superpowers/specs/2026-12-28-lighter-global-design.md`, sections "Reports, alerts and agents", "The command line", "Assistant", "Speed it has to reach".

## Global constraints

- One organization's file at a time; between two of them only totals are kept. Nothing about an organization's devices is written to Global's file.
- An organization that can't be read is logged and left out. It never stops the others.
- Toner without organizations behaves exactly as before, reports included.
- The metrics page keeps its names and numbers.
- `run`, `backup` and `status` without `--org` cover every organization that isn't archived, with the output and exit codes of today.
- A per-organization report made on Global's schedule is emailed only to an address set in that organization, never to Global's.
- The window never makes a scheduled report on its own thread.
- An archived organization gets no report and is in none.

## Decisions

- **Summary rows:** Global's own and Shared devices are a row too, named "Global", when it has any. Organizations with nothing in the period, or never scanned, are listed last and say so.
- **Trend:** Healthy (a bar, with a mark where the period before was), Change, Reachable, Devices. Lowest first.
- **Vulnerability:** devices with a critical or exploited one, with a high one, not checked, scanned; last scan. **Hardening:** devices with a serious problem, serious findings, moderate findings, checked; last scan. Most first.
- **Which organizations have their own schedule:** those whose own file sets it (`db.overridden`), Off included. They are left out of Global's per-organization reports. Their report goes to the address their Settings page shows, which may be Global's.
- **A round:** when Global's report falls due and "one report per organization" is on, Global notes the time (`trend_round`), and each organization whose own `trend_last` is older still has one to come. Closing Toner halfway continues later.
- **File names** of an organization's reports always carry its code, or two organizations would overwrite each other's.
- **Send now in Global** sends the summary only.
- **Who makes them:** the program that has the schedules, for all three reports (today the trend report could be made by either). A report that fails is tried again after 30 minutes. The service looks once a minute, the window every 30 minutes as today.
- **The Assistant goes deeper by the person picking an organization.** It gets no way to name one itself, so a conversation never mixes organizations' configurations or logs.

## Review focus

- An organization is archived, removed or renamed while reports are being made or the metrics page is read. (Tasks 1, 3)
- Two programs, or two looks at once, must not mail the same report twice. (Task 3)
- Toner closes or signs out in the middle of a round. (Task 3)
- Two metrics readers at the same time, and a run stored while a part is being built. (Task 1)
- One organization's run raises while `run --json` goes on: valid JSON on stdout, the error on stderr, a non-zero exit code. (Task 4)

---

### Task 1: the metrics page

**Files:** create `core/metrics.py`; modify `core/service.py`; test `tests/test_metrics_parts.py` (new), `tests/test_service.py`, `tests/test_everywhere.py`.

**Produces:** `metrics.text() -> str`; `metrics.chunks() -> iterator of bytes`; `service.metrics_text()` stays as `metrics.text`.

- [x] Tests: the page equals one put together by hand from every file (status, value and device lines; `toner_devices`; newest run; changes in 24 hours); a second read builds no part again; a run in one organization rebuilds that one only; so do a device added, removed or renamed, and the organization renamed; an archived or removed one goes; a file that can't be read leaves the others; a change older than 24 hours stops counting without a rebuild; two readers at once build each part once; every metric's lines stay together under its own header.
- [x] Implement: a part is the three blocks of lines, compressed, with the device count and the newest run, kept under (the file's `org_summary.changes`, the organization's name). The mark is read before the rows. Config changes are counted at each read.
- [x] Commit.

### Task 2: Global's reports

**Files:** create `core/globalreports.py`; modify `core/reports.py`, `core/trends.py`, `core/scanreports.py`; test `tests/test_global_reports.py` (new), `tests/test_everywhere.py`, `tests/test_scan_reports.py`, `tests/test_trends.py`, `tests/test_report_brand.py`.

**Produces:** `globalreports.on() -> bool` (writing to Global, and there are organizations); `globalreports.gather(report, days, now, stop=None) -> [dict]`; `globalreports.report(report, days, now, stop=None) -> Report | None` (None: nothing scanned anywhere); `reports.vuln_states(rows)`, `reports.hard_states(rows) -> {device: status}`; `trends.make(folder, kind, now) -> path`; `trends.file_name(word, now) -> str` with the organization's code in it.

- [x] Tests: each row's numbers equal a full count of that file; deleted devices don't count; the change from the period before; the order; "No runs", "Not scanned"; archived left out; no device name of any organization in the file; without organizations the reports are the ones of today; an organization's report has its code in the name.
- [x] Implement.
- [x] Commit.

### Task 3: the schedules

**Files:** create `core/schedreports.py`; modify `core/db.py` (settings), `core/trends.py`, `core/scanreports.py`, `core/service.py`, `app.py`, `ui/settings_pages/appearance.py`, `ui/settings.py`; test `tests/test_report_schedules.py` (new), `tests/test_scan_reports.py`, `tests/test_archived_view.py`, `tests/test_trends.py`.

**Produces:** `schedreports.run(now=None, scans=True, said=print, who=None, stop=None) -> [(label, path)]`; `schedreports.start(...)` (the same on a thread, one at a time); `schedreports.stop(wait=5)`.

- [x] Tests: an organization's own schedule is followed with Global or another one picked; Off in an organization keeps it out of Global's round; per-organization reports for all three; who is emailed, and what the subject says; cut short after one, the next look makes the rest and not that one again; a failure is tried again after 30 minutes and stops nothing; the scan reports wait for a scan; two looks at once make one; without the schedule lock nothing is made; the window's thread isn't held; Settings shows a switch per report in Global with organizations.
- [x] Implement.
- [x] Commit.

### Task 4: the command line

**Files:** modify `cli.py`, `core/service.py`; test `tests/test_cli_orgs.py` (new), `tests/test_everywhere.py`.

**Produces:** `service.everywhere(run, groups=None, do_notify=True, orgs=None) -> (results, [(organization's name, error)])`; `--org NAME` (name or code, repeatable) on `run`, `backup` and `status`.

- [x] Tests: at most `checks_at_once` at a time and more than one; results in the order of the organizations; `--org` by name, by code, in any case, twice, "Global"; an unknown one and an archived one exit with 2 and say why; a group is looked for in the named organizations only; one that raises: the rest are there, stderr names it, exit code 1; `status` keeps nothing in memory after an organization is read.
- [x] Implement.
- [x] Commit.

### Task 5: the Assistant

**Files:** modify `core/assistant/tools.py`, `core/assistant/agent.py`; test `tests/test_assistant.py`.

- [x] Tests: `list_organizations` and `find_device` are offered in Global only; the list says what the Overview says (status, counts, five worst problems, last run), Overdue included, and leaves archived ones out; the search finds a device in any organization and says which to pick, at most 50; both are masked and audited; asking for another organization's device by name in the other tools still says it isn't there; the page says what it can see.
- [x] Implement.
- [x] Commit.

### Task 6: measure, describe, review

- [x] With 100 organizations and 50,000 devices: the metrics page first and second read, its memory; the three summary reports; a round of per-organization reports in the window, with the longest pause; `status`.
- [x] README ("Global and the organizations", "Without the window", the reports, the Assistant), spec "Settled while planning part 5", screenshots of Settings > Reports and of each report.
- [x] One fresh reviewer reads the whole change; fix what it finds.
- [x] The full suite.
