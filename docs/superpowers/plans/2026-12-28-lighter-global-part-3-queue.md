# Lighter Global, part 3: the queue. Implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** scheduled checks, backups and scans run as one job per organization, 10 at once (scans 2), the same way in the window and in the service, with Overdue, each row's progress and **Check organizations** in Global's list.

**Architecture:** `core/jobs.py` holds an `Engine`: one loop that every 5 seconds reads each organization's schedule and requests, puts what is due in a queue and fills the free places. The window runs it on a thread (`ui/scheduler.py`), the service in its main loop (`service.Daemon`). A small table `jobs` in each organization's file holds what the engine must remember and what the list shows. Only the program that holds the schedule lock (`service.owns_schedule`) runs an engine's jobs.

**Tech stack:** Python 3.13, SQLite through `core/db.py`, PySide6. Tests are plain scripts with `check(name, cond, extra)`.

**Spec:** `docs/superpowers/specs/2026-12-28-lighter-global-design.md`, sections "How checks and scans run" and "What each status means" (Overdue).

## Left for later parts, on purpose

- The command line (`--org`, 10 at once): part 5, with the reports.
- Finishing a run still makes Global re-read every organization while Global is picked: part 4 ends that.

## Global constraints

- A job reads and writes one organization's file. Nothing about an organization's devices goes into Global's file.
- 10 organizations at once for checks and backups together; a setting `checks_at_once` in Global, 1 to 25. Scans: 2 at once. Topology: 1, as today.
- A run started by hand in a section never waits in the queue. The organization being looked at runs its schedule through the Results and Configs sections, at once, outside the 10.
- A job never overlaps itself: queued or running when due again, the second is skipped.
- One organization's failure is logged and leaves the others alone.
- Late organizations run first, and at once when Toner starts.
- Overdue: more than one and a half intervals since the last checks that went well, or since the schedule was turned on.
- The window's own thread reads no other organization's file for any of this.

## Decisions

- **No heartbeat.** Only the schedule lock's holder runs jobs, so a program that takes the lock clears every "waiting" and "running" left by another (`adopt`). A job cut short has not moved `last`, so it is due again.
- **A request is a mark in the file** (`asked`), cleared when the job ends, not when it starts. The scan's round is made of the same marks: a round asks each organization for a scan, and one cut short keeps its mark.
- **A failed run** waits an interval before the next try (`last` moves, `good` doesn't), so the row becomes Overdue in time.
- **Groups that no longer exist** in an organization: nothing runs, as today, and it counts as gone well. An organization that follows Global's schedule for "Vendor: Cisco" and has no Cisco device is not overdue.
- **After the update nothing runs at once:** an organization with no row starts its first interval then.
- **Check organizations** covers every enabled device of the organization, whatever groups its schedule names, and alerts as a run by hand does.

## Review focus

- The service stops in the middle of 10 jobs and the window takes over: those 10 run again, the finished ones don't, and no row says "Checking" for ever. (Task 2)
- The computer's clock is set back: the next run is at most one interval away. (Task 1)
- Sign out, then sign in, while a job is still running: the same organization is not checked twice at once. (Task 2)
- An organization is removed or archived while its job waits or runs: no error, no empty file, the queue goes on. (Task 2)
- Toner is closed over a weekend with 100 organizations due: they queue, the window stays usable, and closing again does not wait for the queue. (Tasks 2, 3)

---

### Task 1: what each file remembers

**Files:** create `core/jobs.py`, `tests/test_jobs.py`; modify `core/db.py` (migration 21; settings `checks_at_once`: 10, Global only).

**Interfaces, produces** (all for the file being written to; times are seconds since 1970, so a clock change in autumn doesn't matter):

- table `jobs(kind PRIMARY KEY, state '', 'waiting' or 'running', asked 0/1, owner, started, done, total, last, good, since, error)`; kinds `checks`, `backup`, `scan`
- `jobs.read() -> {kind: dict}` (every kind, with zeros when there is no row), `jobs.put(kind, **fields)`, `jobs.ask(kind)`
- `jobs.every(kind) -> seconds or None` (the schedule's interval; None: off), `jobs.due_at(row, every, now) -> seconds or None`, `jobs.late(row, every, now) -> bool`
- `jobs.glance(now) -> {"late", "kind", "state", "done", "total"}` for the list
- `jobs.adopt(owner)`

- [ ] Tests: due after an interval from `since`, then from `last`; off and on again starts a new interval; a clock set back; a shorter interval counts at once; late at 90 minutes and not at 89 for 60; late counts from `good`; `adopt` clears another owner's states and keeps `asked` and its own.
- [ ] Implement, run, commit.

### Task 2: the engine

**Files:** `core/jobs.py`, `core/scansched.py`, `core/service.py`; tests `tests/test_jobs.py`, `tests/test_service.py`, `tests/test_scan_schedule.py`, `tests/test_scan_reports.py`, `tests/test_orgs_more.py`.

**Interfaces, produces:**

- `Engine(log, spawn=thread, here=None, done=None, alerts=True, topology=False)`; `step(now=None) -> [(org, kind)]` started or queued; `drain(seconds) -> bool`; `run(stop_event, poll)`; `wake()`; `stop(seconds)`; `next_at(org, kind) -> datetime or None`; `note(org, kind, done, total)`; `ended(org, kind, ok)`
- `here(org, kind, groups) -> bool`: the window takes this job itself (the organization being looked at) and calls `ended`
- `done(org, kind, results, names)`: after a job, on its thread
- `scansched.begin(now, who) -> [organizations]` asks each for a scan; `scansched.scan_org(on_row) -> rows`; `scansched.waiting() -> bool`
- `Daemon.tick(now) -> [(kind, count)]` = one `step`, then `drain`; `Daemon.run` never waits for a job

- [ ] Tests, with stand-in runs that block on events: no more than the places at once, and a changed setting counts; the latest first, a request before those; a second time due while running is skipped; a failure is logged and the rest go on; a request runs all devices and alerts as by hand; cut short and adopted; two engines in one process; removed and archived meanwhile; scans two at once and a cut-short round goes on with those left.
- [ ] Implement, adapt the service's tests, run, commit.

### Task 3: the window

**Files:** `ui/scheduler.py` (one `Schedules` object in place of two sets of timers and `ScanJob`), `app.py`, `ui/statusstrip.py`, `ui/factoryreset.py`, `ui/settings_pages/general.py` (the number at once, in Global with organizations); tests `tests/test_scheduler_signout.py`, `tests/test_ui.py`, `tests/test_ux_round2.py`, `tests/test_signin_ui.py`.

- [ ] Tests: the organization being looked at runs through its section; the others in the background with their alerts; nothing runs after Sign out; closing waits only for running jobs; the note and the strip show the next run.
- [ ] Implement, run, commit.

### Task 4: the list

**Files:** `ui/orgboard.py`, new `ui/checkorgs.py`, `core/orgsummary.py` (`RANK` with Overdue between FAIL and WARN), `ui/dashboard.py`; tests `tests/test_org_summary_ui.py`.

- [ ] Tests: Overdue replaces OK, WARN and Not checked but not FAIL or ERROR; "Waiting", "Checking, 120 of 512" in Last run; the list looks every 5 seconds while something runs; progress changes one cell without drawing the list again; Check organizations asks those ticked, or all, and only them.
- [ ] Implement, screenshots light and dark, run, commit.

### Task 5: measure and describe

- [ ] 100 organizations on the harness with a stand-in run: one step's time, the window's longest pause, threads, time for all 100.
- [ ] README, the spec's "Settled while planning part 3", boxes ticked; fresh reviewer; full suite; pull request.
