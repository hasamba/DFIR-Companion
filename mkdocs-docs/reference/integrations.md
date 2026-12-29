# Integrations

Most integrations are configured in **Settings → Integrations** (or via the Setup Wizard). Each is
optional—removing credentials from `.env` disables it. MCP analysis is the exception: configure the
connection in Claude Code, then allow it in **Settings → All → Tools**.

**One push at a time.** While a push of a case to an external system (MISP, DFIR-IRIS, Timesketch,
Notion, ClickUp) is still running, a second push of the same case to that system is refused with
"a … push for this case is already running" instead of creating a duplicate event, case or page. For
Jira and ServiceNow the rule is per finding. Wait for the first push to finish, then push again.

---

## MCP Analysis

Connect Claude Code to an external forensic analysis environment, then use plain-English requests
from a case to investigate an evidence file. Companion supports separate evidence delivery by
shared path or SCP and records the transfer in the chain of custody.

See [MCP Analysis](mcp-analysis.md) for the complete setup and recommended
[REMnux](https://github.com/REMnux/remnux-mcp-server) and
[SIFT MCP](https://github.com/AppliedIR/sift-mcp) servers.

---

## Velociraptor

Run fleet hunts, collect artifacts, and stream live monitoring events into cases.

**Configure:** Settings → Integrations → set the API config file path. Click **Test / reconnect** to apply without restarting.

### Capabilities

- Browse available server artifacts
- Run hunt bundles (preset collections of artifacts)
- Custom VQL hunts from the dashboard
- Per-hunt auto-collect (results import automatically after `DFIR_VELO_HUNT_WAIT_MIN`). If the companion restarts before that time, the collect still runs at the time the hunt card shows; if that time passed while the companion was stopped, the hunt is collected right after it starts (#3887)
- Live CLIENT_EVENT monitoring (see [Live Monitoring](live-monitoring.md))
- Watson can ask to run VQL on a single host or fleet-wide, with your approval or in Auto for single-host collections (see [Running Velociraptor](watson.md#running-velociraptor))
- Triage bundles (Best Practice - Windows / Best Practice - Windows - Big Hogs / Hayabusa Full / Super-Timeline Triage / Linux Triage / LTH Linux / custom)

### Temporary artifacts

Every hunt and single-host collection the Companion starts registers a temporary query artifact
on the server (`Custom.Hunt.Companion.<name>.D<digest>` or `Custom.Collect.Companion.<name>.D<digest>`).
The same query always gets the same name. These artifacts stay on the server until you remove them.

**Clean up temporary artifacts** (Settings → Server sets, on a set with Velociraptor; instance
administrators only) shows each temporary artifact this install launched on that server, with
**Will delete** or **Kept** and the reason. An artifact is kept while a hunt that uses it has not
finished or expired, a collection that uses it has not finished, another hunt on the server uses
it, it was launched less than `DFIR_VELO_TEMP_ARTIFACT_RETENTION_DAYS` ago, or the server could not
be checked. **Delete N artifacts** checks each one again on the server, then removes only the
artifact definition. Hunts, collections and their results stay. Artifacts this install did not
launch are never listed or removed. Each cleanup is recorded in the server log, and in the team
audit log when team mode is on.

**Re-importing after a cleanup.** Before it reads the results of a hunt or collection, the
Companion registers the exact same definition again, so the re-import reads the same rows as
before. When it cannot register it (no write permission, or this install has no record of it),
the read is reported as failed with "Its results were not read", never as zero rows.

`DFIR_VELO_TEMP_ARTIFACT_AUTO_CLEANUP=1` runs the same cleanup on every server set once a day
(off by default).

Limits to know:

- Older versions of the Companion, and other tools that read these results, do not register the
  definition again. After a cleanup they read zero rows from a cleaned-up hunt or collection.
- The Velociraptor GUI no longer shows the result tabs of a hunt or collection whose artifact was
  removed, until the definition is registered again (for example by a re-import).
- The cleanup does not see artifacts that the Companion launched before this version recorded them.

### AI Agent Forensics

The dashboard's **AI Agent Forensics** panel ([details](dashboard.md#ai-agent-forensics)) checks
chosen Windows endpoints for tampered AI coding agents. What it needs on the Velociraptor server:

- The API user needs **ARTIFACT_WRITER** (the Companion uploads its own client artifact,
  `Custom.DFIRCompanion.AIAgentForensics.<digest>`, generated at run time from the installed rule
  set) and **START_HUNT**. A refusal names the missing permission.
- **`Windows.Triage.Targets` with the `AICodingAgents` rule** (a recent triage release) for
  preservation. On an older release the run still detects and lists inventory, and says the
  artifacts were not preserved.
- **Sysmon** on the endpoint for the file-change Sigma rules. Without it, those rules are reported
  as not run.

The run is one paused hunt; only the endpoints you pick are added to it, so it never spreads to the
fleet. When no endpoint can be added, the run fails and the Companion stops that paused hunt (this
needs START_HUNT). The error says whether the hunt was stopped. When Velociraptor refuses the stop,
the error names the hunt and the reason: stop that hunt by hand in Velociraptor, because pressing
Start on it there runs it on the whole fleet. A run's collected files stay in Velociraptor: no
upload of an AI Agent Forensics hunt or flow is ever imported, including through **Import external hunt/flow** and a custom
`DFIR_VELOCIRAPTOR_UPLOAD_VQL`.

**Rule updates.** The vendored rules come from
[depalmar/ai-dfir-toolkit](https://github.com/depalmar/ai-dfir-toolkit) (Apache-2.0) at a pinned
commit, and the preservation globs from the KapeFiles `AICodingAgents` target (MIT). The weekly
upstream rule check opens an issue when either moves. A reviewed re-sync publishes a separate
AI-agent rule pack (release tag `aiagent-rules-YYYY.MM.DD`, which older versions of the app ignore).
Past runs keep the rule version they ran with, and existing case events are never regraded.

### Triage Bundles

Settings → Velociraptor. These bundles ship built-in — **Best Practice - Windows** (the quick-wins detection sweep), **Best Practice - Windows - Big Hogs** (the DetectRaptor YARA file and webshell scans, the DetectRaptor MFT keyword scan, and THOR, split out because they all walk the whole disk and run far longer than the rest of Best Practice; 7200s default timeout, longer than the other bundles' 6000s), **Hayabusa Full** (Hayabusa alone, every rule status from Low severity up, no Sysmon exclusions; only rules marked noisy stay out. Run it once the attack timeframe is known, scoped to that timeframe), **Super-Timeline Triage** (raw host artifacts; results go to the super-timeline only), **Linux Triage**, and **LTH Linux** (see below). Every bundle is editable in place, and **Reset to default** restores a built-in. You can also create and save custom bundles. Run a bundle from the dashboard's **Fleet Collection** panel — it launches a fleet hunt into the connected case and auto-imports results. See [Step 3a of the walkthrough](../walkthrough.md) for the run procedure.

**Oversized artifacts wait for you (#2753, #2755).** When a bundle hunt is collected, each artifact's downloaded rows are measured before they import. Each PC's rows stand for that PC's result file: an artifact is held as a whole when one PC's rows pass `DFIR_HUNT_ARTIFACT_HOST_MAX_MB` (default 50 MB). Rows that name no PC are measured together against `DFIR_HUNT_ARTIFACT_TOTAL_MAX_MB` (default 200 MB). Rows are never added up across PCs (#2805). These are the same limits as dropped hunt zips (see [Velociraptor hunt exports](importing.md#velociraptor-hunt-exports)). The download is still stored as evidence, and the held artifact is saved as `drop/_held/<hunt id>/<artifact>.json` (one row per line). The hunt card counts it as read but not imported and lists it under **READ, NOT IMPORTED**, with the size and the limit it crossed; it is not counted as failed to collect. The same heading lists the artifacts a collect downloaded but did not import because it stopped at a failed artifact. When a later collect of the same hunt fails before it records its own results (for example, the server restarts during the download), the card keeps the earlier collect's lists under the line **FROM AN EARLIER COLLECT**, because they still describe what is in the case. When the server restarts while a collect is importing, the card's error says that some of the collect's rows may already be in the case with no import record and no Undo entry (it cannot name the artifacts), and **Collect now** then counts only the rows that were not already in the case. When the server starts again, it grades those rows and adds them to the super-timeline, but they still have no import record and no Undo entry. This includes the rows of the collect's uploaded report files (for example THOR) for collects started after this change (#2852). When the collect's own grading step fails while the server is running, the collect grades its rows at once, before any other import into the case can start. This includes rows the failed step had already started on, and the case of a collect that could not read the case before it imported; for collects started after this change, it also covers a restart that happens partway through the grading step (#2888). When that grading step, the import record or the Undo entry fails and no artifact failed, the hunt stays **imported** but its card shows a warning: either that the collect may have no import record and no Undo entry, or, when grading again also failed, that grading did not finish and rows may be missing from the forensic timeline, so collect again (#2889). Hunts collected before this change keep the earlier wording until they are collected again. In the dashboard banner, **Import anyway** moves that file into `drop/` and the drop folder imports it, without downloading again; **Skip** moves it to `drop/_skipped/`. Later collects of the same hunt follow your decision. Uploaded report files (THOR, Hayabusa and the like) are checked too: one over `DFIR_HUNT_ARTIFACT_HOST_MAX_MB` is held as `drop/_held/<hunt id>/uploads/<client id>/<file name>` and the rest import. A held uploaded file is not stored as evidence until it imports. 0 turns a limit off.

**Imports by hunt id, flow id or Uploaded Files link are held the same way.** When you paste a hunt id, a flow id or a Velociraptor link into **Import from Velociraptor**, each artifact and each uploaded report file is measured before it imports, against the same limits. One over a limit is not imported: the import message lists it under **HELD, NOT IMPORTED** and it waits in the same banner for **Import anyway** or **Skip**. A hunt's held artifact is saved as `drop/_held/<hunt id>/<artifact>.json` and follows the hunt's decisions, so a bundle hunt and a pasted hunt id agree. A flow is one PC, so its rows are always measured against the one-PC limit; its held artifact is saved under `drop/_held/asset=<host>/<flow id>/`, so it still imports as that host after **Import anyway**. Pasting the same hunt or flow again does not read a held artifact again: its file is already waiting. A flow does not remember your decision; **Re-read everything** on a flow measures it again. Super-timeline-only imports are never held.

#### LTH Linux

**LTH Linux** runs [Linux Threat Hunting with Velociraptor](https://github.com/mmrjb/linux-threat-hunting-with-velociraptor) (AGPL-3.0). Its files are not shipped with the Companion. Each run does three things:

1. **Brings the server's `LTH.*` artifacts up to date.** The Companion reads the newest commit of the project's main branch and checks every file against the hash GitHub lists for it. It then adds the artifacts the server does not have, and replaces any whose text is different. Velociraptor artifacts have no version number, so "different" is the test: if you edited an `LTH.*` artifact on the server, the run replaces your edit. The server log names every artifact that was added, replaced or refused. It also names any artifact or notebook file that the project keeps outside the expected folder layout; the run does not import those files. Only artifacts named `LTH.*` are accepted, so the project cannot replace a built-in Velociraptor artifact.
2. **Hunts the main artifacts.** Each project folder has one main artifact, which runs the folder's sub-artifacts. All of them run in one Linux hunt, with the same label include/exclude, expiry and timeout options as the other bundles. An unedited bundle hunts every main artifact the project has on that day. After you edit the bundle, it hunts your list. Results go to the super-timeline only, because most of the rows are inventory (processes, users, packages).
3. **Builds the project's notebooks for that hunt.** After the hunt starts, the Companion creates one public notebook on the Velociraptor server for each notebook in the project. It fills in the hunt ID wherever the notebook expects one, and names each notebook with the hunt ID, for example `LTH - 03 - Authentication and SSH Dashboard (H.CR1234)`. The hunt card shows the commit used, what changed on the server, and how many notebooks were built. It names any notebook that could not be built.

The run needs internet access to GitHub. The Velociraptor API user needs permission to add artifacts and create notebooks (the administrator role has both). **Create collector** on the LTH Linux card also updates the artifacts first, because the offline collector is built from the server's copies. An offline collector creates no notebooks, because there is no hunt to read.

**Warning:** each run uses the project's newest version without review. A change pushed to that project runs on your Linux hosts the next time you run the bundle.

#### Third-party tools

Some artifacts need a third-party tool (THOR, the DetectRaptor YARA packs, an extension feed). Velociraptor fetches **every** tool a bundle needs while it compiles the hunt — before any client is contacted — so one tool it cannot obtain aborts the whole run and returns no hunt id at all.

The pre-flight checks each tool against the server's own tool inventory and reports two different problems:

- **A tool with no usable download URL** — the `todo.…` placeholder that licensed tools ship with. Its artifact is dropped from the run and named, so the rest of the bundle still collects.
- **A tool the server holds no file for yet**, even though its URL looks fine. Nothing is dropped for this — on a server with internet access those download on first use — but the tools are listed on the bundle card, and if the hunt then refuses to start, the error names them as the likeliest cause. This is the usual failure on an air-gapped or proxied server: upload the file under **Server Artifacts → Tools** in the Velociraptor GUI, or remove the artifact that needs it from the bundle.

#### Time scope

The bundle run form has a **Time scope** control: **All time** (the default), last 24 hours / 7 days / 30 days / 90 days, or a custom UTC start/end range. The window is applied during collection, not after: it's mapped onto each artifact's own date parameters (names vary by artifact — `DateAfter`/`DateBefore`, `StartDate`, …), so fewer rows leave the endpoint and the hunt finishes faster, rather than importing everything and filtering it out afterward. A parameter counts as a date bound only when the server declares it a timestamp or its name says *date*; a timeout parameter (`StartTimeout`) never does, and a saved mapping that names one is ignored. Collect on host uses the same rule.

**Hayabusa Full** and Best Practice's Hayabusa take this window through `Windows.Hayabusa.Rules`' own `DateAfter` and `DateBefore` parameters. A custom range sets both; a relative preset sets `DateAfter` only. To keep the same dates on every run instead, put them in the bundle's **Advanced parameters** (Settings → Velociraptor → *Edit*), for example `{"Windows.Hayabusa.Rules": {"DateAfter": "2026-09-01T00:00:00Z"}}`. A date set there wins over the run form's window.

Relative presets (24h/7d/30d/90d) set a lower bound only, with no upper bound. This is deliberate — a hunt keeps scheduling on clients that check in after launch, and pinning an upper bound at launch time would silently drop activity that happens in between.

Not every artifact exposes a date parameter (Shellbags, SAM, and other state-based artifacts have none); those still collect in full, and the run form's preview says how many and lists them. If the detected mapping for a scoped artifact is wrong, correct it inline in that preview and **Save mapping** — the correction persists on the bundle for future runs. If the server reports no parameter metadata at all, the preview and the resulting hunt job instead say coverage **could not be verified**, which is distinct from "nothing to scope."

The resolved window is recorded on the hunt job and shown on its card. Read it as part of the evidence record: the absence of results outside that window is a **collection boundary**, not an absence of activity.

---

## DFIR-IRIS

**Push:** Export findings, timeline, and IOCs from a Companion case into an IRIS case. The push dialog
shows the case name it will target — defaulting to `<case id> — <friendly name>` — and lets you type a
different one; your choice is remembered so later pushes keep hitting the same IRIS case instead of
reverting to the default. The push sends the same timeline the reports show: out-of-scope events and
events you marked false positive stay out, because IRIS never removes a pushed event.

**Pull/Import:** Import an existing IRIS case (assets, IOCs, timeline) into a Companion case. Toolbar → Import case → From DFIR-IRIS.

**Configure:** Settings → Integrations → DFIR-IRIS (URL + API key). Reconnect button applies without restart.

**Supported versions:** IRIS v2.4 and v3. The Companion asks the server for its version and uses the matching API, also after an upgrade. Tested with v2.4.29 and v3.0.0.

**Connection test:** it reads the IRIS case list, which a push and an import need first. It does not check that the API key may create or change cases.

**Pushing again:** a push updates the IRIS case with the same name; IRIS shows it as `#<number> - <name>`. Before this was fixed, each push made a new IRIS case. If several cases have the name, the newest one is updated and the push result names the others. The Companion does not delete them. A case with the same name that belongs to another IRIS customer is never updated: the push stops before it sends anything. To use that case, enter its full name with the number.

**Summary on IRIS v3:** if the case summary is open in an IRIS editor, IRIS can put the older text back over a pushed one. The push also writes the summary as the note "Executive Summary" in the "DFIR Companion" notes folder, which always has the current text.

**IRIS behind a login page, proxy or in maintenance:** if IRIS answers with a web page instead of data, the push and the connection test fail with "invalid JSON from IRIS … retry once IRIS is healthy". Push again once IRIS recovers.

---

## Timesketch

Push or download two separate timelines to/from a Timesketch instance, both landing in the same
sketch (so neither clobbers the other):

- **Forensic Timeline export** — the curated, detections-focused timeline
- **Super Timeline export** — the full super-timeline (forensic timeline + raw host-triage artifacts),
  for collaborative analysis over everything that was imported, not just what synthesis flagged

**Configure:** Settings → Integrations → Timesketch. Reconnect without restart after saving credentials.

**Pushing again replaces the timeline safely.** The new events go up first, under a temporary name
ending in "(staging …)". Only after Timesketch has accepted all of them is the old timeline removed
and the new one given the normal name, and only then does the status line say "(replaced)".

- If the upload fails part-way, the old timeline stays as it was, and the partial staging timeline
  is removed.
- If something other than Timesketch answers the push (a proxy, sign-in gateway or maintenance
  page), the push fails with "retry once Timesketch is healthy" and the old timeline stays as it
  was. The push also fails, and keeps the old timeline, when the new timeline is not in the sketch.
- If the new timeline cannot be confirmed in the sketch, it stays under the "(staging …)" name, the
  old timeline is kept, and the push reports a warning.
- If the old timeline cannot be removed, or the final rename fails, the new events stay under the
  "(staging …)" name and the push reports a warning. The next push removes leftover staging
  timelines.
- The push does not wait for Timesketch to finish indexing. A large super timeline can show as
  "processing" in Timesketch for a while after the push completes.

Command-line: `npm run timesketch:push -- <caseId>`. The script uses the Timesketch server of the
case's server set. If the case has no usable set, the script stops with an error.

---

## Notion

Export a case to a Notion page.

- **New page:** created in your Notion database or as a child of a parent page
- **Re-export:** updates the managed content block on the same page without touching anything you wrote outside it

Toolbar → Export → Export to Notion.

**Notion behind a login page, proxy or in maintenance:** if Notion answers with a web page instead of data, the export and the connection test fail with "invalid JSON from Notion … retry once Notion is healthy". No page is remembered, so exporting again after Notion recovers creates exactly one page.

---

## ClickUp

Push the Response Playbook as tasks to a ClickUp list.

- Task status maps to the list's real custom statuses
- Priority maps to ClickUp priority levels
- **Re-push:** updates existing tasks (by saved task ID) instead of duplicating. If a saved task was deleted in ClickUp, the push creates a new task, remembers it instead, and tells you which old task ID it replaced

Toolbar → Export → Push playbook to ClickUp.

**ClickUp behind a login page, proxy or in maintenance:** if ClickUp answers with a web page instead of a task, that task is counted as skipped with the warning "invalid JSON from ClickUp … retry once ClickUp is healthy", never as created, and no task ID is remembered. The connection test also fails.

---

## Jira

File a **finding** as a Jira issue. Works with Jira Cloud (email + API token) and Server / Data Center (username + password).

- Severity maps to the issue priority (critical → Highest, high → High, medium → Medium, low → Low, info → Lowest). A dismissed finding counts as info, and its issue says it was dismissed and what it was first graded. Push it again to lower an issue that is already open
- Every issue is labelled `dfir-companion` and the case ID, and links to the **browse page**, not the REST API
- **Re-push:** updates the issue it created (by saved issue key) instead of filing a duplicate, when you push to the same project on the same Jira site. Pushing to a different project (or after the Jira address changed) files a new issue there, leaves the old one as it was, and tells you so. If the saved issue was deleted in Jira (or your account can no longer see it), the push files a new issue, remembers that one instead, and tells you which old key it replaced

Findings panel → the **Jira** chip on a finding row. Select several findings and use **🎫 Push to Jira** in the bulk bar to file them in one call; a finding Jira refuses is reported and the rest still go.

**Jira behind a proxy or in maintenance:** if Jira answers with a web page instead of an issue, the push fails with "invalid JSON from Jira … retry once Jira is healthy" and nothing is remembered for that finding, so pushing again after Jira recovers files exactly one issue.

**Configure:** `DFIR_JIRA_URL`, `DFIR_JIRA_USER`, `DFIR_JIRA_TOKEN` (all three required), plus optional `DFIR_JIRA_PROJECT_KEY` and `DFIR_JIRA_ISSUE_TYPE` defaults. The buttons stay hidden until it is configured.

---

## ServiceNow

Open a **finding** as a ServiceNow incident.

- Severity maps to urgency and impact (critical/high → 1, medium → 2, low and info → 3). A dismissed finding counts as info, and its incident says it was dismissed and what it was first graded. Push it again to lower an incident that is already open
- Caller, category and subcategory fall back to the configured defaults
- **Re-push:** updates the incident it opened (by saved sys_id) instead of opening a duplicate. If that incident was deleted in ServiceNow, the push opens a new one, remembers it instead, and tells you which old number it replaced

Findings panel → the **SNow** chip on a finding row, or **🎫 Push to ServiceNow** in the bulk bar for the whole selection.

**ServiceNow behind a proxy or in maintenance:** if ServiceNow answers with a web page instead of an incident, the push fails with "invalid JSON from ServiceNow … retry once ServiceNow is healthy" and nothing is remembered for that finding, so pushing again after it recovers opens exactly one incident.

**Configure:** `DFIR_SERVICENOW_URL`, `DFIR_SERVICENOW_USER`, `DFIR_SERVICENOW_PASSWORD` (all three required), plus optional `DFIR_SERVICENOW_CALLER`, `DFIR_SERVICENOW_CATEGORY` and `DFIR_SERVICENOW_SUBCATEGORY` defaults. The buttons stay hidden until it is configured.

---

## War-Room Slash-Command Bot

Two-way Slack / Teams / Telegram: run `/dfir findings`, `/dfir iocs malicious` or `/dfir ask <question>` (asks Watson) from the incident channel. Needs an inbound URL (a tunnel) rather than just outbound access — see [War-Room Slash-Command Bot](war-room-bot.md).
