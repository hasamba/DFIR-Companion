# Dashboard Panels — Reference

All panels are visible by default. Some are collapsed until they have data. Use **Settings → Dashboard Views** to show/hide panels per role or phase.

When many clients load whole cases at the same time, the server serves a few of these reads at once and asks the rest to wait. The dashboard then shows **Server busy — retrying…** and loads the panel by itself a few seconds later, waiting a little longer on each retry so that many dashboards do not all retry at the same moment. If the server is still busy after several retries, the note offers **Reload**. An export started from the **Export** menu does not retry: it stays on the dashboard, and its status line says the server is busy, so you can start it again a moment later. When the server refuses an export for another reason, such as a report too large for a Word export, the status line shows the server's message. A single analyst using one dashboard does not see this note. Opening a case shares one read of it across its panels and keeps that read for 5 minutes, so panels opened again in that time answer quickly; any import or edit makes the next panel read the case again.

**Hidden panels load when you show them.** A heavy panel (graphs, maps, rankings, gap and exposure panels, D3FEND, compliance and similar) that your dashboard view or Settings → Dashboard sections hides does not load when you open a case, and does not refresh on live updates while it stays hidden. It loads the moment you show it — by switching view, ticking it in Settings, or jumping to it from the command palette or a link. If the case changed while the panel was hidden, it loads the latest data once. If the panel last showed a different case, its content is hidden behind **Loading this case's data…** until this case's data arrives, and the note says so if that load fails. The same applies to these panels when they are visible as you open another case: the previous case's content stays hidden behind the note until the new case's data arrives. If you cancel the case load, the note changes to say the load was stopped, and opening a case loads the panel again. The panel progress strip counts only the panels that actually load. Reports and exports are not affected: they always read the case on the server.

---

## Watson

Watson is not a section. It is a panel pinned to the right of every section and view, with three states: rail, open and full screen. It holds the per-case investigation chat and, in full screen, the Key Questions board. Watson answers questions about the case (it replaced **Ask the LLM**), and it can propose findings, next steps and the report's Conclusions and Investigation limitations text. Each proposal waits for **Apply**. Items you apply carry a **Watson** badge in the Findings, Next Steps and Report views, each with its own **Undo**. Watson also reacts by itself to imports, notebook edits and new stars after a quiet time. See [Watson Case Chat](watson.md).

---

## Now — Decision Cockpit

**Now** is the default dashboard view for a case that has no saved view preference. It answers the
next-decision questions before exposing the full panel inventory.

**Story so far** sits at the top of the cockpit and answers "what happened?" in one glance:

- the **shape of the intrusion** — first activity → last activity, dwell time, the hosts touched in
  order of first contact, and the accounts seen in the staged events;

- **stage cards** — one card per kill-chain stage the case has evidence for, in attack order
  (Reconnaissance → Initial Access → Execution → … → Impact). Each card shows when and where the stage was first
  seen, its most severe event, and the top finding it backs; the card's top edge is coloured by the
  worst severity in the stage. Stages with no evidence are skipped; Info events do not count. Click
  the stage name or event count to filter the Forensic Timeline to that stage (a dashboard view's
  severity floor or the ⊕ corroboration lens still applies, and the timeline's filter chip says how
  many rows each holds back, and how many are past the loaded part of the timeline); click the finding to
  open it. A stage with no evidence gets a greyed card in its place — *no evidence yet* — linking to
  the Evidence Gaps panel, so "did not happen" and "not collected" never look the same.
  Reconnaissance never gets a *no evidence yet* card, because recon usually runs on the
  attacker's own hosts;
- **Copy as brief** — copies the whole block as plain text (shape, numbered stages with time, host,
  headline event and finding, missing stages, conclusion) for a status update;
- the synthesis **conclusion** and **attacker path**, each trimmed to two sentences, with links to
  the full Executive Summary and Attack Path panels;
- a **freshness tag** — when the last synthesis ran, or *stale — N events since synthesis* when
  evidence landed after it. Derived from the forensic timeline only; no AI call, nothing written.

Below it, the cockpit lists:

- the three highest-value active leads, ranked from current findings and open hypotheses;
- the open hypotheses that need attention, then the top three **recommended next steps** from the
  playbook (critical first; a step a rejected finding made stale is hidden until re-synthesis);
- evidence that contradicts or weakens the current explanation;
- unresolved questions and uncertainty with the exact evidence or collection action needed next;
- running or failed imports and analyses;
- blockers that prevent the case from being report-ready; and
- a concise digest of findings/imports/synthesis changes since this investigator last marked the
  case reviewed. An import you undo or redo shows here too ("Import undone: …"). An import card
  counts forensic and super-timeline events; on a case with no super-timeline store it says
  "super-timeline count unavailable" instead of 0.

Every card opens its owning workspace and, where evidence exists, links to the exact forensic event.
Lead cards can be pinned, dismissed, deferred, or assigned. These actions are kept with the case and
retain their audit history; pinning or assigning a finding also updates the normal Findings panel, so
the two views cannot disagree. **Mark reviewed** records a separate timestamp for each investigator
when a name is configured under Settings.

The existing **Analyst**, **Lead**, **Executive**, **Triage**, **Report**, **Deep-Dive**, and
**Hunt Prep** views remain available from the dashboard-view picker, with **Threat Hunt** for a
proactive hunt case (its report template is the Threat hunt summary). **Analyst** includes Now above
the full workspace; the focused **Now** view shows only the cockpit. The picker's menu always opens
inside the window: when the toolbar wraps (for example after generated report links appear) and the
view button lands near the left edge, the menu opens to the right of the button instead.

---

## Summary Bar

The top of the dashboard shows:

- Case name and investigator
- Screenshot count and last capture time
- Last synthesis time and what changed
- Last import time and how many new events/IOCs it added. When an AI-triage import (CSV or log) produced no events from a file that had rows, the banner shows a red warning instead of only "no new events": check the AI provider and re-import, and treat the file as not analyzed, not as clean. A re-import whose events were all already in the timeline does not trigger it.
- A severity summary badge (Critical / High / Medium counts)

**Synthesis coverage audit** — the synth-meta card (next to the last-synthesis time) shows how many in-window events a run actually considered vs. omitted (by prompt-size budget, false-positive filter, or scope window), plus how many budget-omitted events were Critical/High — visibility into what a large-timeline synthesis run left out.

**Background jobs chip** — the **⚙ jobs** chip in the toolbar is always shown. At rest it reads **⚙ 0 jobs**. Its tooltip and the popover header name the last synthesis, when it ran and its outcome. Click it to open the job list. Each row shows when the job started and ended and how long it ran. A drop-folder import row lists every file it covers under a fold (up to 500 names). See [Advanced → Restart-safe Background Jobs](advanced.md#restart-safe-background-jobs).

If a synthesis you start with **Re-synthesize**, **Generate hypotheses** or a replay from the Analysis runs panel fails, the AI status shows *conclusions out of date* until a synthesis succeeds. A cancelled run, or a run held for a duplicate-host decision, does not change it.

When two spellings of one host (a short name and a full name) wait for a decision in **Duplicate Hosts**, **Re-synthesize** stops at once, before the backup, and the AI status gives the number of pairs that wait. Merge or dismiss each pair, then run again.

A case that has events in its forensic timeline but has never finished a synthesis shows *evidence not yet synthesized — press Re-synthesize*, not *up to date*. This happens when the AI was off at import, or when the server stopped before the automatic synthesis began. While an automatic synthesis waits to start, the AI status shows *synthesis scheduled*. If the server stops before that synthesis runs, on a case that was synthesized before, the AI status shows *conclusions out of date — press Re-synthesize* after the restart. It does not show *up to date*. The same happens if you cancel an automatic synthesis that new evidence started.

---

## Executive Summary

The panel opens with a fact strip: the hosts, the accounts, the High+ activity window in UTC, its span, and the count of Critical and High findings. Below it, the AI summary sits on the left. On the right, when the synthesis recorded them, it lists what it knows and what it does not:

- **Assessment** — claims the synthesis marks as confirmed or inferred.
- **Still unconfirmed** — speculated and unknown claims, each with the gap that would settle it.

All of this comes from the current case state, so no new AI call runs. Below 900 px wide, the two columns stack. **✨ Generate** drafts a management-facing summary with AI. Review it before you save it to the report.

---

## Command Palette

Press **Ctrl+K** (or **⌘K** on macOS) anywhere on the dashboard to open a fuzzy-search overlay over every available action — navigation, exports, settings, and case operations. It stays reachable while an input has focus; the only thing that blocks it is a locked/sealed case.

- Type to fuzzy-match by label or keyword; results rank whole-word and prefix matches above scattered-letter matches.
- Prefix a query with `>` to filter to one category (`>exp csv` filters to Exports, then searches "csv" within it). A bare `>` lists every category.
- Actions you've run recently float to the top of the unfiltered list.
- Every panel this build shows is listed, whether or not the current **dashboard view** includes it. Picking one shows that panel and scrolls to it — the palette is how you reach a panel your view hides.
- The reveal is temporary. It lasts until you switch view, save Settings, or reload, and it never changes your saved layout. To keep a panel on for good, tick it in Settings → Dashboard sections.
- Four panels wait on evidence — Duplicate Hosts, Collection Plan, Memory Next Steps and Related Cases. Each is listed once the case holds what it reads, and not before.
- An action that doesn't apply to the current case (no case loaded, integration not configured, etc.) is hidden rather than shown disabled.

---

## Theme Picker

Click the sun/moon icon beside the **⚙ Settings** button to open the theme menu — over twenty built-in palettes grouped into **Dark**, **Light**, and **Fun**, beyond the plain dark/light toggle. Each entry shows a two-tone swatch before you apply it. The choice is remembered in the browser (`localStorage`) and takes effect instantly, including on canvas-based views (e.g. the timeline swimlane) that bake colours rather than reading CSS variables live.

Every theme — built-in or the vendor-imported palettes (Nord, Gruvbox, Catppuccin, Tokyo Night, Rose Pine, and others) — is generated from one underlying role-based colour system: each UI element maps to a semantic role (e.g. "critical severity text", "hover background") rather than a hardcoded hex value, so a new theme only has to supply values for the roles, not re-derive every colour used across the dashboard.

**Text size and fonts** — the **Text** block at the top of the theme menu sets the text size (80–150% in 5% steps, with **Reset**), the body **Font**, and the **Code font** used for hashes, paths and command lines. The font lists show only fonts installed on your computer. The choices are remembered in the browser and apply to the dashboard only; exported reports keep their fixed fonts.

---

## Findings

Your primary conclusions. Each finding has:

- **Title** — what happened
- **Severity** — Critical / High / Medium / Low / Info
- **Confidence** — a 0–100% badge (color-coded: ≥80% high, ≥50% medium, else low) — the AI's certainty
  this finding is real attacker activity rather than a false positive, weighing evidence strength,
  corroboration from multiple tools, and its own certainty. Hover the badge, or expand the finding's
  evidence details, for the one-line **reason** behind the score. A deterministic auto-flagged finding
  (backfilled from an uncovered Critical/High event — see below) always shows 100%.
- **MITRE techniques** — linked to attack.mitre.org
- **Supporting events** — click to jump to each event in the timeline
- **Supporting IOCs** — the indicators that back this finding
- **Commands in this finding** — the different commands of the events the finding cites, oldest first: the first 12, then `N more`. A long command is shortened to its start and end; the event's details hold all of it. When some cited events are not loaded (a large case, or an active search), the line says so. The Markdown and interactive reports carry the same list
- **Confidence badges** — a finding also shows why it should (or shouldn't) be trusted: **KEV** if independently corroborated by a CISA-KEV actively-exploited CVE, **tool-confirmed** if a tool graded the underlying detection itself, or **unconfirmed lead** if it's supported only by raw Info telemetry with no verdict or threat-intel hit. These are confidence-lowering signals only — never a boost.
- **Possible rabbit hole** — findings disconnected from the case's main corroborated evidence graph (a planted red herring, an unrelated benign event) are demoted and badged instead of ranking alongside real leads.
- **Stale — re-synthesis queued** — marking a finding/IOC/event false positive immediately re-evaluates every key question, next step, and hypothesis that depended on it, badging the affected items instead of waiting for the next synthesis run. The mark also takes the event out of the Now panel's attack-chain story and out of Scope & Clearance: a host whose only High/Critical event or finding link was marked no longer shows as Suspected or Confirmed, and links to a finding marked false positive no longer confirm a host.
- **Attack outcome** — two dropdowns in the card's action row record what happened on two separate axes: **execution** (observed / not observed / unknown — was the malicious action itself seen?) and **control** (blocked before execution / remediated after execution / remediation failed / allowed by control / no control action seen / unknown — what did a security control do?). Both are analyst-set, kept in a side file that a re-synthesis cannot wipe, and printed in the report with each axis attributed. A blocked attack no longer has to be dismissed as a false positive or left open at High.
- **Containment check** — when the decision model is set up, a shield button in the finding's action row asks it eleven narrow questions about the finding's cited evidence (credentials exposed, persistence, data leaving, reach …) and suggests containment steps from a fixed rule. Each answer shows its probability or confidence. Tick the steps you accept and press **Add to Playbook**. Nothing runs on its own. See *Containment Check* in the advanced reference.
- **Restore a capped severity** — when a grading check lowers a finding's severity, the card shows a chip such as *capped from High — Defender-tamper timing*. Click **Restore High** to lift that one cap on that one finding. The restore applies at once, is written to the activity log, and stays through later synthesis runs, but a lower severity from the model still wins. A case-wide simulation cap still applies after a restore. Use **Undo restore** to put the cap back. The checks are listed in [Advanced → Finding Severity Caps](advanced.md#finding-severity-caps).
- **🚫 Mark False Positive** — exclude from analysis

Findings sit in a dense table (severity / ID / confidence in real grid columns) with inline icon
buttons for comment/tag/pin/false-positive/hunt/explain/chain-provenance, replacing bracket-style
severity text and raw emoji glyphs. The finding list is sorted worst-first. Click a finding to expand
it — the expansion shows the confidence explanation, supporting IOCs, and a real **cited-event
timeline** (timestamp + description per event, each with its own jump link) instead of a bare
`[1][2][3]` footnote line. The **Min confidence** box above the list hides findings below the chosen
floor (findings with no confidence score always show); the floor is a per-case setting, so it's
remembered the next time you open the case.

Two more checkboxes sit beside it. **Hide auto-flagged** hides the deterministic backfill raised for
any in-scope Critical/High-severity event the AI left unlinked to a finding, so a graded detection is
never silently missed. Two cases do not raise one. The first is a row whose parent process a
dismissed finding already explained as one cluster: same host, and that finding cites the parent itself
or at least 3 of its children. That row is linked to the dismissed finding instead. It is never
skipped this way when it is Critical, or when an open finding cites the same parent. The second is an
auto-flagged finding you dismissed. It stays dismissed when synthesis runs again, unless the AI raises
it again itself. **Hide coverage-gap** hides the deterministic backfill raised for a window
where every log source went silent — the classic signature of cleared logs or a stopped collector.
Both are lenses, not gates: nothing is deleted, a pinned finding stays in the 📌 strip even while
hidden from the list below, and each is a per-case choice remembered like the confidence floor.
Whenever a filter — either of these included — is actually hiding something, the panel header switches
from a plain count to **(N of M findings)**, so a hidden finding is never silently absent.

**How auto-flagged rows are grouped.** Rows share one auto-flagged finding when they are on the same
host, by the same account, with no quiet stretch longer than 30 minutes, and have the same wording or the
same specific ATT&CK technique. So one credential dump that left nine different rows is one finding. Its
title gives the technique, host, account and start time, and its description lists the different actions,
accounts, targets and outcomes. Rows of two named accounts never share a new finding. The same act on another
host, or hours later, is a separate finding. Rows with neither a host nor an account are grouped by
wording only. Findings already in a case keep their rows, ID and title, except that an open one that
mixed accounts is split. A dismissal covers its own rows and repeats of the same wording in the same
episode. The same wording hours later, a new wording, or a Critical row opens a new finding.

**Cited AI answers** — supporting events/findings referenced by a finding, a Watson answer, Explain Event,
or an AI-suggested hunt appear as numbered, clickable citations — click a citation number to jump
straight to the event or finding it's grounded in. Citations carry through to the exported report.

**Bulk actions** — select multiple findings via their checkboxes (or **Select all**) to Modify Tags or
Mark False Positive on the whole batch at once, the same pattern used by IOCs and timeline events.
**Set status…** and **Assign to…** change the workflow status or the assignee of every selected
finding. Each finding is saved on its own, in order; if any fail, a message names each one and why,
and the rest still save. The selection stays, so you can assign and then set a status.

**Assigning a finding** — the person button on a finding card opens a small box with a list of the
names already used on this case (assignees, the people who changed a status, comment authors and
your own investigator name). Pick one or type a new name. If you type a name that differs from a
listed one only in upper/lower case, the listed spelling is used, so one person stays one group in
the assignee filter and the report. **Unassign** clears it; **Esc** closes without saving. Scrolling the page or resizing the window also closes the box without saving.

**Pinned Findings** — the strip appears once you pin a finding. Pin key findings (📌 on the finding card) to a sticky strip at the top of this
panel that stays visible while you scroll the rest of the findings list. Drag to reorder, click a
pinned title to jump to that finding, or ✕ to unpin. The pinned list is per-case, persisted
server-side, and travels with the investigation snapshot export. Capped at a small curated shortlist
(`DFIR_MAX_PINNED_FINDINGS`, default 5) to keep it from becoming a second findings list.

---

## Attack Path

A narrative paragraph written by the AI describing the full attacker journey — from initial access through the kill chain to last known activity. Plain English.

A host you marked out of scope in **Host Scope & Clearance** keeps its place in the path, greyed with an **out of scope** label, in the hop line, on a lateral-movement step and in the Hosts view. The label does not need the timeline's "Hide out-of-scope" toggle. A host whose decision is stale, or that a finding links to, is not labelled. **Hide out-of-scope hosts** beside the tabs hides those hosts' rows in the Hosts view; the steps and the hop line keep them.

**✏ Edit** lets you write or correct the Attack Path yourself. See [Your edits and synthesis](#your-edits-and-synthesis).

---

## Narrative Timeline

Rewrites the Attack Path into client-readable prose for stakeholders, then lets you polish the wording before it lands in a report.

**✨ Generate** — one AI call that produces a prose incident narrative and saves it to case state (it is skipped if the panel is hidden, and refused server-side if the report's Timeline section is disabled in the template). **✏ Edit / Save** hand-edits the generated text. Synthesis and **✨ Generate** keep your edit (see below).

### Your edits and synthesis

You can edit three AI-written parts of the case: the **Attack Path**, the **Narrative Timeline**, and the answer (and status) of each **key question** (the **✏ Edit** button beside the question).

- A saved edit shows **✎ Edited by <your name> · <time>** and adds a line to the Activity Log.
- Synthesis never overwrites your text. When a later synthesis (or **✨ Generate**) writes something different, the section shows **AI has a newer version**. **Compare** shows your text and the AI text side by side. **Use AI version** replaces your text and removes the edit mark. **Keep mine** discards the AI text. Saving your text again keeps the waiting AI version. Saving the AI text itself clears it.
- If a newer AI version arrives after you compared, the click is refused and you compare again. If the text changed after you opened the editor, the save is refused and you reload.
- **Undo import** keeps an edit you saved while the import ran or after it. It still takes back the import's rows and the AI text of the synthesis that followed. An AI version waiting beside your kept edit is dropped, because it came from that synthesis. **Redo** keeps an edit you saved between Undo and Redo in the same way. It still puts back the import's rows and that synthesis's AI text.
- Reports (Markdown, HTML, DOCX, JSON) use your text, and the Markdown/HTML/DOCX reports say under the section that the analyst edited it. Edits travel in a `.dfircase` export.
- A narrative edited before this version has no edit mark. Save it once to keep it across synthesis.

The narrative has one paragraph per phase of the intrusion. When at least two paragraphs start with a time or a date ("At 08:49, …", "From 08:55 onward, …"), the panel shows a time rail:

- the time sits in its own column, with qualifiers such as *onward*;
- a dot on the spine marks each paragraph, coloured by the most severe event at that time; hover the dot to see why;
- the first sentence of each paragraph is shown in bold;
- each time is a link that opens the Forensic Timeline at the most severe event of that minute (or second). Times are read as UTC. A time with no matching event stays plain text.

Text that does not start with times keeps the plain prose layout. **✏ Edit** still loads the raw text.

---

## Kill Chain

Groups the forensic timeline by **MITRE ATT&CK tactic**, in kill-chain order. Reconnaissance (TA0043) is the first stage. Rows tagged with a reconnaissance technique, such as T1595.002 web-scanner activity, show in that stage. A row with no known tactic shows under **Uncategorized**, last.

Phases with evidence are highlighted. Gaps may indicate coverage blind spots.

---

## Timeline Gaps

Detects suspicious silent periods in the forensic timeline — windows where events go quiet. Detection is deterministic.

A **complete** gap (every source silent) is graded **High** only when it is corroborated. That means a Medium-or-higher event sits at either edge of the gap, or the case records a log clear (EID 1102/104) or an audit-policy change (EID 4719). Otherwise the gap is **Low** and is shown as a lead, not proof of tampering, with no T1070 mapping. A reboot or shutdown at the gap edge (EID 1074/6005/6006 or a boot event) explains the silence. That gap stays Low and is labelled as a reboot. A complete gap whose two edges sit in different cloud accounts or tenants (for example two AWS accounts or two M365 tenants) also stays Low, with no T1070 mapping, and is labelled as a boundary between separate accounts/tenants: two log sources that each log on their own cannot show cleared logs between them. A **partial** gap (one source quiet) stays Medium.

**Quiet period before collection.** Some complete gaps close on a row from the collection itself. This is either a process that belongs to the case's own collector, or a THOR finding whose only time is the scan time. In that case the silence is the wait between the end of the activity and the start of the collection. It is not lost logs. The gap is graded **Info**, labelled "quiet period before collection", and produces no finding and no T1070 mapping. It is also not listed as a known unknown for the AI, and **✨ Hypothesize gaps** is told that the gap ends on the collection's own row and is not evidence of cleared logs. The panel tooltip and the report name the row that closed the gap by its source, event id and time. A grade on that closing row does not make the gap High: the scanner dated its verdict when it looked. A log clear elsewhere in the case does not make it High either. The gap keeps the normal grading when the event just before the silence is a log clear (EID 1102/104), an audit-policy change (EID 4719), or a stopped logging service (EID 1100, or Sysmon, the Event Log service or auditd recorded as stopped). A reboot at the edge keeps the reboot label. A THOR import marks scan-time rows when it reads them. Rows from a THOR import made before this change carry no mark, so in those cases the scan-time rule applies only to collector processes.

A quiet stretch between two waves of activity is reported as a **dwell interval** only when both waves hold High or Critical activity on a common footing: the same host, or the same cloud account or tenant. Waves in two separate accounts or tenants are two environments, not two visits, so they produce no dwell interval and do not count toward the waves finding. When the waves finding is raised for other intervals, it says how many intervals it left out for this reason. A later wave that opens on the collection's own row (a collector process or a THOR scan-time row) is the wait before collection, not a second visit: it produces no dwell interval and does not count toward the waves finding.

The Timeline Gaps panel, the report and the hypothesis cards show such a quiet stretch as a **Low** boundary ("quiet interval (separate accounts/tenants)"), not as a dwell interval, with no T1070 mapping. Hover the label to see the two accounts or tenants. **✨ Hypothesize gaps** is also told that each such gap, inside or outside a wave, is a boundary between two independent log sources and not evidence of cleared logs. This applies only when every High or Critical event in both waves belongs to a cloud account or tenant. Two waves with no High or Critical activity in different accounts are still labelled as a dwell interval, but they produce no finding.

**✨ Hypothesize gaps** — one AI call over the detected gaps. For each silent window it hypothesizes what the attacker likely did (inferred from the surrounding events) and pairs it with shadow-artifact collections that could reconstruct the missing window. Each suggested artifact carries a **▶ Deploy collection** button — enabled only when Velociraptor is configured — that launches the collection to recover the missing evidence.

---

## Evidence Gaps

Uncovered kill-chain phases and unanswered key questions rendered as structured, actionable items rather than a prompt-only text list the model saw but the analyst didn't:

- Each gap carries a deterministic **collect directive** (`host` + `artifact`/`log source`) instead of free prose. When the host is a known case asset, a one-click **"Collect on `<host>`"** button launches the matching Velociraptor artifact directly. A later import that satisfies the request is detected automatically, so the recommendation stops re-appearing and the served question is re-evaluated against the new evidence.
- **Zero-yield import warnings** — a large file routed through AI log/CSV triage that produced zero events (a failure mode that can silently drop an incident's recon/exfil front half) shows here as a "blind spot" row naming the file, alongside a red warning on the import banner, suggesting a re-run or manual grep.

The same one-click collect directive also appears wherever a next step or key question names a host+artifact to collect.

**Time window and Copy request.** A collect directive can name the UTC period it is about, taken from
the question or hypothesis it serves (for example a mailbox, `alice@example.test`, from 08:00 to 18:00
UTC). Next to the directive, a status line shows the window and what a later import covered:

- *not imported yet* — nothing matching has been imported since the request was made;
- *16:00–18:00 UTC still missing* — the import covers only part of the window; the request stays open
  for the rest. Coverage is counted from the first to the last matching event of each import on the
  forensic timeline, so an export whose last events were graded Info can read as shorter than it was;
  the request then stays open rather than closing too early;
- *covered by a later import* — the whole window is covered.

A directive with no window keeps the earlier rule: any matching later import satisfies it.

**Collect on `<host>` with a window.** When the directive has a window, the button asks for the
collection window (UTC), already filled in with the request's window. Keep it, edit it to widen it,
or clear it to collect without a time filter. The window is applied on the endpoint through the
artifact's own date parameters, and the button then shows the window it used. When the artifact takes
no time range (or only a start or only an end), nothing is collected until you agree to collect more
than the request asked for.

**Copy request** copies plain text for someone outside the tool (a mail admin, a cloud admin, the
proxy team): what the request has to settle, the host, mailbox or account, the log or artifact, the
UTC window, what is still missing, and a format DFIR Companion can import. It holds no internal event,
finding or question ids.

---

## Cloud Coverage

What each imported CloudTrail, GCP, Azure, M365 or Google Workspace upload can and cannot answer:
record counts, the first and last record, and the categories present, per account, project,
subscription or tenant. A category the uploads never carry is stated under the table; it is never
read as "nothing happened". No AI is involved.

**permission unknown.** A live GCP collection whose check for the Data Access read permission (the
Private Logs Viewer role) could not run shows **permission unknown** on its row, also when it returned
no records. The collection never reads "complete" in that state. A key question answered "no data
access observed" that rests on that collection is downgraded to partial, with a sentence saying why
and what to grant before collecting again.

### Account weaknesses (AWS)

Below the table, a list of what the CloudTrail records **prove** about each AWS account's hygiene.
Each item names its account (and bucket), says what the record shows, and cites the record it rests
on by eventID and time. **records at this second** opens the super-timeline at that record's
second; the record may also sit on the forensic timeline. **CSV** downloads the list, one row per
cited record.

| Item | When it appears |
|---|---|
| Root signed in to the console without MFA | A successful root `ConsoleLogin` with `MFAUsed` "No". A failed sign-in proves nothing, because MFA is asked for after the password. |
| Root used for routine management | Root made management calls (sign-ins are not counted). The count is of distinct records; past 500 it reads "at least 500". |
| Bucket has no Object Lock configuration | `GetBucketObjectLockConfiguration` answered `ObjectLockConfigurationNotFoundError` for that bucket. |
| Bucket versioning suspended / MFA Delete disabled | Only when a record states it: a successful `GetBucketVersioning` whose response carries the setting, or a successful `PutBucketVersioning` that sets it. CloudTrail usually logs `GetBucketVersioning` with no response, and an empty response proves nothing. |
| S3 data events off before the selector change | A selector change (`PutEventSelectors`, `CreateTrail`, `UpdateTrail`) configured S3 object logging, and no object-level record of that account that this list has read is earlier. Object reads, overwrites and deletes before that time cannot be seen. Other trails' selectors are not in the evidence. This is per account; the forensic timeline's coverage note for the same gap is per case. |

What the list is not:

- It is not a timeline event, it is not graded and the AI does not read it.
- It is built from the CloudTrail records each import parses, in the importer's own pass. Records
  already in the case when you import a file again are not read again, so CloudTrail imported
  before this list existed does not appear in it until you import a file it has not seen.
- Undoing an import does not remove what that import added to the list, the same as the coverage
  table.
- It is case-wide: the investigation scope and clock alignment do not filter it.
- Each item states what the cited record showed at its time. A later fix is not tracked.

The same list is the **AWS account weaknesses** report section (see
[Reports → What's in the Report](reports.md#whats-in-the-report)).

---

## Cloud Collection

Collect AWS, Microsoft or GCP logs live with a cloud account attached to the case. Open it with the
**Cloud logs** button in the toolbar's Evidence group (a cloud with a down arrow; the icon stays when
the toolbar collapses to icons). Opening the panel costs nothing; **Start collection** inside it
starts the job.

- **Start** — pick the account, the log sources and the window. A provider whose live collector has
  not shipped yet (#2313 AWS, #2314 GCP, #2315 Microsoft) is listed as not available, and the panel
  says so instead of offering its sources. Accounts are added in Settings → Cloud accounts.
- **Progress** — each collection shows its pages and records per source while it runs, and the
  number of pages imported. The same job is in the Background jobs menu. Straight after you start or
  resume a collection, its job can wait for a free slot before it records anything. The panel keeps
  checking for up to two minutes, so the row appears without a reload.
- **Result** — *complete*, *partial* or *failed*. A partial collection lists every missing window
  with its reason, and every quarantined file with its SHA-256.
- **Resume** — shown for an interrupted, failed or partial collection. It opens the account's
  credential again and continues where the evidence stopped, never losing or duplicating pages or
  events.

The panel is in the Analyst, Lead, Deep-Dive and Hunt Prep views, and can be switched off in
Settings → section visibility. It is hidden on the public demo. See
[Collection jobs and evidence manifest](importing.md#collection-jobs-and-evidence-manifest) for what
is saved and how a resume repairs a collection.

---

## Collection Plan

Off by default — turn it on in **Settings → section visibility**. Once on, it is shown only for a case with an [incident type](cases.md#incident-types). Lists the evidence that type calls for, in collection order, and marks each one:

| Mark | Meaning |
|---|---|
| ✔ | Collected — the case holds evidence from a matching source |
| ○ | Outstanding; the next one is flagged **collect next** |
| ↗ | Collect outside DFIR Companion — the tool cannot import this (e.g. building access records) |
| — | Marked not applicable by an analyst |

Derived from the evidence already imported, with no AI. A step names *evidence*, not a tool, so "Windows event logs" is satisfied whether it arrived via Chainsaw, Hayabusa, or raw event logs — the row lists what would satisfy it while it is still outstanding.

**Have it** records evidence held outside the tool; **N/A** retires a step this environment can't satisfy (no EDR, no badge system); **Undo** returns a step to automatic. An override always beats the derived state and is remembered with the case.

Distinct from [Evidence Gaps](#evidence-gaps) above: that panel is AI-derived from what the case can't yet answer, this one is a deterministic checklist fixed by the incident type.

---

## KEV matches on timeline events

When a [CISA KEV catalog](settings.md#kev) is loaded and an event's matched Sigma rule names a CVE that is on KEV, the forensic-timeline row shows a small **KEV** badge (hidden with the other row badges in **Settings → General → Timeline row display**), and the event's details say "*CVE* on CISA KEV", plus "(ransomware: known)" when KEV records ransomware use. The wording matches report §4.5.1: the rule association may indicate an exploitation attempt; the match alone does not show which CVE was attempted or that it succeeded. Loading or clearing the catalog updates the timeline straight away. Only the rules that actually matched the event count: text in the record that merely looks like a Sigma rule line is ignored. Events imported before this check keep the older reading until you [re-grade the case with Sigma](settings.md#sigma-rules), which records the rules that matched.

This is a KEV match — a CVE the rule itself names. It is kept apart from the muted *KEV entry-point candidates to verify* note below, which is an unverified product-level guess and never a match.

## Possible Entry Points (KEV)

Shown when the case holds exploitation-shaped activity on a host whose product has entries in the [CISA KEV catalog](settings.md#kev) (load it in **Settings → KEV**). Exploitation-shaped means an event graded as exploiting a public-facing application (ATT&CK T1190 — e.g. a web-server worker spawning a shell) or as a webshell (T1505.003 — e.g. a script written into a web root).

The product is identified only from the server's own process or the written file, never from what the attacker typed:

| Product | Evidence |
|---|---|
| Microsoft Exchange Server | the IIS worker runs an Exchange app pool (`MSExchange…AppPool`), or a file is written under Exchange's OWA/ECP folders |
| Atlassian Confluence | the worker runs from the Confluence install folder |
| Progress MOVEit Transfer | a file is written under the MOVEit Transfer folder |
| Microsoft SharePoint Server | a webshell-shaped page is created in SharePoint's LAYOUTS folder (the IIS worker or a script host writing it, or a known ToolShell page name such as `spinstall0.aspx`) |

A bare web-server worker with no product behind it lists nothing. The app-pool check reads the parent command line Sysmon recorded, so Sysmon logs imported before this version must be imported again to count. A row needs a host. A write seen only in a KAPE USN journal gets one when the import declares it, or when the KAPE output folder names a machine the case already knows ([KAPE / EZ Tools CSVs](importing.md#kape-ez-tools-csvs)); otherwise it is still graded but does not appear here. Each row shows the host, the product, that product's KEV CVEs (known ransomware use first; a CVE CISA listed after the first evidence is marked, not hidden) and links to the triggering events. The same note appears in those events' details.

These are **unverified candidates**, not CVE matches: KEV gives no affected versions. **Add as task** puts the collection step — the product's build number and installed updates as of the incident — in the Playbook. The candidates never count as finding corroboration, never raise IOC risk, and are not sent to the AI. The report lists them in §4.5.1 under *Candidate entry-point CVEs to verify*.

---

## Deep Pass

A section (and toolbar button) between **Findings** and the **Forensic Timeline** for an analyst-triggered, batched AI pass that reads **every** graded event at or above a chosen severity floor — full coverage of a large, multi-host case a single synthesis prompt can't show.

A free pre-flight preview reports the events/rows/batches/tokens each severity floor would cost **on this case** before anything is spent. **Run** shows live batch progress with **Cancel**; **Re-synthesize**/**2nd opinion** are locked meanwhile, since a deep pass ends in its own synthesis call. The result card (**What did my last deep pass do?**) names the floor, events, batches and observations, flags **partial coverage** in red if any batch failed, survives a page reload, and says when a later synthesis has replaced its conclusions; refusals (over the batch ceiling, or a closed/archived case) render as guidance naming a floor that would fit.

If a pair in **Duplicate Hosts** waits for a decision, **Run** stops before the first batch and says how many pairs wait, so no AI call is paid for. A pair that arrives from an import while the pass runs still holds its final synthesis.

The preview also gives a verdict from what the **last synthesis** read. **Deep pass will not help** — synthesis already read every graded event, so a deep pass would read the same events or fewer; **Run** stays off unless you tick **Run anyway** (a legitimate re-read after changing the model). **Deep pass: benefit unknown** — the timeline changed since that synthesis; run synthesis again first. **Deep pass will help** — the size limit cut events from the synthesis prompt, and the panel names how many a deep pass at Low+ would recover. Gated on the **synthesis** provider, not vision — see [Advanced → Synthesis Grouping & Budget](advanced.md#synthesis-grouping--budget) and [Settings → AI](settings.md#ai) for the tunables (`DFIR_DEEP_PASS_MAX_BATCHES`, `DFIR_AI_OBSERVE_PROMPT_FILE`).

---

## Attacker Sessions

Re-threads the flat forensic timeline into per-host "chapters" — a contiguous run of activity on one host, ending on a long quiet gap (default 5 minutes) or a successful logon under a different account. Deterministic, no AI.

The panel lists the first 10 sessions. **Show N more sessions** at the end opens the rest.

Each session card shows the host, the account established by a logon inside it (when there is one), the dominant ATT&CK tactic across its events, its time span, its row/event count, and its severity range. Click a card to filter the Forensic Timeline below to exactly that session's events. Events whose source tool never reported a host are grouped by time alone under **"(host not recorded)"** — that bucket may span more than one real machine, so it is never rendered as a hostname.

Events sharing a concrete indicator (a hash, path, IP, or decoded-payload IOC) with the running session survive a longer gap before the session splits, so a burst of activity on the same lead doesn't get chopped into unrelated-looking pieces. Tune both thresholds via `DFIR_SESSION_GAP_S` (seconds, default 300) and `DFIR_SESSION_IOC_GRACE` (multiple of the gap, default 3; `1` disables the grace period).

**✨ Summarize session** runs one focused AI call over just that session's events — cheaper and more targeted than a full synthesis or deep-pass run when you only need the story for one chapter.

Has its own report section ("Attacker Sessions") — see [Reports & Exports](reports.md).

---

## Forensic Timeline

The core of the investigation. A table of all forensic events, sorted by timestamp (or severity — click the column header to sort).

The dashboard loads the first 10,000 events of a large case. The line under the title then shows the case total and how many are loaded, for example "70000 events, first 10000 loaded". With a filter on, the heading reads like "40 of the first 10000 loaded events, 9960 hidden by filters; case holds 70000". Filters and paging cover the loaded events only. Press **Load more events** at the end of the list to load the next batch.

The Lead and Executive views show only High and above in the timeline. A decision-cockpit link can switch to one of them. When that floor hides rows, the heading names it, for example "10 of 23 events, 13 hidden by filters (Lead view: High+)". Switch to the Analyst view to see every severity.

Each row shows a compact title line (timestamp, severity badge, description, source tool(s), asset, `NEW` badge if added in the last import); a **[details ▶]** toggle expands the full description, MITRE, related findings, decoded payloads, evidence link, and the raw tool message (shown only when it differs from the description) in one shared panel below the row. The evidence link opens the stored file; a source that is not stored as its own file, such as a member read straight out of an offline collection zip (`Collection-ws-01.zip:results/…`), shows as plain text instead.

The panel also shows **Command**, the stored command line of a process row, when the row's own text does not hold it. This matters most when an endpoint product's record and a Windows 4688 record became one row: the row keeps the product's generic text, and the command says what was done. A web row of Medium or higher with an attack label shows **Decoded request**: the request with its URL encoding removed, at most 600 characters, start and end. Base64 and encoded PowerShell are not decoded there.

**Evidence trail.** For a Windows logon or a Microsoft 365 / Azure event, the details panel also
shows where the event came from, so a second examiner can find the source record without asking
the author:

- the SHA-256 of the text the importer read, with a **[check custody]** button that lists every
  custody receipt with the same hash. The importer hashes the decoded text and a receipt hashes
  the original bytes, so a file with a byte-order mark or in UTF-16 does not match its receipt;
  the panel says so rather than calling it a mismatch;
- the record's place in that file (row or record number) and its record id, the Windows log record
  identity (`evtx:<channel>:<record id>`), and which tools read that same record;
- the importer, parser and mapping versions;
- for each key field (host, account, time, address, process): the value, the source field names it
  came from or the rule that derived it, its confidence and the record it rests on, plus the time as
  the record wrote it;
- for an aggregated cloud event: how many source records it stands for, a sample, and a
  **[show source records]** button that pages through all of them (500 at a time).

An event imported before these details were recorded says *No source locator recorded for this
import* (or *No source file hash recorded*) instead of showing a blank or a guess.

Row actions:

- **💡 Explain** button — AI explains this event, gives ATT&CK context, and suggests pivot queries
- **🚫 Mark False Positive** — excludes this event from analysis

### Filters

- **Severity** — Critical / High / Medium / Low / Info
- **Source** — show/hide by tool (e.g. hide all Chainsaw, show only Velociraptor)
- **Origins** — one level more specific than Source: show/hide by the exact artifact that produced the event (e.g. `DetectRaptor.Windows.Detection.MFT`)
- **Date range** — filter by time window (or use the **Scope** bar to set the investigation scope)
- **🔍 Screenshot text** — full-text search across OCR'd screenshots
- **Exclude** — chip-list control next to the toolbar search bar; hides timeline events / IOCs / findings / Scope & Clearance hosts matching any of several exclude terms
- **Corroboration lens** — show only events observed by 2+ or 3+ distinct tools (see below)
- **Hide out-of-scope** — on the line under the timeline title, shown once the case has a host marked out of scope in
  [Host Scope & Clearance](#host-scope-clearance). Turned on, it hides the events whose own host is marked
  out of scope; events that only mention that host stay. Nothing is deleted, and synthesis, reports,
  exports and the super-timeline still include those events. A host whose out-of-scope decision is
  stale, or that a finding links to, stays visible — the button's tooltip says how many such hosts need
  review. The heading count adds *N out-of-scope hidden*, and the choice is remembered per case (off by
  default). A jump to an event this toggle (or **Hide trusted**) hides does not land on a wrong page:
  it says which toggle hides the row and leaves the toggle as you set it.
- **Pagination** — 50 (default) / 100 / 250 / 500 / All rows per page; the Prev/Next bar sits above the event rows

!!! tip
    Drag a time range on the **Timeline Swimlane** (below) to instantly scope the timeline to that window.

!!! warning "The scope presets end at *now*"
    The Scope bar's `1h` / `24h` / `7d` / `30d` buttons mean exactly what they say: the last N hours
    of real time, ending at the current moment. They match the Velociraptor collection presets on the
    Hunt Workbench, so the app has one meaning of "24h" rather than two.

    Evidence is usually historical, so on a case collected more than a day ago **`24h` selects
    nothing and the panels empty out**. That is the honest answer for a case where nothing happened
    in the last 24 hours. To scope to when the evidence actually is, type the window into the
    **from** / **to** fields, or drag a range on the Timeline Swimlane.

!!! note "\"could not load the time window\""
    When a case opens and its saved scope cannot be read, the chip next to **Clear** says
    *could not load the time window — showing all events*. The timeline and findings are **not**
    filtered until the window loads. Press **Retry** on the chip. Do not press **Apply** while the
    two fields are blank: that replaces the saved window.

### Vim-Style Keyboard Navigation

Toggle in **Settings → General** (default on). On the Forensic Timeline:

| Key | Action |
|-----|--------|
| `j` / `k` | Move the focused-row highlight down / up |
| `f` | Star the focused row |
| `i` | Prefill the manual IOC form from the focused row |
| `p` | Pin the finding cited by the focused row |
| `n` | Open a comment on the focused row |
| `?` | Show the keyboard cheat sheet |

**Findings list.** Click anywhere in the Findings section (or on a finding) and the keys act on the
findings list instead. A click anywhere else gives them back to the timeline.

| Key | Action |
|-----|--------|
| `j` / `k` | Move to the next / previous finding |
| `u` | Jump to the next finding with no status (an assignee alone does not count as triaged) |
| `1` / `2` / `3` / `4` | Set the focused finding to New / In progress / In review / Resolved |
| `0` | Clear the focused finding's status |
| `a` | Open the assignee box for the focused finding |
| `Esc` | Clear the focused finding |

In the Findings section `f`, `i`, `p` and `n` do nothing, so a key never acts on a timeline row you
cannot see.

### Event-Density Heatmap

A bar strip above the event rows buckets the **full filtered dataset** (not just the current page) by
time, each bar colored by that bucket's worst severity. Click a bar to zoom the timeline to that
window — a faster way to spot and jump to a burst of activity than paging through hundreds of rows.
Collapses to a thin sparkline on mobile.

### Row Display

**Settings → General → Timeline row display** lets you choose which sub-elements appear on each row (action icons, tag pills, badges, host chip, MITRE, related findings, evidence links). Timestamp and message always show. Per-browser, applies immediately.

### Changed After First Recorded

A later import, AI pass or MCP agent can rewrite the text or severity of an event the case already holds. The new text and severity replace the old. The row then shows an amber **✎ changed after first recorded (N×)** note under its timestamp. Hover the note to see each change: when it happened, which import file or agent made it, the earlier text and the severity before and after.

- A finding written before the change may quote the earlier text. Use the note to check it.
- The row keeps up to 5 changes: the first one and the 4 most recent. The note says how many changes were not kept.
- The earlier text is cut at 280 characters.
- Re-importing the same file with the same content adds nothing.
- A severity that a build-time or lab-setup cap lowered is not counted as a change.
- A re-import or AI pass does not lower a severity that the content tagger raised. The event keeps the tagger's severity and stays in the forensic timeline. An MCP agent can still lower it, and the note records that change. Events the tagger raised before this release do not have this protection until the tagger runs on them again.
- A re-import that only removes a correlation note (for example `[initial access: …]`) is not counted. The correlation check adds the note again.
- When correlation merges two rows into one, the merged row keeps only its own change history.

---

## Host & Account Ranking

Ranks every host and account by **signal**, not volume: severity-weighted events + ATT&CK techniques + connective IOCs. Chatty-but-benign hosts sink; the entities actually carrying the attack rise to the top.

A one-click **suggested scope** button sets the investigation scope window to cover the top-ranked hosts' activity. The top hosts also feed the synthesis prompt so an automatic run over a noisy multi-host timeline anchors its narrative on the right hosts instead of the loudest one.

Click a ranked row to expand it inline and see the events and IOCs behind that score (capped at 50 each, with a "+N more" note beyond that). Click an event in the expansion to jump straight to it in the Forensic Timeline. Only one row expands at a time.

---

## Host Scope & Clearance

Per-host status derived from the evidence, with analyst-owned clearance on top. Before a host can be
cleared, an eligibility checklist names the evidence class that is still missing, so "cleared" means
"cleared against stated evidence" rather than "nobody looked".

Decisions are append-only and attributed. If new evidence lands on a host that was already cleared,
the panel **flags the host as stale rather than reverting the decision** — the analyst's call stays
on the record and the disagreement becomes visible.

If the answer to a decision is lost (the connection drops while it saves), the panel reloads the
board. Pressing the same action on that host again is treated as a retry: the decision is recorded
once, even if the first press had already landed.

The panel also ranks hosts that are **named in the evidence but never collected**, which is the list
that usually decides where collection goes next. Reports carry an evidence-bounded scoping statement
built from the same data.

The toolbar search and exclude terms narrow the gap list and the host table by host name (a gap also
matches on the collected host that named it), and the table says how many hosts it shows; the status
counts at the top stay case-wide.

When you mark a host out of scope and the timeline's **Hide out-of-scope** toggle is off, the panel
offers to turn it on. It hides every host marked out of scope (not stale), not only this one, and
nothing is deleted; turn it off on the line under the timeline title.

### Containment

Below the host table, a **Containment** block records what has been done about each compromised host
and account. The Companion never isolates a host or resets an account itself — every state is your
record of an action taken in your EDR, directory or identity provider.

- **Host states:** not contained, network isolated, persistence removed, reimaged, verified clean.
- **Account states:** at risk, disabled, password reset, sessions/tokens revoked, MFA reset, verified clean.

Pick the subject (host or account), type or pick its name — the list suggests hosts and accounts that
have High or Critical activity but no state yet — choose the state, and optionally attach a **proof**:
an event id, a Velociraptor flow id, an audit-log row or a note. "Verified clean" needs a note or a
proof. Every change is append-only, carries your name and the time, and is written to the Activity
Log. Re-synthesis and new imports never change a recorded state, an import undo never rewinds it, and
the record travels with a `.dfircase` export.

**Recurrence.** When a host or account is marked verified clean and the forensic timeline later holds
High or Critical activity on it dated after that mark, a recurrence flag appears next to the state. The
flag is a fact, not a verdict, and it never changes your state. For accounts, a row that names the user
but records the domain on one side only is listed as a *possible* match and does not raise the flag —
enter accounts as `DOMAIN\user` for the most reliable check. Rows marked false positive are ignored.

Counts always read "of N tracked" — hosts and accounts with no state are shown separately as "not
tracked", never folded into the total. The same counts appear in the **Now** cockpit, the **Handoff
Brief** (with the latest state per subject) and the reports' *Scope and clearance* section (with a
table per host and account). A redacted export carries the counts only.

---

## Attack Phases

Groups the forensic timeline into temporal **bursts** — clusters of activity separated by periods of silence. Each burst is labeled with the dominant MITRE tactic (Initial Access, Execution, Persistence, etc.).

The panel lists the first 10 phases. **Show N more phases** at the end opens the rest.

This shows the *when* axis: not just what happened, but which phase of the attack was most active at what time.

No AI — derived deterministically from the timeline data.

---

## Timeline Swimlane

A visual chart with:

- **Y-axis:** compromised assets (hosts)
- **X-axis:** time
- **Color:** event severity

In the tactic view, each lane is one ATT&CK tactic in kill-chain order, with Reconnaissance first and Uncategorized last.

Useful for spotting lateral movement (events jumping between assets) and attack timing. Drag a time range to scope the timeline to that window. The **⤓ PNG** button downloads the swimlane as a PNG image, for reports.

On a case with no forensic-timeline events (or a scope with none in it), the panel says "No forensic-timeline events to chart yet." in place of an empty chart.

---

## Timeline Anomalies

Detects assets whose event rate spikes in a time bucket, using two baselines (shown in the **Type** column):

- **peer** — the asset is far busier than *other* assets in the same bucket (count ≥ spike-factor × the per-bucket median across assets).
- **self** — the asset is bursting above *its own* typical rate (count ≥ self-factor × the median of that asset's own per-bucket counts). Catches a normally-quiet host (a DC, a file server) that suddenly bursts, even when its absolute volume is low — the peer method can miss those, and importing unrelated telemetry can't mask them.

A burst flagged by both is shown once as `peer + self`. Useful for spotting data exfiltration, log flooding, or initial-access beachheads. No AI — purely statistical.

Configure thresholds via `DFIR_ANOMALY_BUCKET_MINUTES` (default 15), `DFIR_ANOMALY_SPIKE_FACTOR` (peer, default 5), `DFIR_ANOMALY_SELF_FACTOR` (self, defaults to the peer factor), `DFIR_ANOMALY_MIN_EVENTS`.

---

## Beacon Candidates

Outbound network connections that are *too regular to be human* — suggesting automated beaconing (C2 keepalives, malware checking in). Ranked by periodicity. A hunting lead, not a verdict.

Each row is one channel: a host calling one destination address and port. When the network rows record which process made the connection, each process gets its own row. A full path and a bare name for the same program count as one. Rows that record no process are grouped on their own and show **not recorded**. A channel split across several processes can fall below the minimum event count and drop out of the list.

**Process** names the program. **Hosts** counts how many hosts contact that destination, on any port.

A row is **High** when:

- the destination is a case IOC that threat intel marked malicious or suspicious (**bad reputation**), or
- the destination is a public address that only 1 or 2 hosts contact (**public, rare**), and every network row to that address names its source host.

A public destination that more hosts contact (**public, common**) is **Medium**, as is any internal destination. A public destination that at least one row reaches with no recorded source host is also **Medium** (**public, source not recorded**), unless threat intel marked it malicious or suspicious. High rows are listed first. The report (section 4.9) and the AI synthesis show the same process, host count and reason.

The host count only sees network rows in the forensic timeline. Most rows graded Info never get there, so a destination that many hosts contact can still look rare. It also counts host names as recorded: one machine that appears under its short name and its full name counts twice. Rows with no host name and no source address all count as one host, **(unknown)**, which can be many machines. This is why such a destination is never graded rare. Those rows also form one channel, so the interval shown can be shorter than each machine's own interval.

---

## MITRE ATT&CK

Shows the case's ATT&CK techniques from findings and forensic-timeline events. A **Matrix / List** switch picks the view. Your choice is remembered in this browser.

**Matrix** (default) is a Navigator-style grid of ATT&CK Enterprise v19.1. It has one column per tactic, in MITRE order. It works offline. No data leaves the tool.

- A technique the case hit takes the color of its worst severity. It also shows a count of its findings and events, and a severity letter. Techniques the case did not hit are gray.
- A technique in several tactics shows in each of those columns.
- Sub-techniques nest under their parent. A parent opens by itself when one of its sub-techniques is a hit, and shows the worst severity of the whole group.
- **Platform** (Windows, Linux, macOS, Cloud, All) hides gray cells for other platforms. A case hit always shows, whatever the platform.
- **Hits only** hides every gray cell and every tactic column without a hit.
- A case technique that ATT&CK v19.1 does not know (a typo, or a newer ATT&CK version) shows in the **Unmapped** column. No hit is hidden.
- Click a cell to see the technique, its MITRE link, its findings and its events. Each finding and event links to its place in the dashboard.

The matrix shows exactly the techniques the List view and the ATT&CK Navigator export show. A finding you mark as a false positive drops its techniques at once.

**List** shows one row per technique, with its supporting findings.

The interactive HTML report contains the same matrix. To open the case in the MITRE Navigator website instead, use **Export → ATT&CK Navigator layer (JSON)**.

---

## Compromised Assets & IoC Graph

A graph showing:

- **Known compromised assets** (hosts, accounts)
- **IoCs that touched each asset**

Assets are derived from events' `asset` field plus account mentions (DOMAIN\user, UPN). Click an asset to see all events and IOCs linked to it.

You can manually add assets or links using the **+** button.

Shares the same interactive Cytoscape view as the [Login Graph](#login-graph) and [Evidence Chain](#evidence-chain) below (5 layouts, live filter, fullscreen, PNG export), replacing the older bespoke asset layouts.

---

## Login Graph

A Timesketch-style directed graph of **who logged on where** — accounts point to the hosts they authenticated to, built from Windows logon events (4624 success / 4625 failure) in the super-timeline. Because plain low-severity 4624 events never reach the forensic timeline, this is often the only place lateral movement is visible. Edges are aggregated per (account, host, logon type, outcome) with a count, first/last-seen, and a risk flag; click an edge to fetch the underlying events.

Fully deterministic — it re-parses the logon descriptions the importers already rendered, so no AI and no re-import are needed.

- **⟳ Refresh** — rebuilds the graph from the whole super-timeline. It re-parses each row's rendered logon description with an injection guard: a logon marker appearing after the first ` - ` separator is rejected, so attacker-controlled command-line text can't plant a fake account→host edge.
- **Hide machine / system-session accounts** — hides nodes the server tagged as noise (machine `name$` accounts, `DWM-*`/`UMFD-*` session accounts, `ANONYMOUS LOGON`). SYSTEM / LOCAL SERVICE / NETWORK SERVICE are deliberately **not** treated as noise.
- **Show failed logons (4625)** — reveals failed-logon edges (drawn dashed).

Edges turn orange for **medium risk** when a backing logon looks risky — external-source RDP, cleartext authentication, or `runas /netonly`.

---

## Unusual Sign-ins

A list of **leads** about people who signed in from somewhere new. It is worked out from the imported
sign-in logs when you open the panel. It gives no severity, adds no timeline event and no finding, the
AI does not read it, and no address is sent to a lookup service.

**What is listed**

- **A new country or network** for a person: a successful sign-in from a country or network that the
  person did not use earlier in the case. Nothing is called new until the person has at least 5 earlier
  successful sign-ins of that kind (with a country, or from a public address), the first of them at
  least 24 hours before. A network is a public IPv4 /24 or IPv6 /64. It is not new when its AS number
  was seen before. Without an AS number a new address block is listed, and the lead says so.
- **Travel**: two successful interactive sign-ins more than 500 km apart that need more than 900 km/h.
  A sign-in without coordinates between them does not break the pair.
  Sign-ins from the same address or network are never paired. Repeats between the same two places are
  one lead with a count.

Each person has a table with one row for each lead: why it is listed, the earlier sign-in, this sign-in
and the time between them. A sign-in shows its time, place, address, network, named location,
application and source. A place comes from the log unless the row says "from a GeoIP lookup". The
person's earlier history stands beside the name, or on each row when it differs. A background (non-interactive) sign-in counts for a
new country or network, but never for travel. A failed sign-in is not counted at all.

**Copies of one sign-in.** When two imports state the same sign-in differently, the row shows both
together, from the imports that are not undone.

**What was checked.** The panel counts the people each check could run for, and the sign-ins with no
country or coordinates. It says "No unusual sign-ins" only when nothing was left unchecked. While an
import or Undo is writing, it says the case is changing and tries again.

**Trusted named locations.** A sign-in from a trusted named location in force at that time gives no
country or network lead. A travel lead is hidden only when both sign-ins are trusted. The panel counts
what it hid. Country-type named locations from Entra are not read.

**What each source can show**

| Source | Country | AS number | Travel |
|---|---|---|---|
| Entra sign-in logs (Graph, portal JSON, Azure diagnostic) | yes, when the record has it | when the record has it | when the record has coordinates |
| Defender hunting sign-in tables | yes | no | when the row has coordinates |
| Okta `user.session.start` | yes | yes | yes |
| Google Workspace `login_success` | yes | yes | no |
| Microsoft 365 audit log `UserLoggedIn` | no | no | no |
| AWS CloudTrail `ConsoleLogin` | no | no | no |

Where the log states no place, a GeoIP result you already ran on that address is used. Without one, the
Microsoft 365 audit log and AWS show new address blocks only. Generic SIEM or Elastic exports,
Velociraptor and endpoint logons and ECAR records are not read.

**Add to timeline** adds one manual event with severity Low, with the person as the asset, so it can
reach the AI and the report. A lead already in the timeline is not added twice; delete that event to
take it back, and the button adds it again.

Cases imported before this panel existed have no record: import the sign-in logs again. That adds no
duplicate events. At most 500 leads are shown, newest first, and at most 2,000,000 sign-ins are read.

**False alarms** are normal: VPNs, mobile networks, cloud proxies and wrong address locations. These
are leads, not findings.

---

## Evidence Chain

A causal graph showing:

- **Process trees** (parent → child process spawns)
- **File lineage** (file written then executed)
- **Lateral movement** — arrows for who connected to whom (a network logon or remote-service install on the target that names its source host, or a network logon confirmed by an explicit-credential logon on the source), and dotted lines without arrows for hosts that share a binary or account
- **Network flows** (host → IP connections)

Below the graph, **Lateral movement paths** chains those arrows by time. A path needs direction evidence the target recorded: a successful network logon (4624, logon type 3), or a remote-execution service (PSEXESVC and similar) installed right after one, whose workstation name or source IP maps to a host in the case. A source IP counts only when a logon record in the case pairs it with a workstation name. When the target's network logon names no source at all (workstation name `-` and no client IP — a logon that records any IP, or a loopback one, is never confirmed this way), an explicit-credential logon (4648) on another host can confirm it: the 4648 must name that target as its target server, for the same account, within 10 minutes, and only one host's 4648s may fit. That path is shown as medium confidence. A 4648 alone is only an attempt and never draws a path, and it never replaces a source the target's record names. Cases imported before this change need their Windows event logs imported again for 4648s to name their target server. When the source cannot be told, no path is drawn. One host reaching several targets shows as one path per target. **Hosts that share a binary or account** lists the same attacker-introduced file or account seen on several hosts: a lead, not a proven move.

This is the "how did we get here" graph — tracing the attack path through actual artifact relationships, not just the AI narrative. No AI — derived from structured event fields.

Shares the same interactive Cytoscape view as the [Login Graph](#login-graph) and [Assets & IoC Graph](#compromised-assets--ioc-graph) above (5 layouts, live filter, fullscreen, PNG export), replacing the old static SVG rendering; its typed, colored, directional edges are preserved on top.

Filters: severity floor, and the **LOLBIN chains** toggle.

**LOLBIN chains** (Options, Show group; off by default) narrows the graph to the living-off-the-land chains. A process qualifies when it is a known LOLBIN (powershell, cmd, certutil, mshta, rundll32 and the rest of the list) **and** either its parent is an unusual launcher (Word, Excel, PowerPoint, Outlook, OneNote, Access, Chrome, Edge, Firefox, Internet Explorer, `wmiprvse`, `wscript`, `cscript`) **or** its worst event is graded Medium or higher. Qualifying processes get an outline; the edge from an unusual launcher into a LOLBIN is drawn thicker. Each one is shown with its parents up to the root and its direct children. The toggle applies after the layer toggles and before the severity floor and the text filter. If no process qualifies, the panel says "No LOLBIN chains in this case". Info-graded events never reach the forensic timeline, so an Info-graded spawn cannot appear in this graph, with or without the toggle.

---

## IOCs (Indicators of Compromise)

Type and value sit in real grid columns, with inline icon buttons for the shared
comment/tag/pin/false-positive/hunt/explain/chain-provenance controls (same pattern as Findings,
above). Every indicator extracted from all evidence:

- IP addresses
- Domains
- URLs
- File hashes (MD5, SHA-1, SHA-256)
- File paths
- Process names

**Filters:** by type (ip/domain/url/hash/file/process/other), by flagged-only, text search, corroboration lens (see below), a **risk score** filter lens (see below), plus three composable noise-reduction toggles (default on, per-browser): **Hide FP/no-intel** (drops IOCs marked false-positive or with no enrichment result), **Hide OS system paths** (drops `file` IOCs under well-known system-binary directories), and **Signal only** (narrows to flagged, corroborated, or enriched IOCs; corroborated means seen by 2+ tools independently, so one log record read by two parsers counts as one tool).

**Composite risk score** — every indicator gets one `critical` / `high` / `medium` / `low` / `benign` tier from a transparent weighted rubric (verdict, corroborating source count — two parsers reading the same log record count as one tool, and do not make the value a cross-tool synthesis anchor — CISA-KEV, an own-infrastructure guard, NSRL/whitelist status), shown as a colour-keyed badge, a risk filter lens, and a Risk column in the CSV/markdown reports.

**Intel origins, not providers** — the verdict factor counts the *origins* the intel records name, not the providers that answered. VirusTotal and AbuseIPDB sum other parties' answers and count as one origin each; Hunting.ch's four abuse.ch back-ends are one; MISP, OpenCTI and YETI *relay* records other parties created, so a MISP event created by abuse.ch beside a ThreatFox hit reads as "2 hits, 1 origin", not two. A relayed record that names no creator reads "lineage not recorded" and counts as no origin — it never becomes a second confirmation (re-check with force to record the creator). Two named origins read "independence not established": only a Medium+ event in this case carrying the value earns "corroborated". The badge on a relayed hit says "created by …" or "origin not recorded".

**Indicator vs. observation** — a value that earned a signal (a Medium+ risk tier, or a reputation verdict) is a threat *indicator*; a bare file path or hash scraped from evidence with no signal is an *observation*. Both stay in the list, but the IOC count badge breaks out observations separately (e.g. "1,204 IOCs · 3 flagged · 980 observations") so the panel header doesn't read as 1,204 things worth chasing when most are untriaged file-system noise.

**Pagination** — the IOC list pages client-side like the timelines (default 100 per page, selectable 50/100/250/500/All) with Prev/Next controls and a "page X of Y" badge, so cases with thousands of IOCs stay responsive. Filters and imports reset to the first page; select-all is page-scoped while selections persist across pages.

**Analyst label** — each IOC row has a small **label…** selector: *attacker*, *ours* (the victim
organisation's own asset), *responder* or *unknown*. The label shows as a chip beside the value
(attacker in red), is a **Label** column in the Markdown, HTML and CSV reports, and is recorded in
the case activity log with who changed it and from what. A labelled IOC is always listed in the
report's IOC table. The **IOC block list** never contains a value labelled *ours* or *responder*;
its summary counts them as "labelled ours or responder by the analyst". The report IOC table also has a **Context**
column with the note an importer recorded beside the value (for example, which CloudTrail call used
an access key).

**Attacker addresses raise their events** — label an IP address *attacker* and every **Low** or
**Medium** forensic event from or to it becomes **High**. The event's text ends with a note that names
the address and the event's own grade, for example *[attacker address: raised from Low: source address
203.0.113.7 …]*. Remove the label, or change it, and each event returns to its own grade. A raised event shows
an **attacker address** badge in the Forensic Timeline; hover over it to see the reason and the earlier grade.

- When a label would change more than 200 events, the dashboard first asks, with the number of events.
  **Cancel** changes nothing. Removing the label asks the same way. Change the limit with
  `DFIR_ATTACKER_RAISE_CONFIRM` in Settings (`0` = always ask). If the events cannot be counted, the
  dashboard asks without a number.
- After the change a message says how many events were raised or returned, how many refused inbound
  connections were left alone, and, when the case minimum is above Low, how many events of the address
  are only in the super-timeline. That last number comes from at most 2,000 rows and three seconds of search, and
  shows **+** when there may be more.

- The address must be one the event stores: its source, its destination, or the address an Okta,
  Defender hunting, Kubernetes audit, osquery or email event records, or the caller of an SSH or PAM sign-in
  line from syslog, journald, the Azure `Syslog` table or a firewall log. An event that stands for several
  records is raised when any of them came from the address. An address that appears only in the description never counts.
  A sender's originating address from an email header can be forged, and the note says so.
- A connection the attacker address tried to open and a firewall refused is not raised. A failed
  sign-in is, and so is a refused connection *to* the address.
- Events you added by hand, coverage notes, and events capped because they date from the build of the
  host or the lab keep their grade.
- Later imports are graded with the labels that exist: label first or import first, the result is the
  same. An event below the case's minimum severity is only in the super-timeline, and the label does not
  bring it back. If a lowered event falls below that minimum, it moves to the super-timeline.
- The super-timeline always shows each event's own grade.
- The change marks the case's conclusions as out of date. It does not start a synthesis: run one when
  you have finished labelling.
- If the grades cannot be updated, the label is still saved and the dashboard reports the error. To
  retry, choose another label and then the first one again; the next import also finishes the work.
- Okta, Defender hunting, Kubernetes audit, osquery and email events, and syslog and journald sign-in lines,
  imported by an older version do not store the address in a
  form the label can read. Import those files again to have them raised.

**Trusted sources (ours / responder)** — labelling an IP, an AWS access key id (`AKIA…`/`ASIA…`)
or an AWS principal ARN *ours* or *responder* marks it as a trusted source. Use the row's **label…**
selector, or **🛡 Mark source** on the line under the panel's title for a value that is not an IOC, such as
the account root (`arn:aws:iam::<account>:root`) or a role (`arn:aws:iam::<account>:role/<name>`).
The source's **routine** AWS rows in the forensic timeline then carry a **trusted-activity** label:
a fixed list of metadata reads (account, IAM, bucket, logging, key and inventory settings, such as a
bucket's versioning or a trail's status; any other read is never labelled), successful console sign-ins, a trail or logging turned on, a log group or
dashboard created, and credential-history rows whose every use came from a marked address. Grades
never change and no row is removed. A marked source's high-impact actions are **never** labelled:
anything Critical, any IAM policy, key, role or trust change, a bucket policy, event selectors, a
trail reconfigured, stopped or deleted, remote execution, reads that return content (objects, code,
log events, query results, secrets, tokens), and failed calls. If labelling the source cannot be
written to the custody log, the label is still saved but the dashboard reports the error; save the
same label again to write the custody entry. A value
also labelled *attacker* (for example the key behind a shared company IP) cancels the mark for
those rows. Each mark is written to the custody log with the number of rows labelled. The forensic
timeline header then shows **Hide trusted (N)** to hide those rows, and the count beside the title
says how many shown rows are trusted. Synthesis sees each trusted row marked *analyst-marked trusted
source — not proven benign*; marking, clearing or relabelling a source does not start a
synthesis; the next one reads the new marks. Only AWS
rows are matched in this version.

**IOC exclude list** — the line under the panel's title has a control to permanently remove matching indicators
from this case: exact-value, suffix, or regex rules, scopable to a specific IOC type (e.g. only
domains). Matching IOCs are purged immediately and never re-imported or re-enriched afterward — unlike
the corroboration lens or noise-reduction toggles above, this doesn't just hide items, it deletes them
from the case. A finding that cited a removed indicator does not keep a broken link to it: the link is
dropped, and the finding keeps a note naming the removed indicator. The Markdown report shows that
note as "Indicators removed by the IOC exclude list".

Each IOC shows:

- **Verdict badge** — reputation from enrichment providers (malicious / suspicious / clean / unknown)
- **Source badge** — how many tools corroborated this indicator (e.g. ⊕ 3 sources)
- **🔗 Provenance chain** — opens a panel showing the full timestamped chain for this indicator:
  extraction event(s), enrichment lookups, and the findings that cite it, with a JSON export. For the
  Security Onion, combined-log, network, and Velociraptor importers, each IOC is tagged with the exact
  source-event row that produced it, so the chain shows **"linked"** (authoritative, traced to a real
  event) rather than **"approximate"** (inferred). AI-synthesis output cannot forge a "linked" tag.
  A linked event can still stand for many records: the timeline collapses repeats of the same shape
  into one row and shows the first one's text, and long records are cut short before storage. Each
  extraction row therefore says **"1 of N merged records"** when it is a group, and warns
  **"value not in this event's stored text"** when the indicator appears nowhere in the record as
  stored — open the source artifact for the exact row. Network addresses are exempt from the
  collapse, so two connections to different destinations stay two events.
- **🚫 Mark False Positive** — known-good, excludes from analysis
- **client-reported chip** — the value came from a header the sender controls (today: the
  `X-Originating-IP` of an imported email), not from a sensor. It is a claim about who sent the
  message, not an observed connection, and a forged header must never block a real address. The
  IOC stays in the list, is enriched, and is printed in the report with a `(client-reported)`
  suffix, but it never enters an IOC block-list, and a MISP push sends it without the IDS flag.
  A later ordinary sighting of the same value (a Zeek connection, for example) clears the chip.
- Click to run enrichment on demand

**Inline quick-actions** — any detected value (IP/hash/domain/SID/URL/path) inside an event row or an
IOC value is itself clickable, opening a tray to copy it, mark it benign, mark it confirmed-malicious,
or suggest a hunt — without leaving the timeline to find the IOC's own row. The benign and
confirmed-malicious outcomes are recorded to the investigation log, under your investigator name.
Copy and hunt change nothing in the case, so they are not logged.

---

## Related Cases

The other investigations on this server that share an indicator with this case, strongest overlap
first. One campaign is often split across several cases — the same C2 domain in last month's
phishing case and in today's ransomware case — and every other panel stops at the case boundary.
Each row names the case, links straight to it, and lists what the two have in common. Fully
deterministic; no AI, no network.

**The whole feature is off by default, server-side.** Set `DFIR_CROSS_CASE=on` in the environment
and restart; until then both routes answer 404 and say so. It is an environment setting rather than
a Settings checkbox on purpose — it decides whether one case may name another, so it stays out of
the dashboard's reach, like every other setting that governs what an account can see.

Across one estate a shared indicator is usually ordinary, so the feature earns its place only where
you actually go looking for a cross-case link. Leaving it off also costs nothing to run: each
answered request holds a trimmed copy of every readable case's indicators in memory for as long as
the server is up, and off means that index is never built.

**The panel is off by default too**, separately, and stays so even once the routes are enabled —
turn it on in Settings → Dashboard sections.

Once on, it stays hidden until this case actually overlaps with another one you may read. It
refreshes when you connect to a case, and again whenever an import settles — so a newly imported
domain that another case already holds surfaces the link straight away.

**Read a row as a lead, not a conclusion.** Two cases in one estate share a DNS resolver and a
domain controller; that is not a shared adversary. The ranking says so numerically: an indicator
carrying a threat-intel verdict counts for more than one without, a file hash counts for more than
a domain or an address, and a private address inside the estate counts for a quarter of an
external one.
Chips marked ⚠ carry a malicious or suspicious verdict; dimmed chips are internal addresses.

Only IPs, domains, URLs and hashes are compared. Process names, file paths and SIDs are deliberately
left out — `powershell.exe` and `S-1-5-18` appear in nearly every Windows investigation, so
including them would link every case to every other one and bury the single domain that matters.

**What you can see is what your account can already read.** In team mode the panel reports only
cases you hold a role on — a reader on case A learns nothing about case B. A password-protected case
contributes nothing until you have unlocked it in the same browser session, whichever case you are
looking at.

Two routes back it, scoped the same way (both 404 while `DFIR_CROSS_CASE` is unset):

- `GET /cases/<id>/related` — the panel's own data.
- `GET /global/iocs?q=<value>` — search one indicator across every case you may read. Optional
  `type=ip,domain,url,hash`, `minCases=<n>` (only values held by at least N cases), `limit=<n>`.

---

## Corroboration Filter (Lens)

**Forensic Timeline**, **IOCs**, and **Findings** each have an independent corroboration lens on the line under their title: show only items observed by **2+** or **3+** distinct tools, cutting single-source noise (internet scanners, benign per-tool telemetry) so the multi-source attack path stands out. On the IOC panel the count is of tools that saw the value independently: one log record read by two parsers counts as one tool, while the source badge still names both.

It's a **lens, not a gate** — nothing is dropped from state. Single-source evidence (a Sysmon-only process, a syslog-only logon) still shows at the default "any" setting. Each section's choice is remembered independently.

**Findings has two more lenses of its own** — Hide auto-flagged and Hide coverage-gap, next to the Min confidence box (see Findings, above) — that filter by *origin* (AI-concluded vs. deterministic backfill) rather than by corroboration count. Same contract as this one: hidden, not deleted, per-case and remembered, and folded into the same **N of M** header count.

On the timeline, the lens composes with the **Source** filter: it counts only distinct sources still checked, and while active the Source menu lists only the tools present on corroborated events.

**Source trust** — every event source also carries a trust weight (CrowdStrike/Defender detections > Sigma-engine hits > raw Velociraptor artifacts > generic logs), used to pick the canonical wording when correlating duplicate detections and to cap confidence on findings supported only by low-trust sources. Override a source's trust for the case in Settings, or in the dedicated **Source Trust** panel below.

---

## Source Trust

Lists every known evidence source (tool) with its built-in default trust weight (0–1) and a per-case override you can type — for example, lowering a hunt that was noisy on this engagement. **Save trust overrides** persists the per-case map; changes take effect on the next synthesis.

Default tiers: EDR (CrowdStrike / Defender) = 1.0; Sigma engines (Hayabusa / Chainsaw / THOR) = 0.95; DFIR collectors (Velociraptor / Sysmon) = 0.85; SIEM / network sensors ≈ 0.8; intel / screenshots ≈ 0.75; generic log / CSV = 0.6; unknown = 0.7. An event's trust is the **maximum** across its sources, so one high-trust corroborator lifts the whole event. Trust picks the canonical wording when duplicates are merged, and only ever **caps confidence downward** on findings supported solely by low-trust sources — it never boosts.

---

## Recommended Mitigations & Defensive Countermeasures

Two-part panel, fully AI-free and offline:

**ATT&CK Mitigations (M-codes):** Concrete MITRE-recommended mitigations for the case's techniques, ranked by how many techniques each mitigation addresses. Start with the highest-leverage mitigation.

**D3FEND Defensive Countermeasures:** MITRE D3FEND countermeasures grouped into two bands:

- *Harden now* — Prevent, Detect, Contain actions
- *This incident & context* — Evict, Restore, Model, Deceive actions

**✨ Generate remediation plan** button — one AI call produces an incident-specific, prioritized plan (Contain / Eradicate / Harden / Recover / Verify) grounded in the actual findings, ATT&CK mitigations, and D3FEND countermeasures. References real hosts, CVEs, and IOCs from your case.

---

## Adversary Hints

Compares the case's ATT&CK techniques against the MITRE ATT&CK Groups database to find groups with the highest technique overlap. Shows:

- Group name, aliases, and description
- How many techniques overlap (and which ones)
- **Likely next techniques** — techniques that matched groups use that haven't appeared in this case yet, ranked by how distinctive they are to those groups
- **hunt this** on a technique asks the AI for a hunt and jumps to the fleet-hunt panel, whatever the outcome: the hunt, or the reason there is none (for example "AI is off for this case") on the panel's message line
- **Gap leads from your attribution assertions** — for each attribution assertion you recorded
  (`POST /cases/:id/attribution-assertions`) whose label *is* a known ATT&CK group name or alias
  (exact match, never a substring), the techniques that group is documented to use that this case's
  graded evidence has not shown, in kill-chain order with the same **hunt this** button. "Shown"
  is base-or-better: a sub-technique in the case covers the group's base, a base covers the
  group's sub-techniques, but a sibling sub-technique is another technique. Not observed ≠ did not
  happen — these are hunt leads from your own claim, never evidence of absence, never attribution;
  nothing is written to the assertion and no AI path reads the list. Absent when no assertion
  matches a group.

!!! warning "This is a hypothesis, not attribution"
    Use it to guide hunting — if a matched group tends to pivot via RDP, that's worth looking for. Never use this as attribution evidence.

Offline, no AI, no network calls at runtime.

---

## Playbook Match

Adversary Hints (above) answers "which techniques does this case share with a known group". This answers the harder question: did they happen **in the order** a published playbook describes.

Compares the case's chronological ATT&CK technique sequence against a bundled catalog of ransomware/intrusion chains distilled from MITRE ATT&CK and CISA #StopRansomware advisories — Conti, LockBit, BlackCat (ALPHV), Akira, Scattered Spider, Black Basta, BlackSuit (Royal), and Play — plus The DFIR Report's *Egg-Cellent Resume* intrusion (more_eggs → Cobalt Strike → Pyramid) and *Nitrogen* (fake IP scanner → Sliver/Cobalt Strike → BlackCat). Matching is a **fuzzy subsequence** match: a playbook step counts as satisfied if its technique appears anywhere later in the case's timeline, allowing unrelated activity in between — a real attacker's timeline is noisy and incomplete. Deterministic, offline, no AI.

Each playbook is matched both **case-wide** and against **each known host's own slice** of the timeline, keeping whichever scope scores higher — ransomware chains are typically cross-host (lateral movement, then fleet-wide encryption), so per-host-only matching would miss the chains the feature exists to find. Events with no recorded host are excluded from per-host scoring (they could span several machines) but still count case-wide.

Each step in a matched playbook shows one of:

- ✅ **matched** — observed in order; jumps to the evidencing timeline event. A step matched only at the *base* technique (a different sub-technique of the same base) is marked accordingly and scores partial credit.
- 🟡 **out of order** — the technique appears in the case, just not at a point that keeps the chain together; check host clock skew and collection lag before reading anything into it.
- ❌ **not observed** — never evidenced, either because it didn't happen or because the evidence wasn't collected. Missing steps become [Evidence Gaps](#evidence-gaps) items with a collection directive.

Tune the result list with `DFIR_PLAYBOOK_TOP_N` (how many ranked matches to return, default 3) and `DFIR_PLAYBOOK_MIN_SCORE` (minimum score to be shown at all, default 40); both can also be overridden per request.

!!! warning "Matches the playbook, not the actor"
    A high score says the case's technique sequence resembles a published chain — never that the named group did it. The caveat renders with every match, not as a tooltip.

---

## Compliance Impact

Maps the case's **confirmed findings** — by ATT&CK technique — to control failures and regulatory obligations across NIST 800-53 Rev. 5, PCI-DSS v4.0, HIPAA, GDPR, SEC, and ISO 27001:2022. Read-only, derived on demand, no AI and no network calls.

Genuine breach-notification clocks get a live countdown once you set a discovery date (the clock starts on that legal determination, not on a forensic timestamp — nothing computes until you set it): GDPR Art. 33 (72 hours), HIPAA §164.404 (60 days), Reg S-P (30 days), and Form 8-K Item 1.05 (4 **business** days — weekends are skipped; public holidays are not modelled, since they are jurisdiction/SEC-calendar-specific). Control-cadence rows (back up, train, review) never render a countdown — only rows with a real notification obligation do.

Filter the mapping to one or more frameworks per case. Each response — dashboard panel and report section alike — carries the framework editions in use and a disclaimer that this is not legal advice.

Has its own report section ("Compliance Impact") — see [Reports & Exports](reports.md).

---

## Key Investigative Questions

Open questions the AI thinks you should be pursuing based on the current evidence — gaps, unknowns, and unexplained events.

A question with a **System check** badge was made by DFIR Companion, not by you and not by the AI. It is a
coverage gap, not a finding. See [Hidden lines in a grouped burst](advanced.md#hidden-lines-in-a-grouped-burst).

---

## Recommended Next Steps

Prioritised list of concrete investigation actions: what files to check, what hunts to run, what questions to answer. Synthesis-generated.

Each step names the exact host, account and log. Steps include the scoping work a senior responder does next, for example a payment review after a mailbox takeover, a search of other recipients' mailboxes after a phishing delivery, or logon events on the source host after lateral movement.

---

## Ask the Case (retired)

The **Ask the LLM** panel is gone. Ask Watson instead: type the question in the Watson chat. Watson
reads the same case context Ask read, answers with a status, a pointer to what to collect next and the
events it cites, and offers **Add to open questions**. See [Watson Case Chat](watson.md).

---

## Query Translator

Type a plain-English description of what you want to hunt for. Select the output query language:

| Language | Notes |
|----------|-------|
| **VQL** | Velociraptor — can be deployed as a fleet hunt in one click |
| **KQL** | Kibana/Elastic |
| **ES\|QL** | Elasticsearch |
| **SPL** | Splunk |
| **Sigma** | Cross-SIEM |
| **YARA** | File/memory |
| **Suricata** | Network IDS |
| **CQL** | CrowdStrike Falcon LogScale / Next-Gen SIEM (Advanced Event Search) |
| **Carbon Black Cloud search** | Carbon Black Cloud (Enterprise EDR) process search |
| **Wazuh dashboard search** | DQL in the Wazuh dashboard search bar over the alerts index |
| **SentinelOne PowerQuery** | Singularity Data Lake |
| **XQL** | Cortex XDR |
| **AQL** | IBM QRadar |

The languages offered follow the **Hunt platforms** setting (`DFIR_HUNT_PLATFORMS`). Leave it blank to offer all thirteen; set it to a comma-separated list to offer only those. The keys are `velociraptor`, `defender`, `elastic`, `splunk`, `sigma`, `yara`, `suricata`, `crowdstrike`, `carbonblack`, `wazuh`, `sentinelone`, `cortex` and `qradar`.

---

## Hunt Workbench

The Hunt Workbench searches structured event fields inside either the forensic timeline or the
super-timeline. It supports Boolean conditions, ranges, field existence, safe regex, relative time
windows, grouping, statistics, rare-value detection, ordered hunts (A, then B, within a time limit),
saved parameterized hunts, and cursor-paged results. Event, IOC, finding, and asset rows expose a
one-click pivot into it.

Results can be viewed as a table, timeline, or chart, exported as formula-safe CSV, added to the
notebook, or attached to a finding. Super-timeline results remain analyst-only: notebook and
finding-evidence actions stay disabled until the analyst promotes the individual rows.
Switching case clears the result on screen; run the hunt again in the new case.

**Check an indicator list** checks a pasted list of addresses, domains, hashes or file names against every row
of the case in one pass.

See [Hunt Workbench and Query Language](hunt-workbench.md) for the full grammar, typed field
catalogue, error codes, safety limits, and examples.

---

## Hunting Profile

The hunts run in this case and whether each one found anything: the Velociraptor hunts deployed
from the Companion (flows, playbook and technique hunts, triage bundles), the hunts you marked with
a card's **Ran it:** buttons (KQL, SPL, ES|QL, CQL, or VQL run from the Velociraptor GUI), and
**Run in Falcon** searches. Use it to avoid re-running a sweep that came back empty, and to show
what ground has been covered. Hunt Workbench queries are not listed here; they search events already
in the case and deploy nothing. See
[Threat Hunting → Hunting Feedback Loop](threat-hunting.md#hunting-feedback-loop).

- Hunt title and query fingerprint, with its language and "reported" or "Run in Falcon" when it did not come from a deploy
- Status (hit / miss / pending / could not run / cancelled). A hunt you cancelled from its job card,
  or one deleted in Velociraptor, shows **cancelled**: it is never collected, so it is not counted as
  pending, and it is not a miss
- Result row count and new events added to the case
- **Re-collect** button to pull fresh results
- **Expand** to view hunt rows inline

---

## Threat Hunt

Shown for a [threat-hunt case](threat-hunting.md#threat-hunt-mode-proactive-hunts).

- Coverage: how many hosts answered the hunts cleanly, out of how many were targeted, and how many
  did not answer. "Coverage unknown" for an uploaded hunt export.
- The graded hunt items: policy violations, new, rare and flagged downloads, one row per program
  with its hosts ("+N more" past ten).
- **Convert to incident** — shown when the case holds any High or Critical finding. Keeps all
  evidence and marks the AI conclusions out of date.
- **Re-grade with current baseline** — re-grades the case against the client's current baseline,
  including rows already moved to the super-timeline, and says how many rows the raw record no
  longer holds.

---

## Client Baseline

Shown for a threat-hunt case. It keeps what the client told you about the programs and downloads on
their PCs, so the next hunt for the same client does not ask the same questions again. Part of it fills
itself, and part of it you type in.

**Link the case to a client first.** Pick the client in the **Client** box and press **Link case to
client**. The answers are saved on the client, not on the case. (Only the instance administrator can
create or edit a client; linking a case needs the case administrator.)

**Edit, archive or delete a client (instance administrator only).** Pick the client in the **Client**
box, then use the buttons under it. **Edit client…** changes the name and the default server set.
**Archive client** hides the client from the **New Case** Client box and from this panel's Client box,
but keeps all its data; linked cases keep working and show "(archived)" after the client's name. Tick
**Show archived clients** to see archived clients and **Unarchive client** to bring one back.
**Delete client…** asks first and works only when no case is linked to the client; otherwise it names
the linked cases and suggests archiving instead. Every action is audited. Members do not see these
buttons, or **New client…**. See [Threat hunting](threat-hunting.md#edit-archive-or-delete-a-client).

**The "waiting for the client" list fills itself. You type nothing.** After a hunt imports program,
autorun or download evidence (for example the **Threat Hunt Starter** bundle: Amcache, Prefetch,
UserAssist, Autoruns, downloads), the Companion lists what it found on the hosts that the client has
not confirmed yet, rarest first (a program on 1 of 40 PCs comes before one on all 40). This list comes
from the hunt results, not from the case IOCs. "0 item(s) waiting" means nothing in this case has
produced items yet.

Each program name is listed **once**: every copy of it — in any folder (installer temp folders,
network paths, user folders), seen as run, autorun or download — is one row with every host. The
**Path** column shows the first folder and "(+N more folders)"; open it to see them all. A
randomly named installer folder directly under a temp folder shows as `\temp\{GUID}`, so copies in
per-run folders read as one folder; each answer is still saved against the real folder. The
**Hosts** column shows the host count and the first two hosts; open "(+N more)" for the rest. On a
narrow screen the table scrolls sideways inside its own box. Shortcuts
(`.lnk`) are left off, because an approval matches the file that runs, not the shortcut to it. One
mark on a row saves an answer for every copy it stands for, in every folder.

**Narrow a long list** with the boxes above the table: **extension**, **evidence** (ran, present on
disk, autorun, downloaded, installed) and a **search** on program and every folder. Tick **Group by program**
to fold copies of one tool whose names differ only by version or a "(2)" under one heading; ticking
the heading ticks all of them. Randomly named temp files (Windows names like `abc1f2e.tmp.exe`) fold
under one heading per prefix — `abc*.tmp (temp-named files)` — and any other `….tmp` name under
`*.tmp (temp-named files)`; each file still gets its own answer. A file with no other copies stays a
plain row, with no heading. **Sort**
orders the list by how many hosts saw each file — **Fewest hosts first** brings the rare, worth-a-look
files to the top, **Most hosts first** the widespread ones — or by program name; grouped, the groups
order by their total host sightings. **Select all shown** ticks the rows on screen, and the count next to it
says how many are ticked (and how many of those the filter hides). The table draws 500 rows at a time;
**Show 500 more** reaches the rest. The **Mark** and **Import the client's filled CSV…** buttons are
ready while the list is still loading.

1. Press **Export confirm list (CSV)** or **(Markdown)** and send it to the client.
2. When they answer, tick items and press **Mark Approved**, **Mark Not allowed** or **Reset to
   Unknown**, or import their filled CSV.
3. The answers carry over: the client's next hunt cases start with those items settled. Earlier hunts
   of the same client are listed only when you can open them.

**The download policy is optional, and you type it in** from the client's own rules. It is never
filled automatically, and the grey text in the boxes (`files.example`, `downloads.example`) is only an
example, not a value.

- **Blocked categories** — tick the kinds of sites the client forbids (torrent, file sharing, cloud
  storage, paste sites, remote access). Each one is a bundled list of known sites of that kind.
- **Blocked sites** — the client's own forbidden domains, one per line. Subdomains are included.
- **Approved download sources** — where installers may come from, for example their internal
  software portal.

Once saved, a download from a blocked category or site is graded as a policy violation, and an
`.exe`, `.msi` or `.zip` downloaded from anywhere not approved (or with no recorded source) is flagged.
Leave it all empty if the client has no policy: nothing is graded as a policy violation, and the rest
of the hunt works as usual.

**In short:** you do not need to enter anything to start. Send the confirm list once it fills up, and
fill in the download policy only if the client gives you one.

Both panels are in the **Hunt Prep** view and lead the **Threat Hunt** view.

---

## Fleet Collection

The case-scoped half of Velociraptor. Everything on this panel lands in the connected case:

- **Bundle OS** — every bundle is for one operating system: Windows, Linux or macOS. The card names
  it. A hunt from the bundle targets only that OS, so the run form shows a fixed "Hunts Windows
  endpoints" instead of an OS choice. A custom bundle saved before bundles had an OS shows an OS
  guessed from its artifact names, "Windows (guessed — confirm in Settings)", until you save it once
  in the editor; the guess is used meanwhile. A bundle that mixes OSes, or has no OS-specific
  artifact, shows **OS not set**: its run form keeps the OS choice (default any OS). Built-in Best
  Practice is now three bundles: Best Practice - Windows, Best Practice - Linux and Best Practice -
  macOS. An edited built-in keeps the built-in's OS; any artifact in it for another OS is left out of
  the hunt and the server log says how many.
- **Run a bundle** — every saved bundle with a **▶ Run** button. The button is disabled, and says
  why, until a case is connected and the Velociraptor API is configured. The run form (wait, expiry,
  OS for a bundle with no OS, minimum severity, time scope, and the **include labels** / **exclude labels** pickers)
  opens under the bundle. Opening it re-reads the case's client list from Velociraptor, so the label
  pickers offer the labels the fleet carries now; a note beside them says when the labels were read,
  or that they may be out of date when the refresh failed (the last list stays usable). Velociraptor
  cannot combine labels with an OS in one hunt, so a run with any label targets the labels and does
  not name the bundle's OS: a labelled host on another OS gets the hunt too, and artifacts with their
  own OS check skip it. The launch note and the job card say so, and warn when Velociraptor stored a
  different target than the one you chose. A label with any character other than letters A-Z,
  digits, space, `.`, `_` and `-` is refused and the hunt is not started, so a label is never
  rewritten or dropped into a wider hunt; **Copy as VQL** refuses it the same way. The job card above the list shows the running hunt, with **Collect now**
  to pull early and **Cancel** to stop it. Cancel asks what to do in Velociraptor: nothing (stop
  tracking it here only; the hunt keeps running there), stop the hunt (its results stay on the
  server), or delete the hunt and its results from the server (needs the server-admin permission).
  The companion never collects a cancelled hunt. When Velociraptor refuses the stop or delete, the
  card says so and that the hunt may still be running there. On a closed or archived case, Cancel
  can still stop the hunt or stop tracking it, but the delete choice is refused: deleting would
  destroy collected results.
- **Create collector** — beside **▶ Run** on each bundle card, for an endpoint the Velociraptor
  server cannot reach. The Velociraptor server builds an offline collector program from the bundle:
  pick the endpoint's CPU type (only the types the server offers for the bundle's OS: Windows x64 or ARM64,
  Linux x64, macOS Apple Silicon or Intel; Windows x64
  and macOS Apple Silicon are the defaults) and an optional time window, then **Build**. A bundle
  with no OS cannot build one until its OS is set. The form says what an offline run cannot do: the
  bundle's hunt filters are not applied (the collection holds every row), and artifacts for another
  OS are left out. The output format, compression, file name, output folder and CPU limit come from
  the bundle's **Offline collector** settings. The form's **Password** choice picks the encryption
  for this build only, starting at the bundle's setting (which stays the default): **Random
  password (shown once)** — the companion makes it, shows it once with **Copy**, and keeps it in
  this case so the returned collection can be opened on import (**Copy** puts it in the system
  clipboard, where clipboard history such as Win+V and its cloud sync can keep it, so clear the
  history when done); **My own password (typed twice)** — never stored; or **No password** — an
  unencrypted collection. If the Velociraptor server cannot be reached, the form says "The
  Velociraptor server could not be reached (connection refused)" (or "no answer within N s" when
  the server does not reply in the configured query time) and offers no **Build**; while it waits
  it shows "Contacting the Velociraptor server…". A server without the collector builder, or with
  an older one, gets its own message instead. The card polls the
  build; **Cancel** stops it on the server.
  **Large bundles and macOS: the Generic collector.** A one-file collector has room for only about
  80 KB of artifact definitions, so a large bundle (the built-in Best Practice bundle, for example)
  is refused by the server with "config file is too large to embed". The companion then rebuilds it
  once, automatically, as Velociraptor's **Generic collector**: the same artifacts, settings,
  password and file name, in a separate package file. A macOS bundle is always built this way,
  because embedding breaks the signature of the macOS program. A Generic build's card offers two
  downloads — the package (`Collector_velociraptor-collector`) and the matching, unmodified
  Velociraptor program from the server — and shows the exact command to run them together from one
  folder, for example `.\velociraptor-v0.77.3-windows-amd64.exe -- --embedded_config
  Collector_velociraptor-collector` from an administrator prompt on Windows, or `chmod +x <program>
  && sudo ./<program> -- --embedded_config Collector_velociraptor-collector` on Linux. The
  Velociraptor server holds no macOS program, so a macOS card names the official macOS release to
  download (github.com/Velocidex/velociraptor/releases, the same version as the server) and uses
  that name in its command; the companion has not verified or recorded that program, so check its
  SHA-256 against the release's published checksum. Otherwise both files are checked and recorded
  like a one-file collector (a macOS build records only the package), and the
  returned collection imports the same way. When the server has finished, the companion reads the
  program once and checks its size and SHA-256 against what the server reported, then writes the
  activity entry and the chain-of-custody record (for a Generic build, both the package and the
  program are checked and get a custody record each); only then does the card show it ready, with the
  file name, size and SHA-256 (during this last step the card shows "Checking the collector…" and
  hides **Cancel**, because the build can no longer be cancelled; after a restart it finishes the next
  time the card asks). **Download** re-reads the
  program from the server and serves it only if its size and SHA-256 still match. A build stays tied
  to the Velociraptor server it was built on: if the case's server set is changed to point at another
  server, a build still running fails with "The Velociraptor server for this build changed", and a
  ready build's download is refused until the set points at that server again. The **Velociraptor server keeps the collector and its spec.yaml** (which
  holds the encryption password) in the build's server collection; the companion keeps no copy.
  The case's activity log and chain of custody record each build (bundle, CPU type, artifacts,
  window, encryption mode, size and SHA-256 — never the password). Building again makes a new build
  with a new password. When the collector's zip is imported, the import's activity entry names the
  build it came from (only when that build's password opened the zip). A closed or archived case
  refuses a build and a download, but **Cancel** still stops a running build on the server (only the
  build's state changes; nothing is added to the activity log or chain of custody), a case closed
  while the server was building records nothing, and a case closed while a download was being read
  from the server refuses it (nothing is recorded or sent). The Velociraptor API user needs the
  `COLLECT_SERVER` permission.
- **Copy as VQL** — the third button on each bundle card, for when the Companion has no connection
  to the Velociraptor server but you can open the Velociraptor GUI. It needs a connected case, not
  the Velociraptor API. Pick **Hunt** or **Offline collector**, fill in the form (expiry, CPU limit,
  OS or labels and time window for a hunt; CPU type, Generic and password for a collector; labels
  are typed, because there is no client list to pick from) and press **Make VQL**. The card shows numbered steps, any warnings, and the program with
  **Copy VQL**. Paste it into a cell of a Velociraptor notebook and run it there:
  - The program checks which of the bundle's artifacts the server has. A table lists the ones it
    does not; they are left out, with their parameters, and the rest still run. If none are there,
    nothing starts.
  - **Hunt** starts the hunt **▶ Run** would start (expiry, CPU limit, OS or labels, timeout,
    per-artifact parameters) and shows its hunt ID. When it is done, download its results zip from
    the hunt's Overview tab and import it into the case (the **Import** button or the drop folder).
    The Companion does not follow, collect or analyse this hunt by itself. A bundle set to
    super-timeline only gets a warning: a hunt export zip does not carry that setting, so its rows
    go into the forensic timeline. Use the offline collector with a random password to keep it.
  - **Offline collector** builds the collector **Create collector** would build, as a server
    collection, and shows its flow ID. Download the collector from **Server Artifacts** → that
    `Server.Utils.CreateCollector` flow → **Uploaded Files**. Tick **Generic collector** for a large
    bundle (the cell log says "too large to embed" otherwise); macOS always uses it. The case keeps a
    record of the collector, so a **random password** is saved and opens the returned zip on
    import, and the bundle's super-timeline-only setting applies. The record shows on the Create
    collector card as built by hand, with no download: the Companion never had the file.
  - **What you lose without the connection:** a time window reaches only artifacts whose date
    parameters are saved on the bundle (the Companion cannot read the others' parameters); hunt
    filters and the minimum severity are not applied (an imported zip holds every row); LTH
    artifacts are not updated and no LTH notebooks are built. Run the pasted program once: running
    it again starts a second hunt or build. Each collector **Make VQL** adds a collector record to the
    case, which keeps its newest 50.
  - **The password is in the program**, base64-encoded but not encrypted. Anyone who can read the
    notebook can read it: delete the cell or the notebook after the build.
- **Import external hunt/flow** — paste a hunt id, a flow id or a Velociraptor GUI URL to import a
  collection launched outside the Companion. If the hunt or flow is already in the case, the panel
  says when it was pulled in and imports nothing yet. It lists the artifacts that need importing
  and why: cut short at the row cap, failed, only partly read, new rows on the server since (a hunt
  that was still running), a host still collecting, or imported with a different destination or
  severity floor. **Import those** reads only those artifacts; the rest are skipped without reading
  their rows. **Re-read everything** reads every artifact again. When the Companion cannot tell
  whether an artifact changed, it counts it as needing an import. Undoing an import makes the next
  re-import read everything again. Every finished hunt collect and every external hunt or flow
  import adds one "import" entry to the case's activity log, marked as an error when nothing could
  be imported.
- **Live Monitoring** — start, stop and watch the CLIENT_EVENT monitors streaming into this case
  (see [Live Monitoring](live-monitoring.md)). The toolbar's **🔴 LIVE** badge jumps here.

Bundles themselves are shared across cases, so building and editing them stays under
**Settings → Velociraptor**; the panel links there. In the editor, **Operating system** is required
on save, and the artifact list shows only that OS's artifacts plus OS-neutral ones (`Generic.*`,
`Custom.*` and others whose name does not say). Changing the OS unticks the artifacts for the old
OS and says how many were removed before you save. The **Offline collector** section holds how a
collector built from the bundle writes its output (see Create collector). The connection is set under
**Settings → Integrations**.

---

## AI Agent Forensics

Answers one question: **has an AI coding agent on these endpoints been tampered with?** For example
a poisoned MCP server, a backdoored rules file, planted agent memory, or an instruction hidden in a
project's `CLAUDE.md`. The toolbar's **AI agents** button opens it; inside a case it opens this
section, and with no case open it opens the **sweep** view.

1. Tick the endpoints. Inside a case, the list is the endpoints of the case's own Velociraptor
   server set, and anyone with write access to the case can see it (host name, FQDN, client id, last
   seen, labels). A read-only member is told they need write access. With no case open, the list is
   the whole fleet, and only an administrator can see it and start a run. Non-Windows endpoints are
   left out and named: this version runs on Windows only. The filter searches the whole list (only
   2,000 matches are drawn, with a note); when the server cut the client list at 100,000, this picker
   and Settings → Velociraptor Triage say so and point to a fleet hunt or the Velociraptor GUI.
   Each endpoint shows when Velociraptor last saw it ("seen 3 min ago"). **Online only** keeps the
   endpoints seen in the last 15 minutes. A last-seen time more than a few seconds in the future (a
   wrong clock or a corrupt value) reads "last seen unknown" and does not count as online. **Refresh** reads the current client list from Velociraptor
   and says when it was fetched; ticked endpoints stay ticked. Inside a case anyone with write access
   can refresh; with no case open, only an administrator.
2. Leave the three default scopes ticked (agent home folders, project instruction files, MCP server
   installs) or add the two slow ones (local model files, script drop locations).
3. Press **Run**. Velociraptor runs the [ai-dfir-toolkit](https://github.com/depalmar/ai-dfir-toolkit)
   YARA rules and Sigma rules **on the endpoint**, lists the AI tools and MCP servers present, and
   preserves the AI-agent files with `Windows.Triage.Targets` → `AICodingAgents`. A hit in the folders
   of Aider, Windsurf, Zed, Amp, Kiro, Goose, Continue, OpenClaw, Amazon Q or Trae is also uploaded by the scan itself,
   because a Velociraptor server with an older `AICodingAgents` target does not collect them. A run never targets
   the whole fleet: only the endpoints you ticked. Inside a case, Run is refused when the case's
   Velociraptor server does not list a ticked endpoint, and the refusal names it. On a server with
   more than 100,000 clients, Run looks up by client id any ticked endpoint that is not in the first
   100,000. If it still cannot find one, the refusal also says that the client list was cut at
   100,000.

The results-only report shows, per endpoint, the AI tools found, the MCP servers configured (name and
executable only; arguments are counted, never shown, and environment values are never read), the
number of hits, whether a credential store is present, and what each scope scanned. Endpoints are
told apart by their Velociraptor client id: when two clients share a host name (a re-imaged machine
or a cloned VM), each is shown with its client id, for example `WS-01 (C.aaa111)`, in the panel, in
every download, and on the events **Add to case** files into the case timeline, so the two machines'
hits are never folded into one event. Below it: the
hits table (grade, endpoint, rule, file, the **latest time the content could have been planted**,
the matched text, the file's hashes, and the rule's author with a link to the rule), the **Sigma
coverage per rule and endpoint** table, **Rules not run, and why**, the rule version, and a link to
the collection in Velociraptor. **Download report (Markdown)** and **Download findings
(spreadsheet)** download the same report (the spreadsheet has one row per hit); **Download rule
coverage (spreadsheet)** downloads the rule-by-endpoint table.

Each run card starts with a **Status** line read live from each endpoint's collection in
Velociraptor: **Running — 0 of 1 endpoint(s) finished; 1,172 rows collected so far**, **Finished —
2 of 2 endpoint(s) done**, or **Stopped in Velociraptor** when the hunt was stopped before every
endpoint finished. An endpoint Velociraptor has not reached yet is counted as **not started yet
(offline?)**, and a collection that ended with an error is counted and named. The three newest cards check it when the panel
opens and, while a run is Running, again every minute; every card has a **Check again** (or **Check
status**) button. In the timeline, an AI Agent Forensics event's title ends at the file name; the
time basis and grade notes are under **details**. The card also says where results go: rule hits are
added to the case's forensic timeline automatically once every endpoint's collection has ended (at
the latest about 2 hours 15 minutes after the run started, the per-endpoint limit plus a grace period),
or straight away when you press **Refresh results**, and the list of AI tools and MCP servers goes to
the super-timeline. A collection that ended at the 2-hour limit is called out: its results may be
partial. Velociraptor shows the run's hunt as **Paused** on purpose — that keeps it on the picked
endpoints only — and it still runs on them; nobody needs to start it.

The compiled Sigma rules that search the whole C: drive (model files, PROMPTFLUX scripts, the ARTEX
probe file, SesameOp loader files) run only when **Whole-disk file checks (Sigma, slow)** is ticked:
on a real endpoint those searches alone used up the 2-hour limit. Left unticked, the coverage report
lists them as **not run: whole-disk file checks are off**. A sweep's hits reach a case only through **Add to case**. When the server's
`Windows.Triage.Targets` is too old to know the AI-agent files (no **AICodingAgents** parameter), the
run still checks them for tampering and lists the AI tools, and it saves a copy of each file a rule
matched, though not the full set of AI-agent files. The card says how to get the full set: update the
Velociraptor server to a release whose `Windows.Triage.Targets` has the AICodingAgents option (check
in View Artifacts → Windows.Triage.Targets → Parameters).

- **Agent working data is graded Info.** A hit in the agents' own working data (session transcripts,
  installed skills, temp folders, plugin staging, caches, history databases, logs, browser profiles,
  editors' local edit history) goes to the super-timeline only: those files are full of instructions by
  design, and on a developer machine with normal agent use they produced almost all of 1,143 hits. A
  named instruction file (CLAUDE.md, AGENTS.md, .mcp.json, …), an MCP config, a settings file, an agent
  definition (.claude/agents), Codex's cached tool and plugin lists, or a project folder keeps its grade,
  because the agent loads those. The event's details say "graded Info: agent working
  data". Grades are still provisional.
- **Filtering the findings.** Above each run's findings table, **Grade** and **Rule** filters (and
  **Endpoint**, when the run covers more than one) narrow the rows, with a "Showing N of M findings"
  count. Long paths are cut in the middle and hashes shortened to their first 12 characters; hover a
  cell for the full value. **Rule source** names who wrote the rule, with a link to it.
- **Two hashes per matched file.** The **file** hash is taken on the endpoint after the YARA scan;
  the **preserved** hash is the hash of the copy kept in Velociraptor (from the run's own upload, or
  for agent-home files from the preservation collection's file list). The check says **same**
  (the file did not change between hashing and preservation), **differs** (it changed between
  hashing and preservation), **not preserved** (the run said it did not keep the file, for example
  over the upload cap) or **not recorded** (the Companion could not tell, for example because the
  file list was not read in full). Only the file hash becomes a case IOC; a difference is written in
  the event's detail.
- **What "same" does not prove.** YARA, the hash and the upload each read the file separately, and
  the bytes YARA read are not separately hashed. If the file was replaced after YARA matched it but
  before it was hashed, both hashes describe the replacement and the check still says **same**. So
  **same** does not prove that the preserved copy holds the matched bytes. The panel, the Markdown
  report and the findings spreadsheet (column `hash_note`) say this beside the check.
- **Sigma coverage per rule and endpoint.** One row per Sigma rule, one column per endpoint. Each
  cell says whether the rule ran there and on what it ran (**live state**, **event history**, or
  **Sysmon event history**), with its hit count, or "not run: no Sysmon". A cell that says **not
  recorded** means that endpoint sent no answer for that rule (for example, a run made before this
  table existed); it does not mean the rule found nothing.

- **Grades are provisional** until they are measured on real developer profiles. A hit on the
  toolkit's own test files or rule copies is graded Info, recognised by content hash, never by
  folder: a poisoned `CLAUDE.md` inside a security checkout still hits at full grade.
- **The time** is the file's last-modified time (or its creation time, if the file was copied).
  The content was planted at or before it. Files every agent session rewrites, such as
  `.claude.json`, are marked as low-information times.
- **Every run is marked sensitive.** Preservation can copy credential files into Velociraptor's file
  store. The Companion never reads or imports the collected files; it keeps a list of them (path,
  size, hash) only. A matched file outside the preserved folders is uploaded on its own, up to the
  upload cap (50 MB by default).
- **The AI never reads the matched text.** Inside a case, each hit becomes a forensic-timeline event
  carrying the rule, the file and the time. The matched text appears only in this panel and in its
  report downloads. Inventory and credential-store rows go to the super-timeline only.
- **Outside a case**, each run is kept as a hidden sweep (the newest 20; older ones are removed
  from the Companion, never from Velociraptor, and each removal is written to the server log).
  **Add to case…** files a sweep's results into a real case, as if the run had been made there.
- **The case's activity log** records each run (endpoint count, hunt, rule version, scopes) and each
  **Add to case** (in the target case and in the sweep, with the events and IOCs added).
- **Rules not run** lists every toolkit rule this run cannot use and why: it needs LLM application
  logs, it is a correlation rule, it reads a cloud log source, it is a Linux rule, it needs
  file-read auditing, or the compiler refused it. File-change Sigma rules run on the Sysmon log;
  an endpoint without Sysmon says "not run: no Sysmon".

The panel is in the **Triage**, **Hunt Prep** and **Deep-Dive** view profiles.

---

## Suggested Fleet Hunts

Turns the case's findings into proposed hunts that sweep the estate for the same tradecraft, in the
query language of the case's **main evidence source**. Press **✨ Suggest hunts** to generate them.

**Main evidence source line.** The top of the panel names the tool most of the case's evidence came
from, for example *Main evidence source: CrowdStrike Falcon (14 of 15 evidence files that reached
the forensic timeline) — hunts are written in CrowdStrike Falcon CQL*.

- **What counts.** Each evidence file that put rows into the forensic timeline counts once, for its
  tool. One uploaded export is one file. Each artifact a Velociraptor hunt or offline collection
  returned is one file. Files whose rows were all graded Info are not counted: they never reached
  the forensic timeline.
- **When a source wins.** A tool needs at least 70% of the files. With two or more tools present it
  also needs at least 2 files. When every file is from one tool, one file is enough.
- **Mixed.** When no tool wins, the line says *Mixed evidence*. Each finding's hunt then uses the
  language of that finding's own evidence. Each playbook task uses the evidence of its finding.
- **Change main source.** The dropdown sets the source for this case, or *Mixed*, or back to
  *Automatic*. Changing it clears the shown hunts, so your next press writes them in the new
  language.

Languages by source:

| Main source | Hunts are written in | Deploy from here |
|---|---|---|
| Velociraptor, or no evidence yet | Velociraptor VQL, exactly as before | Yes |
| CrowdStrike Falcon | CQL (LogScale / Next-Gen SIEM) | No: copy it into Falcon |
| Microsoft Defender / Sentinel | KQL on the `Device*` tables | No: copy |
| Microsoft 365 / Entra ID | KQL on `SigninLogs`, `AuditLogs`, `OfficeActivity` | No: copy |
| Elastic | ES\|QL | No: copy |
| Splunk | SPL | No: copy |
| Carbon Black | Carbon Black Cloud search (`process_name:…`) | No: copy |
| Wazuh | Wazuh dashboard search (DQL over the alerts index) | No: copy |
| SentinelOne | PowerQuery (Singularity Data Lake) | No: copy |
| Cortex XDR | XQL (`dataset = xdr_data | …`) | No: copy |
| IBM QRadar | AQL (`SELECT … FROM events …`) | No: copy |
| Host tools with no query language (Hayabusa, THOR, KAPE …) | Velociraptor VQL, with a note | Yes |
| Other cloud logs (AWS, GCP, Azure, Okta, Google Workspace) | No hunt card. A note points to the Query Translator | — |

Carbon Black queries use Carbon Black Cloud field names. Rows from the older CB Response (EDR) also
read as Carbon Black, but its search uses other field names, so adapt the query there. Wazuh queries
use the Wazuh 4.x alert fields (`agent.name`, `rule.level`, `data.win.eventdata.*`).

If `DFIR_HUNT_PLATFORMS` disables a language, the panel shows Velociraptor VQL instead, with a note.
The playbook's per-task hunts follow the same rules and show under their tasks.
The playbook's hunt button names the language: **✨ Suggest Falcon queries**, **✨ Suggest KQL
queries**, **✨ Suggest ES|QL queries**, **✨ Suggest SPL queries**, **✨ Suggest Carbon Black
queries**, **✨ Suggest Wazuh queries**, **✨ Suggest SentinelOne queries**, **✨ Suggest XQL
queries**, **✨ Suggest AQL queries**, or **✨ Suggest Velociraptor hunts**. On a Mixed case, or on other cloud logs, it reads **✨ Suggest hunts** and its tooltip says
what it does. The main source can also be set when the case is created, in the New case dialog.

Which playbook steps get a query: a Velociraptor VQL hunt is offered only for a step that needs
collection from an endpoint, because VQL collects from hosts. For every other language, every open
step is considered, and the AI leaves out a step that no search can serve (for example *notify
legal*). So not every step gets a query, and one press can stop at the suggestion cap.

The panel title names the language too: **Suggested Falcon hunts**, **Suggested KQL hunts**,
**Suggested ES|QL hunts**, **Suggested SPL hunts**, **Suggested Carbon Black hunts**, **Suggested
Wazuh hunts**, **Suggested SentinelOne hunts**, **Suggested XQL hunts**, **Suggested AQL hunts**, or
**Suggested Fleet Hunts** for Velociraptor,
Mixed and other cloud logs.

**Settings → Server sets** shows the same main source for the open case, with a **Change** list.
The Settings list and the Suggested Fleet Hunts dropdown write the same value: a change in one shows
in the other. A closed or archived case refuses the change and shows why.

AI next steps follow the main source too. When the main source is CrowdStrike Falcon, Microsoft
Defender / Sentinel, Microsoft 365 / Entra ID, Elastic or Splunk, synthesis tells the AI to name that
tool and the table, index or field to search, not a Velociraptor artifact — except for a step that
needs collection from an endpoint. On a Mixed case it names the tool that holds each step's evidence.
On other cloud logs it names the cloud log (for example CloudTrail). A Velociraptor or host-tool case
is unchanged. A change of main source makes the next synthesis run again instead of being skipped.

!!! warning "Review every query before running it"
    These are AI-written queries. A query in a language other than VQL is checked only for the
    right shape (for example, a KQL query must start with a table that language has). It is never
    deployed from the companion: read it, then copy it into that tool yourself.

---

## Investigation Threads

Open and closed investigation threads — chains of related events grouped by the AI. Useful for multi-stage attack sequences.

---

## Hypotheses

Status-tracked investigation hypotheses:

- Auto-generated by AI from the evidence
- Manually added by the analyst
- Promoted from Analyst Notebook notes

Each hypothesis has a status: **Open / Supported / Refuted / Unknown**. Open hypotheses are fed into synthesis to steer the AI's analysis. Hypotheses with evidence links survive re-synthesis.

**ACH-style tracking** — hypotheses also track contradicting evidence, a discriminating host+artifact that would settle the question, and an "exhausted" flag (set once enough linked hunts come back empty; a hunt is linked when it was deployed for that hypothesis, or when it shares at least two of the hypothesis's techniques, or its only one; the reason names up to three of those hunts). The list is ranked fewest-contradictions-first, the classic Analysis-of-Competing-Hypotheses fix for a red herring winning unopposed.

**🎯 test via hunt** — links the next Velociraptor hunt you deploy to that hypothesis, so an empty result counts against it. The link belongs to the case you pressed it in: opening another case cancels it, and a hunt deployed in another case is never linked to it.

**Review** button — runs a focused for/against pass over open hypotheses (plain-English case for and against each, plus an advisory recommended status) without re-running full synthesis. Never mutates a hypothesis until you click **Apply**.

**The panel shows only the open case.** When you open another case, or cancel a case load, the panel is emptied at once, together with the messages under **Add**, **Generate** and **Review**. If an Add, Generate or Review that you started in the previous case fails later, its message is not shown in the case you are in now.

---

## Response Playbook

A trackable checklist of response tasks:

- Auto-generated from findings — every Critical/High finding becomes one **task**, not a restatement of the finding
- Auto-generated from the AI's next steps and open key questions
- Analyst-added custom tasks
- Steps you accept from a finding's **Containment check** — labelled *from containment check*, with the decision model's answers behind each step. The report's Response Playbook section repeats that attribution.

Each task has: status, assignee, due date, notes.

**What a finding task looks like.** After each synthesis the AI writes one task per Critical/High finding from that finding's own cited events: an imperative title that names the host, tool or account ("Confirm secretsdump.exe ran on WS-042 and scope the credential theft"), one to four numbered steps that name the artifact, path and time window to look at, a **Done when** line, and a one-line **Why** taken from the finding. A finding the AI has not written a task for yet — an older case, a finding added by a deterministic backfill, or a provider outage — gets a deterministic task instead: confirm the activity on the cited hosts around the finding's time, collect the tactic's usual artifact, the tactic's investigation focus, and (Critical only) containment. Re-run synthesis to get AI-written tasks on an older case. A synthesis that changes a finding's severity, title or wording, or adds evidence to it, rewrites that finding's task; otherwise the task is kept. A next step that points at a finding folds into that finding's task as an extra numbered step (or becomes its title when the AI wrote no task). `DFIR_FINDING_TASKS_MAX` caps how many findings the pass writes for per run (default 25).

**IR Templates mode** (Settings → Velociraptor → IR Templates): expands each Critical/High finding into phase-based steps (Critical → Contain / Investigate / Eradicate / Recover; High → Investigate / Contain). The Investigate step is tailored to the finding's dominant ATT&CK tactic.

Push the playbook to **ClickUp** with one click (toolbar → Export → Push playbook to ClickUp).

---

## Analyst Notebook

Free-text notes. Supports Markdown. Notes are per-case and survive re-synthesis. Notes can be promoted to Hypotheses.
A third entry type, **Handoff**, is the outgoing analyst's shift-change note — written from the
[Handoff Brief](#handoff-brief) panel or here, shown with its own badge, and read by the brief.
Text you have not saved yet is kept for its case while the page stays open: switch to another case
and back, and it is put back in the box (the other case never sees it). It is held in memory only,
not stored in the browser, so reloading or closing the page asks you first.

---

## Handoff Brief

What the case holds, what is open, what to check next — for a shift change. Every line is
derived from the case as it stands: findings by severity and AI status, the open ones with the
owner and workflow state recorded in Findings, key questions still unknown or partial (with their
pointer), open hypotheses and threads, the critical and high next steps, IOCs no provider has
checked, and the last import. Nothing is stored beyond the note, until you publish a handoff.

- **Your note.** Write "what I found, what is open, what to check next" and **Save handoff note**:
  it is a Handoff entry in the Analyst Notebook (per-case, survives re-synthesis; part of the AI's
  context only if you opted the notebook in). The newest note is shown in full, earlier ones as a
  line each.
- **Copy brief as Markdown** puts the whole brief on the clipboard for a shift log or chat. Text
  from the case is escaped for the place you paste it: an image written in a finding, note or
  containment record shows as plain text and never loads, and a link to anything other than a web
  or mail address (a `javascript:` link, for example) is never clickable.
- The same brief is an optional report section — off everywhere by default, on in the Technical
  Detail template (see [Reports](reports.md#whats-in-the-report)).
- **Recent dismissals** lists your false-positive marks, newest first, with the reason and note given,
  who marked each and when. Marks the IOC-whitelist and NSRL sweeps make on their own are only
  counted. The report section does not carry this list; it is on the panel and in the copied Markdown.
- **Collection requests not yet satisfied** lists the collections the analysis asked for (on a
  next step or an open key question) that no import since has delivered. **Suggested hunts not yet
  deployed** lists the Velociraptor hunts suggested for open Playbook tasks that were never launched
  (a hunt on one host counts only for that host). Fleet-hunt suggestions are not kept between
  sessions and KQL/CQL copies cannot be tracked, so neither is listed. Neither list is in the report
  section.
- **Publish handoff** freezes the brief and the note you typed as a checkpoint, with the time and
  your name. The note is also saved to the notebook. Pick a checkpoint from **Show** to open it
  exactly as it was published. Above it, **Since this handoff** lists what changed since then: new,
  changed and removed findings, status changes (a reversal is marked), owner changes, questions
  answered, marked unanswerable, reopened or newly asked, requested collections that arrived, and
  new imports. The list is the same for every analyst. **Copy brief as Markdown** copies the view
  you have open.
- The Now cockpit shows **Since the last handoff** (the newest checkpoint) next to your own **Since
  your last review**. Your review mark is personal; the handoff is shared.
- Checkpoints are kept with the case, in its `state/handoff-checkpoints/` folder, and travel in a
  `.dfircase` export. An Undo of an import or a backup restore does not remove them. A checkpoint
  keeps the case id it was published under, even after an import under a new id.
- A count is a count: the brief never says contained, clean or done. Lists are bounded (10 per
  section, 5 notes) and say how many they left out.

In the Analyst, Lead, Triage, Deep-Dive and Hunt Prep views.

---

## Investigation Log

A durable log of every synthesis run — what the AI concluded each time and what changed. Useful for tracking how the investigation evolved.

---

## Activity Log

A chronological, filterable record of every security-relevant action taken on the case — broader than
the Investigation Log above, which only tracks synthesis runs. Covers imports, mark/unmark
false-positive, AI runs (synthesis / 2nd opinion / Watson / …), enrichment and anonymization
toggles, settings changes, playbook edits, comments/tags, hunt runs, and exports, each with a
timestamp and the analyst who did it (where applicable).

This log can be forwarded to a SIEM — see [Audit Export](settings.md#audit-export). It is the only
surface that carries it off the box on its own; a whole-case ZIP or encrypted `.dfircase` archive
includes the raw file too, but that is an evidence package rather than a log feed.

---

## Analysis Run Ledger

Open **Export → Analysis run ledger (replay & compare)…** to audit the processing history behind the
current case. Each immutable manifest identifies the source artifact or evidence events, importer or
rules version, prompt or report-template hash, provider/model, filters, anonymization policy,
warnings, and output hashes. **View manifest** exposes the exact evidence IDs and links them back to
the forensic timeline.

An import's manifest records what the import changed, not the whole case. It lists the forensic
event and IOC IDs the import added and removed, and the number of events and IOCs the case held
before and after. **View manifest** shows these as **Entities before**, **Added**, **Removed** and
**Entities after**. An ID counts once per row: a second row with an ID the case already held counts
as added. A row without a text ID is counted but not listed. Findings appear as output claims. The
manifest stays small on a large case. Manifests written by earlier versions list every input ID
instead, and the ledger shows them that way.

A run's output hash `investigation-state/v3` fingerprints the case as the run left it: every finding
in order, and every forensic event and IOC by its content. Each event and each IOC is reduced to the
SHA-256 of its own canonical JSON (keys sorted). The events' digests are combined into one LtHash
sum (Lewi et al., 2019), and so are the IOCs' digests: each digest is expanded with SHAKE128 to 1,024
32-bit numbers, and the sum adds them slot by slot, wrapping at 2^32. The output hash is the SHA-256
of the canonical JSON of `{findings, forensicTimeline, iocs}`, where the two fields hold the sums as
hex. A change to any finding, event or IOC changes it, and so does one more copy of an event. The
order of the rows in the timeline is not part of it. The case database keeps both sums and adds or
subtracts only the rows a write changed, so the hashing work follows what changed, not the size of
the case.

Manifests written by earlier versions carry `investigation-state` (the same JSON with every item
inline) or `investigation-state/v2` (each item's digest, in timeline and list order). These are
different constructions, so compare output hashes only under the same id.

The integrity banner verifies both every manifest hash and the case's append-only hash chain.
Changing or deleting a historical manifest makes that check fail. The ledger is included in the
generated report folder and whole-case archives, whose own integrity manifest covers it as well.
The ledger is never pruned: it grows by one small manifest with each run, and restoring a state
backup leaves it as it is.

**Replay** first checks that the original artifact, evidence, importer/rules, prompt/template, and
provider/model are still available and unchanged. If anything is missing, it names the blockers and
does not start or spend provider credits. A successful replay creates a child run; it never replaces
the historical run. Select two runs and choose **Compare claims** to see added, removed, and changed
claims with links to their supporting evidence.

Each report version pins the analysis runs used to produce it, so regenerating a report later cannot
silently rewrite which analytical history that version represents.

---

## Report Review and Release

Open **Export → Report versions (diff & restore)…** after generating a report. Every generated
version starts as a **Draft** and follows one of these paths:

- Team mode: **Draft → Peer review → Approved → Released**. Select a case reviewer and submit the
  version. The assigned reviewer can attach comments or high-impact uncertainty blockers directly
  to a finding, claim, or evidence event; request changes without editing the investigator's
  evidence; or approve after all high-impact blockers are resolved.
- Solo mode: **Draft → Self-reviewed approval → Released**. The sign-off is explicitly labelled
  self-reviewed. It is never presented as independent peer review.

Release preflight refuses a version when a Critical/High finding lacks a valid evidence-event link,
an analysis run is missing or its ledger is damaged, the custody chain is broken, an artifact is
missing or has changed, or a required template rule is unmet. A successful release freezes the
report text, metadata, findings, IOCs, forensic events, analytical uncertainty, report template,
analysis-run hashes, custody-chain head, sign-offs, and four recipient packs behind one SHA-256
manifest.

The released-report integrity banner verifies the append-only release chain every time the dialog
opens. Later case edits and report regeneration cannot modify an earlier release. To release a
correction, approve a new report version and explicitly supersede the latest release; the original
remains available and the new release links back to it.

Each release provides four downloads built from the same frozen approved evidence set:

- **Executive** — concise material findings and executive summary.
- **Technical** — the exact approved full report.
- **Legal/insurance** — restrictions, limitations, uncertainty, and sign-off record.
- **IOCs** — spreadsheet-safe CSV of the approved indicators.

Use the existing **From / To / Diff** controls for the visual version comparison. The diff lists
finding, IOC and timeline changes. It also names a change to the report text or to Case Details
fields (for example, Incident ID or Executive summary), so two versions that differ only there no
longer read as identical. The release diff and release records are also machine-readable through
the case API.

---

## Chain of Custody

Every artifact this case has stored, with its SHA-256 and each event that touched it — the same
content as the report's Chain of Custody appendix, live. Artifacts are recorded automatically as
screenshots and imports land; nothing needs to be entered by hand.

Each row expands to the artifact's full chain (collected → transferred → exported, with who, when
and from where). Three controls:

- **Verify now** — re-hash every artifact in this case and re-walk the custody log. Failed artifacts
  are marked ⚠ FAILED in red. On a case holding disk images this takes a while; the button stays
  disabled until it answers.
- **Refresh** — reload the records without re-hashing.
- **Signed manifest** — download `custody-manifest.json` for this case.

The case is also verified automatically in the background whenever you open it (at most once every
four hours). See [Chain of Custody](chain-of-custody.md) for the full picture.

---

## Intel Retirement Review

Findings whose threat-intel corroboration rests only on assertions that are no longer actionable
(expired, revoked by the provider, not returned on a later check, errored on the last check, or
recorded before assertion tracking), each with the assertions named and labelled and the
finding's other corroboration. **Keep** / **Retire** record your decision with an optional note;
the decision is written to the case and the investigation log and changes nothing else — the
finding keeps its severity and status until you act through its own controls. Off in the Lead,
Executive, Triage and Report profiles; on in Analyst, Deep-Dive and Hunt-Prep. See [IOC
enrichment → Intel retirement review](ioc-enrichment.md#intel-retirement-review).

---

## Customer Exposure

Check whether the victim organisation's own domains and email addresses appear in breach databases.

Configure customer domains in this panel. Click **Run exposure check** to query your configured providers (LeakCheck, HIBP, DeHashed, Shodan for attack surface).

!!! info
    Raw passwords from breach results are **never stored** — only a `passwordPresent` flag.

---

## Case Details (for Report)

Human-authored report metadata:

- Distribution / classification
- Business impact assessment
- Executive summary
- Recommendations section
- Glossary
- Custom report sections

These fields appear verbatim in the generated report.

---

## Geographic IP Map

Plots all IP IOCs on an interactive world map:

- Markers colored by severity
- Flow lines showing victim → attacker direction
- Country statistics panel
- Timeline sync (filter map by time range)
- CSV export

Requires GeoIP enrichment to be configured and enabled.

---

## Timeline Columns

**Columns** in the Forensic Timeline and Super-Timeline toolbars puts fields next to each other. Without a choice the timeline looks as it always did (**Default layout**). Your choice is remembered in this browser, separately for each timeline.

- **Ready-made sets** — **Firewall** (source, destination, destination port, protocol, action), **Sign-in** (user, source, result, application) and **Process** (host, user, process, command line, parent). You can also tick single columns. Time and severity always show; **Description** is the last column and you can untick it.
- **Blank cells** — a blank cell means the row does not have that field. Values are never read out of the description text.
- **Older imports** — protocol, action and application are written at import time, so rows imported before this feature stay blank in those columns. Do not rely on importing the same file into the same case again to fill them. A new case shows them.
- **Sort** — the ▲ ▼ buttons on a column, or the **Sort by** list on a narrow screen. Blank cells come last. Addresses sort in numeric order. The forensic timeline sorts the loaded rows, and its count line says so while the case holds more. The super-timeline sorts every row that matches the filters, up to 1,000,000; above that, narrow the filter. Each sorted page reads all of those rows: about 0.6 seconds for 100,000 rows (1 second for an address column) and, estimated from that, 6 to 10 seconds for 1,000,000. Time order stays fast.
- **Paging a sorted super-timeline** — if rows are added or removed while you page, the list goes back to page 1 and says so. A CSV download that runs while rows change fails; download it again.
- **CSV (these columns)** — at the bottom of the **Columns** menu. The super-timeline file has the rows that match the current filters, in time order. The forensic file has the rows of the forensic timeline export (scope and false positives apply, the toolbar filters do not).
- **Limit** — Action and Protocol from a firewall log can be shown, sorted and exported, but the search box and the Hunt Workbench do not search them as fields.

## Super-Timeline

A Timesketch-style complete record of **every** imported event, kept separately from the forensic timeline so the AI never synthesizes it — the forensic timeline stays detections-focused while nothing is ever lost.

- **Filter** by time, origin (artifact), or label — e.g. hide Sigma/YARA/Hayabusa detections to see only raw host artifacts. A text search that matches more than 10,000 rows shows the count as **10,000+** (as the forensic timeline's search does) and keeps **Next** enabled while pages come back full; narrow the term for an exact count.
- **Save named timeframes** for quick recall
- **Label** events for your own triage
- **Promote** selected events into the forensic timeline so AI synthesis picks them up
- **Star or tag** a row to keep it. The super-timeline holds at most `DFIR_SUPERTIMELINE_MAX` rows (default 100,000; `0` = no limit) and drops the oldest-imported rows past that — but a row you starred or tagged is never dropped, whatever the count. Tags the automatic content tagger writes do not count; only your own do.
- **Hide collector calls** (toolbar switch, off by default and on every load) hides the rows tagged `dfir-collector`: a cloud collection's own API calls, matched by the identity and run window the collection recorded (see [Cloud Collection](cloud-collection.md#the-collections-own-calls)). The rows stay in the case and in every export; **Summarize view** follows the switch.
- **Group repeats** (toolbar switch, off by default, remembered per browser) folds runs of identical rows on the current page into one: rows next to each other with the same origin, severity and description, each within 5 minutes of the previous one, show as the first row with a **×N (16:12:15–16:12:16)** badge. Click the badge to see each record with its own controls. It is a view only: nothing is merged or deleted, and the forensic timeline is not touched. Selecting or promoting the first row acts on that one record; open the group to pick others.
- Each row can expand a **[details ▶]** toggle for the full untruncated message, and a Velociraptor-sourced row shows a **↗ Velociraptor** link back to the originating hunt/flow

A **"Super-Timeline Triage"** Velociraptor bundle collects raw Windows host artifacts (MFT, USN, EVTX, registry, Prefetch, Amcache, LNK, browser history, RecycleBin, scheduled tasks, ActivitiesCache) directly into the super-timeline only.

**Content tagger** — click **Content tagger** in this panel's toolbar to run the content-based event tagger on demand (it also runs automatically after every import). See [Advanced → Content-Based Event Tagger](advanced.md#content-based-event-tagger) for the rule engine and AI-assisted rule authoring. When your edited rules are older than the built-in set, a notice in this area offers a review of the new and changed built-in rules ([New built-in rules for edited rules](advanced.md#new-built-in-rules-for-edited-rules)). The **Detection rules** box below it is collapsed to one line for each rule set: the tagger rules (bundled, an installed rule pack, or your edited copy) and the Sigma rules (the SigmaHQ release in use). Each line says *current*, *not checked*, or that a newer release is available. A button appears only when there is something to do: **Review update…** opens the existing review, the rule pack review in this box or Settings → Sigma rules with its preview, and nothing installs until you click Install. Expand the box for the rule pack details and **Check for updates**, **Install from file**, **Measure against this case** and **Roll back** ([Detection rule pack](advanced.md#detection-rule-pack)). Your browser remembers whether the box is open.

**Export to Timesketch** — push or download the full super-timeline (forensic timeline + raw
host-triage artifacts), alongside the existing Forensic Timeline export. Both push into the same
Timesketch sketch under separate timelines, so neither clobbers the other — see
[Integrations → Timesketch](integrations.md#timesketch). Timesketch requires a time per event, so
an **undated** row (an installed-app entry, a YARA hit with no clock) is left out of the file and
the push. The status line says how many — `2 undated row(s) left out` before a download starts,
`2 undated row(s) omitted` after a push. The rows stay in the Companion.

!!! info "Why events don't all reach the forensic timeline"
    Info-severity telemetry routes to the super-timeline only by default (the forensic timeline keeps Low+ graded signal) so synthesis isn't swamped by raw noise. Configure the floor via **Settings → General** (`DFIR_FORENSIC_MIN_SEVERITY`) globally, with a per-case override. Promoting an event always bypasses the gate, and IOCs are still extracted from every event regardless.

---

## False Positives (Excluded from Analysis)

Everything you have marked as a false positive or known-good. Shows findings, events, and IOCs with their exclusion reason and analyst attribution. Click any item to reinstate it. If someone else already reinstated it (another tab or a second analyst), the list refreshes and the status bar says "already un-marked" — nothing is logged and the conclusions are not marked out of date.

Marking an item asks for a **structured reason** (known-good tool / authorized test / detection misfire / duplicate / other) and offers ranked **"find similar items"** suggestions (shared MITRE technique, process, hash, asset, or IOCs) so the same recurring pattern can be dismissed in one pass — deterministic by default, or AI-assisted for less obvious matches. Marking a single IOC can also **one-click-promote** it to the global IOC whitelist so future imports auto-exclude it.

**What a mark on a finding covers.** A finding that a rule wrote (an auto-flagged finding, for example)
is hidden only by a mark with exactly its title. When another account, host or period has a rule finding
with the same wording plus more text, that finding stays in view, in the panel and in the report. In an
older case, a rule finding that was hidden only by part of its title comes back into view.

Two rule findings can have exactly the same title: for example, scripts that two accounts ran on one
server on two days. A mark covers only the finding you put it on, and the False Positives list shows
that finding's id beside the title. The other finding stays in view, and the AI is told the host, the
account and the time that the mark is about, and to assess the same wording elsewhere as usual. Three
things follow from this:

- If new evidence changes the marked finding (its id or its title), it comes back into view. Look at it
  again, and mark it again if it is still a false positive.
- A mark on a rule finding hides an AI finding only when the two titles are the same. A mark on a finding
  that the AI wrote is matched more loosely: it also hides other AI findings when one title contains the
  other.
- A mark made before this version has no finding id. It still covers every rule finding with that title.
  To narrow it, un-mark it and mark the finding again.

A SID and a name count as one account when a row in the forensic timeline records both together. A person's
process starts (by name) and scripts (by SID) can then be one finding, and a mark on it covers both. They stay
two when no row links them, or when that computer records the name with another SID or another domain.

The same script commands or C2 settings run by two accounts on one computer on one day are two findings,
when the log records the account. A row that names no account joins the finding of the only account that
ran the same script; with several accounts it gets its own finding. In the **similar items** list, a line
under each finding shows its id, time, host and account, so you can tell two findings with one title
apart before you tick them. If the finding's events are not loaded, the line shows the id and the day only.

**Preview before the mark is saved.** When you press **Confirm**, a short preview shows what the mark
will change before anything is saved:

- **Key questions that reopen** — their answer is cleared and they show "re-evaluate". An answer you
  applied from Watson is kept; the preview says the disagreement is recorded beside it.
- **Next steps that lose support** — they get the stale badge.
- **Hypotheses that change** — a hypothesis that rests on a marked event or IOC is flagged for review,
  and its status may change to unknown.
- **Also review — not changed automatically** — open hypotheses that cite a finding you are marking
  (they share an event or an IOC with it, or name it). The mark does not change these; review them
  yourself.

**Apply** saves the mark exactly as before. **Cancel** saves nothing: no marker, no Investigation Log
entry, no stale badge. A bulk mark shows one combined preview. The anomaly-spike "suppress" action and
the recurring-pattern "bulk-mark" in the import summary show the same preview. The preview uses the
same rules as the save, so it lists the same items.

**Learned patterns** — repeated reasoned dismissals of the same activity pattern accumulate into a per-case ledger. New activity resembling a repeatedly-dismissed pattern is surfaced here with lowered (not zero) confidence unless independently corroborated, and the case's prevalence baseline (how often each normalized activity pattern occurs across the timeline) gives rare events a selection seat over common noise during synthesis.

## Remediation Checks

Use this panel to find out if a threat came back after you removed it. Read how much data the
check could see before you decide.

**Step 1: Declare a boundary.** A boundary is your record of what you fixed. Enter these fields:

- **Host:** the computer name, for example `WS-042`.
- **Kind and Artifact:** the item you removed. It can be a path, hash, account, domain, IP,
  service, scheduled task, or registry key.
- **Remediated at:** the time you removed the threat (UTC).
- **Window (h):** the number of hours to watch. The range is 1 to 720. The default is 168 (one
  week).
- **Note:** optional text that says what you did.

A boundary does not change the case.

**Step 2: Verify now.** The check reads the forensic timeline and the super-timeline for that host
inside the window. It reports these facts:

- The host spellings it read, for example `WS-042` and `ws-042.corp.local`. It reads only
  spellings that the case holds. It reads a short name only when no other host shares it, or when
  a fleet record links the names. A short name that two fleet clients give to two different
  machines (for example `web` for `web.a.example.com` and `web.b.example.com`) links to neither:
  its evidence stays under the short name as a host of its own. When the case also holds evidence
  under a full name, Duplicate Hosts lists the short name against each full name until you merge
  or dismiss the pair. With two or more pairs pending, the panel also shows **Different hosts —
  all** and **Same host — merge all**. Merge all takes each short name that has exactly one full
  name in the case, and the confirm box lists the pairs. It skips a short name with two or more
  full names, also when you dismissed one of them. It never takes an address suggestion: decide
  each of those on its own row. The panel tells you how many pairs it left for you, and why.
  The pairs that put analysis on hold show first, even while an import is still running. Until
  the network-identity matches are checked, the panel shows **Still checking for
  network-identity matches…** and keeps the two all-pair buttons out of view.
- Each row that named the artifact. For each row, the check shows the match type:
    - `exact`.
    - `weak`. This applies to a path that matches on the file name only, to an account with no
      domain on one side, and to a mention in the description.
- What each row **is**:
    - *Activity*: a start, a logon, a flow, or a service, task, or registry event.
    - *Detection*: a claim from a scanner or sensor. It says the object was seen. It does not say
      when the object arrived.
    - *Presence record*: Amcache, ShimCache, or Prefetch. The time is not an execution time.
    - *Listing of an older object*: an MFT row for a file that is older than the boundary.
    - *Unclassified*: the check shows the row shape.
- The coverage for each source. For each telemetry family, the check shows if the case holds
  enough rows across the window. One process row in a week is *partial*. If a family that
  matters for the artifact is *partial* or *absent*, the check is **under-covered**.
- Warnings. The check tells you when any of these is true:
    - The read was truncated.
    - The window is still open.
    - The check skipped undated rows.
    - The super-timeline is at its retention cap, or removed rows at the cap earlier (the number is shown).
    - The stores changed during the read.
    - Clock alignment moved a row to the other side of the boundary.

Each check writes a receipt of these facts. A receipt never contains the text of a row. A receipt
becomes stale when either store changes later. The status then reads "recorded against older
data".

**Step 3: Record the status.** Choose one status, add a note, and select the check that you read:

- *Recurrence observed*: the threat came back.
- *Checked — not observed*: the check did not find it.
- *Insufficient coverage*: the data was not enough to decide.
- *Unreviewed*: you have not decided.

The tool never says "clean". Write an override note when you choose *checked — not observed* and
the check is truncated, still open, or under-covered. The note says why you still trust the
result. The sentence under every check is the rule: **the check lists what was seen and what was
covered; only you can say the foothold is gone.**

**Attach evidence.** A hit from the forensic timeline attaches by id. A hit from the
super-timeline goes into the case first (intent `remediation-check`). Then it attaches.

**Limits.** The check cannot do these things:

- Tell a late import of old history from a recurrence. Rows carry no import time. The check says
  so.
- Detect that a host was rebuilt.
- Re-check on its own, send an alert, isolate a host, or delete anything.

The report section is off in every template until you switch it on. It shows your status, the
receipt it names, and the attached rows.

## Campaign Scope

Start from an imported message (`.eml` / `.msg`) and see, per recipient and per host, what the
case establishes about its attachment — and what it does not.

**Recipients.** Every address in To and Cc is *addressed*. A `Delivered-To` header (unauthenticated
in an exported file) or the topmost `Received … for <address>` hop *indicates* delivery to that one
mailbox — the panel never says "delivered". An address a header indicates that is in neither To nor
Cc is listed as *indicated only*.

**Attachments.** Each attachment's digest is computed from its decoded MIME part; a hash that
merely appears in the message body is never an attachment's. A `.zip`'s digest is not its
member's. A `.msg` cannot be decoded and says *digest unavailable*.

**Hosts.** Every host with a row carrying an attachment's digest is listed with two axes:
*execution* — *observed* when a process start carries the digest, else *unknown*; *control* — every
Defender record whose own digest matches, with its disposition, in time order (a start followed
by a remediation is both). *Present* says a listing, presence or file row carried the digest. A
host is attributed to a recipient only when the outcome-bearing row itself names that recipient's
account exactly (the SMTP address or a UPN with a domain on both sides); a shared workstation, a
service account or SYSTEM leaves it *recipient not established*. A row that matches the attachment
by **name only** is a lead — a name is not identity — and draws no outcome. *Coverage* lists the
telemetry families the case holds for the host, so *unknown* reads with what was looked at.

**Messages.** Two messages are one instance only when Message-ID, sender and attachment digests
all agree; a message with no id is its own instance. Instances that share an attachment digest say
"N other message(s) carry one of these attachments" — a campaign link is never drawn from subject
or date alone.

**Bounds.** 200 messages, 500 recipients per message, 2,000 endpoint rows read per digest, 200
hosts, 20 evidence ids per cell; every unread count is shown, and an unread cell reads
*incomplete* — never *unknown*. **Hunt leads** are text to run in the hunt workbench; nothing here
contacts a recipient, collects a mailbox, or sends an attachment anywhere. The report section
renders the same tables. It is on in a fresh Standard template, off in the Executive Brief,
Technical Detail and Threat hunt summary, and off in templates saved before the section existed
until switched on.
## Web Data Exposure

Catch data leaving as a response to an incoming request — a dump staged under the web root and
fetched — without ever equating a request path with a file on your own.

**Declare a served location.** On web server host H, URL prefix P is served from local root R.
Virtual hosts, aliases and rewrites are server configuration the case does not hold, so nothing is
guessed: without a declaration the panel says a request path is not a file path. Options: a
virtual host (the mapping then applies only to rows that name it), index files (a directory
request maps only through them), a case policy (folded by default for a drive-letter root),
*public* (a download area or public backup — descriptive, see below), the relative paths you
confirm sensitive, and the sha256 of the sensitive document.

**Import the access log on that host.** A combined access log (Apache, nginx) names no server, so
import it with the web server declared as its host (the `assetHost` field of the import API, or an
`asset=<HOST>/` drop folder). Rows with no host are not read by this panel. An IIS log can name its
server, but only by the short name: declare the full name when the case uses it.

**Successful fetches of listed resources are brought up for you.** An access log grades a 200 as
Info, so it lands in the super-timeline only and this panel, which reads the forensic timeline,
would never see it. When you declare a served location — and again whenever an access log, or
file evidence under the declared root on that host, is imported on a case that has one — the declared host's successful fetches (2xx) of the resources this panel
lists (paths with file evidence under the root) are promoted into the forensic timeline at Low.
Each one carries `[served location: <host> <prefix>]`, and the case timeline gets a note saying how
many were promoted. Nothing else comes up: a request for a path with no file evidence, a directory
request, an error or a 304 stays in the super-timeline, so declaring `/` does not pull in ordinary
site traffic. At most 200 rows come up per declaration or import (one fetch of every resource
before a second of any); when that cap or a search limit left fetches behind, the location says
"promoted N of M" with the reason, and the next such import or a re-declaration brings up the rest.
Declaring the same location again, or importing again, promotes nothing twice. The order does not
matter: file evidence imported after the access log and the declaration brings up those fetches
when it is imported.

**What the rows establish, per resource under the root, stage by stage:**

- *suspected exposure* — a file/create or write row opens a version of the resource (with its
  digest when the row carries one), a delete closes it; an MFT or listing row is a point
  observation at its own time; Amcache / ShimCache are historical leads and place nothing in time.
- *retrieval requested* — an access-log request whose path maps through the location (the query is
  split before decoding; one decoding pass; an encoded separator, a NUL, a malformed escape or a
  `..` that escapes the root maps to nothing, counted by reason) while a version covered its time
  or an observation sits at it. A request before the file existed or after its deletion is
  *existence at request time not established*; a folded row spanning a boundary is *ambiguous*.
- *response size recorded* — what the server logged: a body-permitting method with 200 or 206 and
  a numeric positive size. It is the response's size, not the document's, and never client
  receipt. 304 / 204 / 1xx are bodiless; 4xx / 5xx are an error response whose size is the error
  page's; `-` is "size not recorded"; HEAD has no body.
- *corroborated disclosure* — a size recorded while the resource was confirmed sensitive by you or
  its covering version is the sensitive document by digest. A `.sql` extension, a 200, an
  unfamiliar client establish nothing.

Requests to paths under the prefix with no file evidence are leads. A public location's
unconfirmed resources are negative controls; a confirmed sensitive resource under a public root is
a surfaced conflict, never suppressed. Every reason says whether the read was complete (5,000 file
rows per location, 20,000 web rows per host); past that it reads *unknown*, never a negative. Gaps
are said: only web logs, only file rows, undated rows. A third-party leak report has no importer.
Nothing is fetched and no server is contacted. The report section renders the same table.
It is on in a fresh Standard template, off in the Executive Brief,
Technical Detail and Threat hunt summary, and off in templates saved before the section existed
until switched on.


## TLS Relationships

Certificate ↔ name ↔ client ↔ time across every upload and sensor in the case, as a graph and a
table. Each entry is one certificate, name, client certificate, JA3 or JA3S with the union of what
every sensor saw beside it; tap a node for the per-sensor, per-upload observations. Differences
between sensors are stated with both sides, never resolved; a cluster is a lead, never a
conclusion; a JA3/JA3S is a library signature; nothing here contacts observed infrastructure. See
[Importing → TLS relationships across uploads](importing.md#tls-relationships-across-uploads-the-dashboard-panel).

## Kerberoast Chain

Start from a service-ticket request and see what the case establishes about the service account
afterwards — without ever saying a password was cracked.

**What a request establishes.** A 4769 on a domain controller says the KDC issued (or refused) a
service ticket for the named service account to the requester, from a client address, encrypted
with a given type. RC4 (0x17 / 0x18) is an offline-cracking-compatible type; the record does not
say who chose it, and an AES ticket is not immune — an AES-only account is listed when the same
requester also holds an RC4 request. An issued AES ticket reads as issued (AES); the "refused, no
ticket was issued" wording appears only when the KDC refused every request. A machine account, `krbtgt`, and a service name in SPN or
UPN form are not joined, each by reason: the record does not carry the owning account.

**What a later row establishes.** A logon, an explicit-credential logon, a process start, a
service install or a share access where the *exact* account acts is a use of the account: the
short name must match and the realm must be compatible on both sides (the DC's domain, from its
FQDN, against the row's domain — `CORP` matches `corp.local`). A bare name is a *candidate* that
advances nothing; a different realm is another account. The SID, when the row carries one, is
shown. A share access that Windows refused is still a use, because the account signed in and tried
the share; its kind reads *share-access (refused)*.

**Stages, per service account:** *ticket requested* → *account used after* (a use after the
earliest RC4 request) → *first-seen-host use* (a use on a host the account was not seen on
before the request, in the available evidence — never "new"). A host with no rows of any kind
before the request has no baseline, and "first seen" is not said for it. The baseline lists the
hosts the account acted on before the request; with none it reads *no prior use observed in the
case*. A *same observed address* facet pairs a use whose source address equals a request's
client address, showing both observers and both raw strings — a shared address may be NAT, VPN
or VDI, so it is a relation between records, not the same endpoint.

Roasting-tool rows (Rubeus, GetUserSPNs, Invoke-Kerberoast) attach to an account only through
the requester's identity; otherwise they are leads — tool presence alone does not establish that
an attack ran. Whether a ticket was cracked is not in any row and is never said; a later use of
the account does not prove it. Every negative reason says whether the read was complete (500
ticket rows and 5,000 use rows per account). The report section renders the same tables.
It is on in a fresh Standard template, off in the Executive Brief,
Technical Detail and Threat hunt summary, and off in templates saved before the section existed
until switched on.


## Sensitive Access

Declare the files and folders that matter, then read what the object-access rows establish about
each object under them — without ever calling an access exfiltration.

**Declare a sensitive location.** An exact file or a folder, on one host or any host, with a note.
The declaration is classification: it says what matters, never what an object *is*. A filename
(`passwords.xlsx`, `board-minutes.docx`) is never a rule.

**What a 4663 establishes.** At that time on that host, a process (pid and image) in a logon
session, as an account, exercised the rights in the access mask on the object. The rights decode
by bit: `0x1` is *ReadData or ListDirectory* — the same bit for a file read and a folder listing,
and the record cannot tell which. It becomes a **data read** only when the object is evidenced as
a file at that time by the case's own file rows (a create / write, an MFT or listing row, with no
delete between). Writes, deletes, metadata and attribute rights are read as what they are. A 4656
is a *handle request*, never an access; a 5145 is a share object check, and it can be a denied one;
a Key object is not a document.

**Candidates, never established.** No object-access record carries a stable process or session
id. The **process instance** is a candidate when exactly one process-start row on the host has
that pid and image before the access with no other start of that pid between and no termination
row before the access; a pid reused with another image, two same-image starts with no
termination between, or an incomplete start read is *ambiguous*. The **logon session** is a
candidate when one 4624 with that logon id precedes the access on the host with no logoff and no
boot between.

**Stages, per object:** *access recorded* → *data read* → *read by candidate instance* →
*corroborated suspicious read* — only when the candidate's own process row or its session's
logon is graded High or above by the tagger. A host's findings never make a read suspicious; they
are shown as context.

**Three columns that never imply each other.** *Later archive create* and *later connection* list
rows by the same process GUID within 60 minutes after a data read — subsequent activity by that
process, never "staged" or "transferred". A *deletion candidate* is a 4660 with the same host,
pid, logon id and handle within five minutes of a DELETE access.

**Which handle rows reach the panel.** A 4656 or 4660 is graded Info on its own, so it stays in the
super-timeline. On import, the 4656 and 4660 that share host, pid, logon id and handle with a
DELETE access (access mask holds `0x10000`) from the same import are graded Low, and so reach the
forensic timeline: the last 4656 before the access, and each 4660 up to five minutes after it,
until the handle is opened or closed again (a reused handle value is not paired). Every other 4656
and 4660 stays Info. Each object access is kept as its own row by object, process, logon session,
handle and access mask; only an identical repeat is counted on one row.

**Collection shapes.** One candidate instance reading ten or more distinct evidenced files within
15 minutes — an indexer, a backup, an AV scan or a collection: the record does not say which,
and no image name is trusted to decide. The facet reads *indeterminate* when unread rows overlap
the window.

**Coverage, said.** Object-access rows elsewhere on a host are context, not coverage of a
location; a location with no access rows reads "no conclusion is available for this location and
interval" (audit policy, SACLs and collection continuity are not in the case). Bounds: 20,000
object-access rows per host, 50,000 process starts per host, 500 objects per location; every
unread count is said. The report section renders the same tables.
It is on in a fresh Standard template, off in the Executive Brief,
Technical Detail and Threat hunt summary, and off in templates saved before the section existed
until switched on.

## Data Leaving the Network

How much data left, from which host, to where — added up in code from the byte counters the case
already holds. No AI is involved, and every number opens the events behind it.

**Where the numbers come from.** Zeek `conn` logs, AWS, Azure and GCP flow logs, Microsoft Sentinel
`VMConnection`, nfdump exporter flows, SRUM network usage and rclone run summaries. Each importer
records its byte counters as numbers when it reads the record; a counter the record did not carry
(Zeek writes `-`) is left out, never read as 0. Rows imported before this version carry no counters
and are not counted: the panel says how many there are, and names the hosts whose only byte rows are
that old.

**What counts as leaving.** Bytes an internal address (RFC 1918, loopback, link-local, CGNAT, IPv6
unique-local) sent to an external one. When the outside opened the connection, the reply bytes are
what left. Traffic between two internal addresses is never counted; the host is listed as having
internal-only telemetry. A rejected or denied flow (AWS `REJECT`, Azure `D`, GCP `DROPPED`) carries
no bytes.

**The tables.**

- **External destinations** — the total per destination, the hosts that sent it, the sources, and
  the first and last time.
- **By host, process and destination** — one row per host, process or application, and destination.
  When two sources measured the same path (for example Zeek and a flow log), the larger single-source
  total is shown with each source's figure beside it; they are not added. Different hosts are added.
- **Volume with no recorded destination** — SRUM per-application totals and rclone run summaries.
  Neither records where the data went, and SRUM includes local-network traffic, so they are never
  added to a destination. SRUM hourly rows are summed per interval: two exports of one database that
  overlap count each hour once (the larger reading of that hour). With no host recorded, two
  databases are kept apart by the SRUM record id. For rclone, only the last cumulative `Transferred:`
  total of each run counts, and the summary does not say whether the run uploaded or downloaded.
- **Staged archives and the upload that followed** — the pairing the
  [exfiltration-correlation pass](advanced.md) made: an upload, and the host's earliest archive
  staging in the window before it. This is a time association; it does not show that the archive was uploaded.
- **Per host** — every host the case holds, with its bytes out or one of: *volume recorded with no
  destination*, *byte telemetry present; every destination it names is internal*, *volume unknown,
  its byte rows were imported before byte counting was added*, or **volume unknown, no byte telemetry
  imported**. A host is never shown as 0 B because nothing was imported for it.

**Opening a number.** Click any figure to list the events behind it (up to 50, with the true count).
A forensic-timeline event has a **jump** button. A super-timeline (raw) event is shown in the list;
search the Super-Timeline for its id to see the full row.

**Host names for network rows.** A network sensor or flow log records addresses, not host names. A
row is listed under a host name only when the case's logon evidence ties that address to exactly one
host at both ends of the observation; otherwise it stays under the address, and the per-host table
says that unmatched addresses may include a named host.

**Limits that travel with the numbers.** Volume is not content: the panel shows what left, not what
it was. GCP and sampled NetFlow counts are estimates from sampled packets (marked `~`). Only rows an
import kept are counted, and when the super-timeline has dropped rows at its size cap the panel says
so. A Zeek connection imported in two overlapping files is counted once (imports made before this
release excepted); importing the same file again counts it once. Broadcast and multicast traffic is never counted,
and a flow record that did not record the outbound direction adds nothing (the panel says how many).

**Reads the super-timeline, feeds no AI.** Most byte rows are graded Info and live only in the
super-timeline, so the panel reads them there, like Host Scope. Nothing it reads is sent to a model.

**Report section.** "Data leaving the network" renders the same tables, with the report's scope
window and false-positive marks applied (raw rows are checked against the window at their recorded
time; clock-skew alignment is not applied to them). It is on in a fresh Standard template and in Technical
Detail, off in the Executive Brief and in saved templates until switched on.

**Views.** Shown in the Analyst, Lead, Executive, Report and Deep-Dive views.

