# Case Management

## Creating a Case

Toolbar → **+ New case**. Fill in Case ID, name, and investigator.

**Main evidence source** (optional, under the servers picker) sets the query language for hunts
before any evidence arrives. Leave it on **Automatic (from evidence)** and the companion picks the
source from the imported files, as before. Pick a source (for example **Splunk**) or **Mixed (per
finding)** and the case starts with that choice. The Suggested Fleet Hunts panel and the playbook
hunt button then use its language at once. Change it later with the **Change main source**
dropdown in the Suggested Fleet Hunts panel. See
[Dashboard → Suggested Fleet Hunts](dashboard.md).

**Case password** (optional, at the bottom of the dialog) creates the case already locked. Type it
twice; nothing is created until both match and the password has at least 6 characters. Leave it
blank for no password. The case is locked from the first moment. Your browser opens it unlocked for
this session only, because you just typed the password; close the browser and you are asked for it
like anyone else. Change or remove it later with
**☰ Case lifecycle → 🔒 Password…** (see [Case Password Protection](#case-password-protection)).

Cases live in the `cases/` folder (location configured by `DFIR_CASES_ROOT`).

Only one Companion server can use a cases folder at a time. A second server started on the same
folder stops at startup with "one DFIR Companion server per cases folder", the folder path and the
process that already uses it. Two servers on one folder would mark each other's running imports as
interrupted and import drop-folder files twice. To run a second server, give it its own
`DFIR_CASES_ROOT`. A server that crashed does not block a restart: its leftover lock is detected and
replaced at the next start.

## Opening a Case

The toolbar box lists cases by **name**. Pick one and press **Connect** (or Enter). The box shows
the open case's name; the case id stays in the page URL (`?caseId=`) and in every export. Two
cases with the same name are listed as `name (id)`. Password-protected cases carry a 🔒 prefix
and archived ones an `[Archived]` prefix, the latter only when the archive toggle beside the box
is on. Typing a name that matches no case creates a case with that text as its id.

## Incident Types

The **Incident type** dropdown on the New case dialog pre-configures the investigation for a
recurring incident pattern, so the first thirty minutes are not spent rebuilding the same checklist
under pressure. Nine types ship built in:

| Type | Type |
|---|---|
| Ransomware | Insider Threat |
| BEC / Email Compromise | Cloud Compromise |
| Data Exfiltration | Web App Intrusion |
| Network Intrusion | Malware Outbreak |
| Threat hunt (proactive) | |

Picking one seeds the case with:

- **Key questions** tailored to the incident — a BEC case asks about inbox rules and OAuth grants; a
  ransomware case asks about VSS deletion and double extortion.
- **Recommended next steps**, priority-ordered, each with its rationale and where to look.
- **Expected findings** as open *confirm or deny* questions, badged `[type-seed]`, so you work
  through what this incident type usually involves instead of starting from a blank page. Dismiss any
  that don't apply.
- **A collection plan** — the evidence this incident type calls for, in order, shown in its own
  dashboard panel. Each item ticks itself off once matching evidence is imported, whichever tool
  produced it, so "Windows event logs" is satisfied by Chainsaw, Hayabusa, or raw event logs alike.
  Mark an item *N/A* when your environment can't provide it (no EDR, no badge system) and it stops
  being proposed.
- **AI framing** — synthesis is told which incident type this is, so it prioritizes the relevant
  ATT&CK techniques. This is prompt context only; it never appears in your report.

The dropdown also lists any **templates you saved yourself** (Case lifecycle → Save as template).

!!! tip "Changing your mind"
    Re-picking a type from the API (`POST /cases/<id>/incident-type`) *merges* — your own questions
    and answers survive, and nothing is duplicated. Send `{"replace": true}` to start that case's
    questions over from the new type.

### Custom incident types

Drop a `.json` file into the `incident-types/` folder beside your cases root and it appears in the
dropdown, marked ★. Copy any built-in from `companion/data/incident-types/` as a starting point and
edit the questions, next steps, and expected findings for how your organization actually runs that
incident. A file with a broken definition is skipped rather than breaking the dropdown, and a custom
file cannot override a built-in type of the same name.

## Switching Between Cases

The case selector dropdown (top-left of dashboard) lists all cases, newest first. Select one to load it.

When you type in the case box, the dashboard switches case only when the text names a listed case. A new case id takes effect when you leave the box or press Enter.

Hover the case box to see the full case name and case id. The open case is marked **● Current** in the list.

## Case Lifecycle

Each case has a status: **Open** or **Closed**.

Toolbar **☰ Case lifecycle** menu lets you:

- **Close** a case (marks it inactive)
- **Archive** a case — packages it as a ZIP with a SHA-256 manifest. Close the case first: an open
  case cannot be archived, and the archive is refused with "case … is still open — close it first,
  then archive it". If someone reopens the case while the ZIP is being built, the ZIP is still
  saved, but the case stays open in the case list and the archive reports "was reopened while its
  archive was being built". When it finishes, the status line shows where the ZIP file was saved (in the cases
  folder). See [ZIP Case Archive](#zip-case-archive-restore) to bring it back.
- **Restore** an archived case — puts it back in the case list. A restored case always comes back
  **Closed**. This includes a case that an older version archived while it was open. Use
  **Reopen case** to change it.
- **🔒 Password…** — set, change, or remove a password on this case (see below)
- **🗑️ Delete…** a case — permanently removes the case's directory (see below)

**What a closed or archived case still accepts.** A closed or archived case is the record you hand
over, so it stays as it was when you closed it. Anything that would change it is refused with
"Case … is closed — reopen it before …" (or "archived — restore it before …"). New actions are
refused too, unless they are on the short list below.

- Opening it changes nothing. The playbook and the coach card show the saved tasks; new tasks are
  not added until you reopen the case.
- Closing or archiving stops a synthesis, a deep pass, an enrichment or a second look that is still running, so its
  results do not land in the closed case. A running import still finishes and is recorded.
  A second look closed while it writes its promoted rows keeps those rows, but does not
  re-synthesize: the conclusions are marked out of date. A rule-update re-scan finishes the file
  whose tool is already running and does not start the next file. A deep pass that Close stopped
  answers "The case was closed or archived while the deep pass ran, so its result was discarded"
  and leaves no "deep pass … CANCELLED" line in the activity log; a deep pass you cancel yourself
  still logs that line.
- Closing or archiving also stops a second opinion, a missed-evidence review, a containment check,
  a narrative generation or a Watson answer that is still running. Its result is discarded: the button answers "The case was
  closed or archived while the … ran, so its result was discarded", and Watson's chat shows that it
  stopped because the case was closed. Reopen the case and run it again. A model that already
  answered may still show its cost on the AI cost line.
- Refused: new evidence and imports, re-running the content tagger, a Sigma re-grade or a hunt
  re-grade, applying the IOC whitelist or NSRL, applying a second opinion, promoting from the
  super-timeline, merging hosts,
  restoring a state backup, host-scope decisions, the correlation profile, false-positive marks, the
  scope window, source trust, tags and stars, notebook entries, comments and pinned findings, and
  messages to Watson (its chat stays readable; `/dfir ask` gets the same refusal). Reopen (or
  restore) the case to change any of them.
- Still accepted:
    - Reopen, close, archive, restore, delete and the encrypted export.
    - Case password, unlock and "forget this browser's unlock". Removing a push key. Checking,
      detaching or removing the case's cloud credentials.
    - Reports and pushes to IRIS, Timesketch, MISP, Notion, ClickUp, Jira and ServiceNow.
    - Questions and summaries that save nothing: the view and executive summaries, the
      remediation plan, the hypothesis review, hunt and memory suggestions, super-timeline hunt
      searches, rule previews and dry runs, and custody verification.
    - Stopping work that is already running: cancelling a hunt search, stopping a live monitor,
      discarding an MCP preview, and checking on or cancelling a Velociraptor hunt that was
      launched before the close. A closed or archived case can stop such a hunt, or stop tracking
      it, but it cannot delete the hunt and its results from Velociraptor.
    - A hunt that was launched before the close is not collected while the case is closed: its
      results stay on the Velociraptor server and nothing is imported. When you reopen the case,
      the companion checks the hunt again and collects it once it has finished.
    - A live monitor is paused while the case is closed or archived: nothing is read from
      Velociraptor or imported. When you reopen the case it picks up from where it stopped and
      collects the events that arrived while the case was closed.
    - A SO-CRATES analysis that was submitted before the close is held while the case is closed:
      its results stay on the SO-CRATES server and nothing is imported. The import status line shows
      "SO-CRATES: analyzing (held: case closed)". When you reopen the case, the companion checks the analysis
      again and imports its results. An import that had already started when you closed the case
      still finishes.
- If the companion stops in the middle of an archive or a restore, the case folder and its status
  can disagree. At the next start, the companion puts such a case back in the archived state, so
  **Restore** works on it again.

If the cases folder is running low on disk space, a warning strip appears along the bottom edge
of the dashboard. It covers the page instead of pushing it down, so nothing moves under your
pointer while a case loads. Click **✕** to hide it for this session.

## Case Password Protection

**☰ Case lifecycle → 🔒 Password…** sets a password on a case: opening it in the dashboard then
requires that password. You type the new password twice; the dialog saves nothing until both
match, because a forgotten password has no reset flow. A **"remember on this computer"** checkbox skips the prompt on later visits
from the same browser; leave it unchecked and the case re-locks the moment you switch away, refresh,
or close the tab.

Enforced server-side — an unlock cookie gates every `/cases/:id/*` route, not just a UI prompt. That
includes adding evidence: an import into a locked case needs the unlock or the case password. The
Jobs list also leaves out a locked case's jobs until this browser has unlocked it.

The capture extension shows a **Case password** field when you pick a locked case. Type the password
once and press **Check**. The extension keeps it in memory until the browser closes, and screenshots
and console pushes then go in as normal. Without the password, screenshots are not thrown away: they
wait in the extension, and the toolbar badge turns amber with a count ("Case is locked — 12 captures
waiting for the case password"). The badge stays amber after you switch to another case, and the
message then names the locked case. They upload after you select that case and enter its password —
the extension retries waiting screenshots on its own about once a minute, and at browser start, so
you do not have to take another capture. A
wrong password is tried only once, so the extension cannot lock you out of your own case. Webhooks
that use a push key keep working on a locked case. Setting or changing a password does not auto-unlock the browser that set it;
you're prompted for it straight away, the same as anyone else. A dashboard or present/mobile view that
meets a locked case asks for the password (or says the case is password-protected); it never sends
you to a sign-in page. Pressing **Cancel** on that prompt for the case you have open closes the case: the dashboard reloads with nothing loaded, the picker keeps the case's name, and **Connect** asks for the password again. Cancelling the prompt for a case you were switching to keeps the case you were on. Leaving a case you unlocked without "remember" forgets the unlock in this browser only. To shut out every browser that has unlocked the case, including one that saved a copy of the unlock, change the password. Dashboards that already have the case open are disconnected at once. **Remove password** is only available when the case is
currently unlocked and has a password set.

!!! warning "A damaged case file is not a locked case"
    If a case's `case.json` is empty or cut short (for example after a crash or a sync conflict),
    the case is left out of the case list and opening it answers **"case.json is damaged or
    unreadable"** instead of a password prompt. The server log names the damaged file. Restore
    `case.json` from a backup or a ZIP case archive; the case's evidence folders are not touched.

    A damaged file inside the case's `state/` folder works the same way. If the case database
    (`investigation.sqlite`) or a side file such as `comments.json`, `notebook.json` or
    `hypotheses.json` cannot be read, the panel that needs it, the handoff brief, a manual event,
    an import job, the super-timeline and its Timesketch download, Host Scope, the login graph and
    Sigma coverage all say **"Case "…": state/<file> is damaged and could not be read"**, naming
    the file to restore, instead of a raw parser error. The same holds for a damaged
    `clock-skew.json` (opening the case names it), `forensic-gate.json` (the forensic severity cut),
    `synth-meta.json`, `playbook.json`, `asset-overrides.json` and `correlation-profile.json`.

## Permanently Deleting a Case

**☰ Case lifecycle → 🗑️ Delete…** removes a case's directory for good — this cannot be undone. The
dialog offers an optional ZIP/encrypted archive taken first, so you can keep an off-disk copy before
the case is wiped. With the encrypted archive, a copy of the `.dfircase` file is first saved in the
cases folder on the server (next to where the ZIP archive goes), and only then is the case deleted —
so a download that fails or a tab closed too early cannot lose the case. The dialog tells you the
path of that copy; it is protected by the same password, and you delete it by hand when you no
longer need it. A saved copy is never replaced: if a file with the same name is already there (for
example, from an earlier delete of a case with the same ID and name), the new copy gets a number,
such as `<caseId> - <case name> (2).dfircase`, and the dialog shows that path; to get the case back from it, use **Import case → Encrypted case archive (.dfircase)**.
If the server cannot save that copy, nothing is deleted. Guardrails: it refuses to touch a directory that isn't a real case, and it won't
delete an already-archived case's live folder out from under its archive. While an archive or an
encrypted export of the case is still being built, Delete and Restore are refused with "an import or
an archive in progress — try again" until it finishes.

If the server stops in the middle of a delete (a crash or a forced kill while a large case is being
removed), the case is already gone from the case list, and its remaining files sit in the hidden
`.deleting` folder inside the cases folder. The next server start removes them and finishes the
delete, including the cleanup of what belonged to the case outside its folder (team roles,
background jobs, the server-set link, chat bindings). A server that stops after the files are gone
but before that cleanup ran also finishes it at the next start. A case folder that has files but no `case.json` (left by an interrupted delete on a version
before this behaviour) is not removed: the server log names its path at startup, so you can check
it and delete it by hand.

## ZIP Case Archive (Restore)

**Archive to ZIP** writes `<caseId> - <case name> (no password).zip` into the cases folder (just
`<caseId> (no password).zip` when the case has no separate name). A very long case name is
shortened in the file name only; the case keeps its full name. Characters that are not safe in a
file name become `_` in the file name only. These include the right-to-left override and the other
text-direction controls, which can make a name show reversed. The same rule applies to the
`.dfircase` export name. An existing ZIP is never replaced:
if that name is taken, the new ZIP is named `<caseId> - <case name> (no password) (2).zip` (then
`(3)`, and so on). The case must be
closed first. The ZIP holds one
`<caseId>/` folder with every case file, plus `<caseId>/archive-manifest.json`. The manifest lists
the SHA-256 hash and size of each file. The ZIP has no password.

**Import it:** toolbar → **Import case → ZIP case archive (.zip)**. Pick the file. It restores as a
new case. The import checks the archive before it writes anything:

- Every file must sit inside one case folder, and no path may leave that folder.
- The folder name, the manifest's case ID and `case.json` must name the same case.
- When the manifest is present, every file must match its SHA-256 hash and size. A changed, extra or
  missing file stops the import. A damaged manifest also stops it.
- When the manifest is missing, the import still runs. The result line says
  **"no archive manifest, hashes not verified"**.

If the case ID already exists, you are asked for a different case ID. The result line shows the event,
finding and IOC counts, and whether the hashes were verified.

A few filenames cannot go into a ZIP unchanged (for example, names Windows refuses). The archive
stores those under a portable name, and the manifest records the original name as `originalPath`.
The import keeps the portable name. The `.dfircase` import does the same.

**Restore by hand** (no dashboard):

1. Extract the `<caseId>/` folder from the ZIP into the cases folder.
2. Compare each file with its SHA-256 value in `<caseId>/archive-manifest.json`.
3. Delete `archive-manifest.json` from the case folder. It is not a case file.
4. Refresh the case list in the dashboard.

## Encrypted Case Archive (Export / Import)

**Export archive:** toolbar → **☰ Case lifecycle → Archive (encrypted)…** (or the prompt that follows **Close case**). Enter a password (min 8 characters). Produces a single `.dfircase` file containing the ENTIRE case — findings, timeline, IOCs, MITRE, playbook, analyst notes, tags, AND screenshots/raw evidence — encrypted with AES-256-GCM. Only openable via another DFIR Companion's Import.

You can export an open case. If you also select **Remove this case from the active list**, that is an
archive, so the case must be closed first.

**Import archive:** toolbar → **Import case → Encrypted case archive (.dfircase)**. Restores as a new case. If the Case ID already exists you get a conflict warning.

**If the archive was exported by v0.31.0–v0.33.0**, the import warns you that it used an older, weaker key derivation. Export the case again afterwards to upgrade the file to the current encryption. See [SECURITY.md](https://github.com/hasamba/DFIR-Companion/blob/master/SECURITY.md) for the detail.

!!! info "What's in the archive"
    Everything under the case directory travels with the export — screenshots, raw imported artifact files, and all analyst decisions. The AI configuration (keys) is never included — keys live in `.env` and never enter the case directory. The recipient's copy inherits settings like external-enrichment opt-in as they were on the exporting machine, since the archive is a verbatim copy.
