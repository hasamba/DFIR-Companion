# Reports & Exports

## Report Formats

Click **Export** in the toolbar to see all options:

| Format | Description |
|--------|-------------|
| **Word (.docx)** | Full formatted report with cover page, table of contents, findings, timeline, IOCs, MITRE matrix, attacker path, countermeasures. It carries the same sections as the Markdown report: the Chain of Custody appendix, Analyst Notebook, Hypotheses, Playbook, open second-look leads, lateral-movement chains (dismissed ones left out), your asset renames, the compliance framework filter and the tagger rules list |
| **HTML** | Same content as Word, rendered in the browser — printable. It follows the compliance framework filter, lists the open second-look leads, leaves out dismissed lateral-movement chains, shows the coverage and model-performance footnotes when those settings are on, and draws the asset graph with your asset renames. The Save-as-PDF view carries the same; the redacted package's HTML does too, without the two footnotes |
| **Markdown** | Plain text report |
| **CSV** | IOC export (all indicators with enrichment verdicts and sources) |
| **IOC block-list** | Plain TXT, CSV, or STIX indicators — ready to load into a firewall or SIEM |
| **Presentation deck** | Slide-by-slide offline HTML file (see below) |
| **Encrypted case archive** | Password-protected archive of the ENTIRE case, evidence included |
| **Redacted case package** | The full case with anonymized AI input — shareable for model debugging without exposing evidence |

Generating a report also writes `custody-manifest.json` beside it, and the encrypted case archive
carries one inside — a signed record of every artifact's chain of custody. See
[Chain of Custody](chain-of-custody.md).

### Indicators are defanged, and the export checks itself

Every human-readable export — the HTML, Markdown and Word reports, the interactive HTML report and
the presentation deck — renders indicators inert (`hxxp://evil[.]example`, `203[.]0[.]113[.]9`) so a
reader cannot click through to attacker infrastructure. Inside a link, an IP address or a case
domain in the path or query is defanged too — for example the looked-up IP in a VirusTotal
screenshot's address (`hxxps://www[.]virustotal[.]com/gui/ip-address/203[.]0[.]113[.]9`). The rest
of the path, such as file names, is left as it was. Machine exports (CSV, STIX, JSON, the IOC
block-list, case archives) keep the live values because the tools that read them match on them.

A value that hides a right-to-left override or another bidirectional control character (a
masqueraded name such as `invoice<RLO>xcod.scr`) shows the character as a visible `<RLO>`-style
marker in every report. A STIX bundle (the full case export and the STIX block-list) does the same
in each indicator's name and description, and the description adds one line saying the value holds
such characters. The indicator's detection pattern keeps the exact original value, so it still
matches the real file or process.

The Word report only makes a link clickable when it points to a full `http://`, `https://` or
`mailto:` address. A link written into evidence or AI text with any other target — `javascript:`,
`file:`, a `\\server\share` path, a relative path — shows its text as plain words, with nothing to
click. The HTML report applies the same rule to links and to images, so a saved report opened from
disk never links to or loads a `//server/share` or `\\server\share` target.

Before one of those files is handed over, the Companion checks the finished file against the case's
own recorded indicators and evidence text. If a live indicator or an unescaped piece of evidence
made it through — an exporter defect, not something you did — the export still ships, with a
warning in three places: a banner at the top of the document itself, a line on the case activity
log, and the report status line in the dashboard. Fix the cause and regenerate before the file
leaves the team.

### IOC block-list

The block-list is an acting export: a firewall or SIEM will block what it lists. Four filters
are always applied, whatever the dialog options say:

- **Scope** — an indicator cited only by findings outside the investigation scope is left out.
- **False-positive** — indicators you marked legitimate are left out.
- **Retired** — a finding you retired in the Intel Retirement Review keeps its own IOCs off the
  list (an IOC another, non-retired finding relates stays).
- **Client-reported** — a value read from a header the sender controls (an email's
  `X-Originating-IP`) is a claim, not an observation. It is left out whatever the intel verdict
  says, so a forged header can never put a real address on a block-list.

The TXT header names the applied filters on its `# Filters:` line. The minimum severity and
the IOC types are yours to choose in the dialog.

The dialog shows how many IOCs match your filters, and why the others are left out — for example,
below the minimum severity, or no usable threat-intel verdict. An IOC that was never enriched, or
whose verdict expired or was revoked, counts as Info. Run enrichment, then export again. The TXT
header records the same count on a `# Matched N of M IOCs` line, with one line per reason.
When the count is 0, the three download buttons are off and the dialog stays open, so you cannot
send a header-only file by mistake. Widen the filters to turn them back on.

---

## Report Customisation

**Settings → Report Templates** lets you:

- Change the cover title, subtitle, running header/footer
- Set an accent colour
- Show/hide the company logo and name
- Reorder or disable report sections

Multiple templates can be saved (e.g. "Executive" with fewer sections vs. "Technical" with full detail). Assign a template per case.

---

## What's in the Report

1. Cover page (title, date, classification, investigator)
2. Executive summary (AI-generated or analyst-written)
3. Investigation narrative (attacker path, written prose)
4. Forensic timeline (with severity colour coding). An event that a later merge rewrote ends its Event cell with a note: `[changed after first recorded: N changes, latest <time> by <source>; first recorded as "<text>"; first severity <level>]`. See [Dashboard → Changed After First Recorded](dashboard.md#changed-after-first-recorded). The forensic-timeline CSV has the same note in its last column, `revisions`. That cell is empty for a row that never changed.
5. Findings (each with evidence and MITRE techniques)
6. MITRE ATT&CK coverage matrix
7. IOCs (all indicators, with enrichment verdicts)
8. Compromised assets
9. Attack phases
10. Adversary hints
11. Recommended mitigations (ATT&CK M-codes)
12. D3FEND countermeasures
13. Customer exposure results
14. Geographic IP data
15. Key investigative questions
16. Response playbook
17. Case details (analyst-authored sections: BIA, recommendations, glossary)
18. Attacker Sessions — the timeline re-threaded as per-host chapters (see [Dashboard → Attacker Sessions](dashboard.md#attacker-sessions)); included in the Standard and Technical Detail templates, left out of the Executive Brief as operator-level detail
19. Compliance Impact — control failures and regulatory notification obligations for confirmed findings, with the same "not legal advice" disclaimer and framework editions as the dashboard panel (see [Dashboard → Compliance Impact](dashboard.md#compliance-impact))
20. Handoff Brief — what the case holds, what is open, what to check next, and the outgoing analyst's Handoff notes from the notebook (see [Dashboard → Handoff Brief](dashboard.md#handoff-brief)); opt-in everywhere — the Technical Detail template switches it on, the Standard and Executive templates never carry it

21. AWS account weaknesses — what the imported CloudTrail records prove about each account's hygiene (root sign-in without MFA, root used for routine management, buckets with no Object Lock, S3 data events off before the selector change), each item citing its record by eventID and time, with the limits stated beside it (see [Dashboard → Account weaknesses (AWS)](dashboard.md#account-weaknesses-aws)). Included in the Standard and Technical Detail templates, left out of the Executive Brief, and off in a template you saved before this section existed. A case with no CloudTrail import has no such section

22. Threat hunt summary — for a [threat-hunt case](threat-hunting.md#threat-hunt-mode-proactive-hunts): scope (hosts targeted versus hosts that answered, the hunts run, the time window), the verdict qualified by coverage (no compromise found / anomalies need follow-up / compromise suspected), policy violations, new, rare and flagged-download items with their hosts, items still waiting for the client's confirmation with their age, and the comparison with the last comparable hunt (it says plainly when there is nothing to compare). Opt-in everywhere; the built-in **Threat hunt summary** template carries it straight after the executive summary and leaves out the incident chapters. A hunt case defaults to that template.

23. AI Agent Forensics — each AI Agent Forensics run of the case: the runs launched in the case, and the sweeps filed into it with **Add to case**. For each run it shows the same report as the run's own `.md` download in the AI Agent Forensics panel: the rule version and options, what was found on each endpoint (AI tools, MCP servers, credential stores, coverage), the hits with their redacted matched text, the file hash and the preserved-copy hash with the hash check and its caveat, the Sigma coverage per rule and endpoint, the rules not run and why, and the sensitive-run and provisional-grade notes. It also says when a run's results are incomplete, when an endpoint was skipped or the hunt did not start on it, and when a sweep's results were read again after it was filed. The section is each run's own record: the case's scope, clock-skew alignment and false-positive marks apply to the timeline and findings, not to it. At most 500 hits per run are shown; the run's own download lists every hit. The case keeps a copy of each filed sweep's run report (without the raw result rows) from the moment you press **Add to case**, and updates it each time the sweep's results are read again while the sweep is kept, so the run stays in the section after the sweep itself is removed; the case keeps the copies of its latest 50 filings. A sweep filed before this version has no copy and shows only while it is kept (the newest 20 sweeps). A case keeps its newest 20 runs of its own; the hits a sweep filed stay in the case timeline either way. The matched text is in the Markdown, HTML and Word reports and the JSON state export only: the AI never reads it, the redacted export package leaves the section out, and no push (IRIS, Timesketch, MISP, Notion) sends it. Included in the Standard and Technical Detail templates, left out of the Executive Brief and the Threat hunt summary, and off in a template you saved before this section existed. A case with no run has no such section

24. Data leaving the network — bytes out per host, process and external destination, added up from the imported byte counters, with the report's scope window and false-positive marks applied (see [Dashboard → Data Leaving the Network](dashboard.md#data-leaving-the-network)). On in a fresh Standard template and in Technical Detail, off in the Executive Brief and in saved templates until switched on

Sections are enabled/disabled per template — see **Report Customisation** above.

### Who wrote each finding

Each finding in the Markdown, HTML and Word reports, the interactive HTML report and the Executive Incident Brief of a release pack carries an origin label:

- **Rule-based** — a deterministic check wrote it (an uncovered High/Critical row, a log silence, activity waves, a Defender record followed by a start of the same file, commands or C2 settings in a logged script).
- **AI synthesis** — an AI model wrote it: synthesis, screenshot analysis or the MCP agent.
- **Watson (analyst-approved)** — Watson proposed it and an analyst applied it.
- **Watson (Auto mode)** — Watson applied it by itself in Auto mode. It is never called analyst-approved, and its line reads "Added by Watson in Auto mode, without asking".

A finding the case cannot prove the author of has no label: a rule-based finding an AI run rewrote, a rule-based finding that repeats text an AI read from a screenshot or the MCP agent wrote, a finding adopted from a second opinion, and rule-based findings saved before this version. The label is worked out when the report is made, so it also applies to older cases.

When the report shows its findings section and at least one finding in it was made by AI (synthesis or Watson), the disclaimer (section 1.3) and the interactive HTML report also say: "Findings marked AI synthesis were produced with AI assistance." A case with rule-based findings only does not get that sentence.

---

## AI-Generated Executive Summary

Click **✨ Generate executive summary** (in Case Details → Executive Summary field). One AI call produces a non-technical summary suitable for management.

## AI-Generated Narrative

Click **✨ Generate narrative**. Produces a flowing prose description of the incident suitable for the "Investigation Narrative" report section.

---

## Presentation Mode

A read-only, step-through slide deck for handoff briefings and executive walkthroughs.

**Open:** toolbar → **▶ Present** (opens in a new tab).

**Export offline:** Export → Presentation deck. Produces a self-contained HTML file that works with no server.

### What's in the Deck

1. **Cover slide** — case title, date, classification
2. **Summary slide** — narrative and attack path
3. **Finding slides** — one per finding, worst first (severity, description, asset, ATT&CK, supporting IOCs)
4. **Timeline event slides** — one per event, chronological (timestamp, source, description, supporting IOCs, screenshot thumbnail)

### Navigation

| Action | Key |
|--------|-----|
| Next slide | → or Space |
| Previous slide | ← |
| First slide | Home |
| Last slide | End |
| Fullscreen | F (or browser fullscreen button) |
| Auto-advance | **Auto** checkbox in controls. Set the seconds per slide beside it (default 8, minimum 2). After the last slide it goes back to the first and keeps looping. |

### Severity Filter

The deck opens with **All** severities. Choose a minimum in the deck's own **Severity** selector (Low+, Medium+, High+, Critical) — only findings/events at or above that level are shown. Useful for an executive deck (High+ or Critical) vs. a technical deck (everything). The deck's **⬇ Standalone HTML** button exports with the severity you selected; **Export → Presentation deck** on the dashboard always includes every severity.

!!! tip
    The deck inherits the **report template** branding (accent colour, cover title, company name) of the current case.
