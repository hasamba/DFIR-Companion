# What Each AI Run Sees

Every model-backed action in DFIR Companion, and the two questions that decide whether you
can trust its output: **what is it allowed to read**, and **does it change your case record**.

Of the 27 runs, **12 change your case record** and **5 of those can run
without anyone pressing anything**. 5 are allowed to read the raw archive.

Read with the [AI Analysis](ai-analysis.md) page, which explains what each run is *for*. This one
answers a narrower question: what it is allowed to see, and what it does to your case.

## At a glance

| Run | Trigger | Reads | Changes your record | Model calls |
|---|---|---|---|---|
| **Synthesis** | automatic + button | forensic timeline | **yes** | 2 per real run — synthesis, then finding-tasks |
| **Deep pass** | you press it | forensic timeline | **yes** | 1–30 observe calls, then a forced synthesis — scales with the case |
| **Second look** | you press it | raw archive | **yes** | **Zero** for the search itself — it is keyword matching. 2 if you let it re-synthesise. |
| **Second opinion** | you press it | forensic timeline | **yes** | up to 4 |
| **Explain event** | you press it | raw archive | **yes** | 1 |
| **Starred report** | you press it | raw archive | **yes** | 1 |
| **Narrative** | you press it | forensic timeline | **yes** | 1 |
| **Import extraction (CSV)** | automatic | the imported file | **yes** | 1 per batch — scales with the file |
| **Import extraction (logs)** | automatic | the imported file | **yes** | 1 per batch |
| **Screenshot extraction** | automatic | the imported file | **yes** | 1 per batch |
| **Finding → task** | automatic | findings | **yes** | 1 per synthesis, or 0 |
| **Investigate (MCP agent)** | you press it | anything it chooses | **yes** | an autonomous loop — cost is unbounded in advance |
| **Missed evidence review** | you press it | raw archive | no | one per 40 rows — scales, about 50 calls per 2,000 rows |
| **View summary** | you press it | raw archive | no | 1 |
| **Watson message** | you send it | forensic timeline | only what you apply (the first message adds the six standard questions) | 1, or 2 with a paste search |
| **Executive summary** | you press it | forensic timeline | no | 1 |
| **Remediation plan** | you press it | findings | no | 1 |
| **Hypothesis review** | you press it | forensic timeline | no | 1, or 0 when nothing is open |
| **Hypothesize gaps** | you press it | forensic timeline | no | 1 for all gaps, or 0 |
| **Suggest hunts** | you press it | forensic timeline | no | 1, or 0 with nothing to pivot on |
| **Playbook hunts** | you press it | forensic timeline | no | 1 for the whole playbook |
| **Technique hunt** | you press it | barely any case data | no | 1 |
| **Query translation** | you press it | barely any case data | no | 1 for all platforms |
| **Memory next steps** | you press it | forensic timeline | no | 1, or 0 without memory evidence |
| **Suggest tagger rule** | you press it | barely any case data | no | 1 |
| **Ask AI for similar** | you press it | findings | no | 1 |
| **Session summary** | you press it | forensic timeline | no | 1 |

## Runs that change your case record

These rewrite your evidence, your findings or your tasks. Read the limitation on each one before you rely on its output.

### Synthesis

**Where.** AI Re-synthesize — automatic + button.

**Sees.** A stratified *sample* of the forensic timeline — all Critical and High, the earliest events, an even time spread, a rarity bias. On a cloud audit timeline (Microsoft 365 / Entra / Exchange, AWS CloudTrail, GCP audit, Azure Activity log), up to 12% of the cap goes to one row for each distinct operation no other seat shows, such as the one `Set-Mailbox` or `New-InboxRule` among hundreds of consent rows. When Critical and High rows alone overflow the cap, those seats come only from repeats of one operation, never from the earliest rows. Operations that still got no row are listed as "N cloud operations not sent to the AI" in the coverage line. When one operation has both successful and failed rows, the AI sees at least one of each, and each of its rows says how many succeeded and how many failed. When the case has a busiest period of suspicious activity, its Medium rows also take seats ahead of older or later Low rows, and any that still do not fit are listed per host ("N Medium rows from the busiest period not sent to the AI") in the coverage line and in what the AI is told. The earliest rows above Info in the case (up to 15, at most 5% of the cap) keep their seats even then, so the AI still sees how the case began; the Medium rows that make way are part of that count. Info rows get no seat unless you ask for them. A row that stands for many repeats of one record says how many and when the last one happened, for example `30 times, last at 2026-03-01T20:48:00.000Z`. The deep pass, the second-opinion referee and Watson read the same note.

**Rows that stand alone.** A busy case can hold thousands of rows of a few kinds. A single Medium or High row, such as one port scan summary or one mailbox read, still gets a line when no other sent row shows the same thing. "The same thing" means the same detection rule, or else the same ATT&CK technique on the same type of event, or else the same type of event. These rows take the places of rows that are shown many times over, so the number of rows does not change. They use at most 20% of the cap, rarest first. Many rows of one kind still get one line, not one line each. The evidence mix line counts them as "not otherwise shown". Watson's view of the case follows the same rule.

**Long incidents.** When the Critical and High rows do not all fit, up to a quarter of the seats left after the Critical rows go to hours that have High rows but no line yet, one row per hour first, then one per host in that hour. So a flood in one hour no longer hides the hours after it. When there are more such hours than seats, the periods widen (to a few hours, a day or a week) until each one gets a line. If Critical rows alone fill the cap, there are no seats to share out. Watson's view of the case follows the same rule.

**Caps.** 600 events (`DFIR_AI_SYNTH_MAX_EVENTS`), burst grouping on, skip-if-unchanged

**Costs.** 2 per real run — synthesis, then finding-tasks, using the synthesis model.

!!! warning "Know this"
    The model sees a sample, not your case. On a big case most rows never reach it. A deterministic backfill is what stops a Critical row vanishing entirely. Toggling anonymisation on or off forces a fresh run. A finding's ATT&CK techniques are checked against the events it cites: a parent technique becomes the sub-technique those events carry, and a technique none of them supports is dropped.

**If the fallback model wrote it.** When the synthesis model's safety filter stops the answer and the fallback model runs the synthesis, the run record names the fallback as its model and carries a warning that names the stopped model and the number of stops. The Findings card shows the same fact in amber. Two runs on different models are not a like-for-like comparison.

### Deep pass

**Where.** Deep pass — you press it.

**Sees.** **Every** in-scope event at or above a severity floor you choose, burst-collapsed, split into batches.

**Caps.** 600 rows per batch, 30 batches max (`DFIR_DEEP_PASS_MAX_BATCHES`) — above that it refuses and names a floor that fits

**Costs.** 1–30 observe calls, then a forced synthesis — scales with the case, using the synthesis model.

!!! warning "Know this"
    At the end the model does not re-read the events. It reads its own digest of them. If a batch failed to parse, that slice of your timeline went unread and the conclusions will not say so.

### Second look

**Where.** Second look · Run second look — you press it. The panel sits in the left nav beside Missed Evidence Review.

**Sees.** The raw archive inside the active window, plus the in-scope forensic events. Searches built from your open hypotheses, unanswered questions, top IOCs, and the model's own “I wasn't shown X” requests.

**Caps.** 12 rows per question, 200 per sweep spent round-robin, 3 repeats of any one detection — all constants, no settings

**Costs.** **Zero** for the search itself — it is keyword matching. 2 if you let it re-synthesise., using the synthesis, only for the re-synthesis model.

!!! warning "Know this"
    It changes your evidence record. Untick “re-synthesise afterwards” and your conclusions are now older than your timeline — an export taken in that state is internally inconsistent. Selection is keyword matching; model judgement was tried and rejected.

### Second opinion

**Where.** 2nd opinion — you press it.

**Sees.** The same forensic slice synthesis reads — twice, once per model.

**Caps.** inherits every synthesis cap

**Costs.** up to 4, using the synthesis, second-opinion, reconcile model.

!!! warning "Know this"
    The first thing it does is a **real synthesis** — so pressing this can rewrite your findings before the comparison even exists. That is why it sits with the writers. The rival model's own deltas are different: those reach your case only when you accept them.

**Reconcile referee** — runs inside it, automatically. A third model reads both versions and the disagreement list, and annotates each one: take B, keep A, or review it yourself. It never touches your case — only the comparison record. It is skipped entirely when the two models agree.

!!! warning "Know this"
    Best-effort. If that call fails you get the disagreements with **no rationales** and the panel simply shows fewer annotations. Silence there is not agreement.

### Explain event

**Where.** the lightbulb on a row — you press it.

**Sees.** The one event, up to 15 neighbours in time and on the same host, up to 50 findings, the attacker path.

**Caps.** 15 context events, 50 findings

**Costs.** 1, using the synthesis model.

!!! warning "Know this"
    Clicking the lightbulb on a raw archive row **permanently adds that row to your forensic record**, which changes what the next synthesis reads. Deliberate — but it is a write behind a button that reads like a question.

### Starred report

**Where.** ✨ Starred report — you press it.

**Sees.** Only the events you starred. No scope filter, no false-positive filter — you picked them by hand.

**Caps.** 600 events then token-fitted

**Costs.** 1, using the synthesis model.

!!! warning "Know this"
    Any starred row living only in the archive is promoted into the record before the model sees anything. And if the budget bit, it dropped starred events you explicitly chose — check the used-versus-matched count.

### Narrative

**Where.** ✨ Generate (narrative) — you press it.

**Sees.** The scoped timeline, attacker path, up to 150 findings.

**Caps.** 150 findings, token-fitted

**Costs.** 1, using the synthesis model.

!!! warning "Know this"
    It is the only case report that saves itself, and it **overwrites the previous narrative without asking** — including one you hand-edited.

### Import extraction (CSV)

**Where.** Import — automatic.

**Sees.** The uploaded file only, in batches, with a short case summary for context.

**Caps.** 50 rows per batch, then the token budget

**Costs.** 1 per batch — scales with the file, using the synthesis model.

!!! warning "Know this"
    A year the file never literally contains gets stamped as inferred and becomes clamp-eligible. Cancelling mid-import keeps the batches already merged.

### Import extraction (logs)

**Where.** Import — automatic.

**Sees.** Not your log lines — deduplicated *templates*. The model triages patterns.

**Caps.** 400 templates (`DFIR_LOG_MAX_TEMPLATES`), 120 per batch

**Costs.** 1 per batch, using the synthesis model.

!!! warning "Know this"
    One anomalous line inside a huge template is represented by a single example. Templates past the 400 cap are never shown at all — the import flags that as a coverage gap.

### Screenshot extraction

**Where.** automatic on capture — automatic.

**Sees.** The new screenshots, plus a short case summary.

**Caps.** one call per capture batch; image detail via `DFIR_VISION_IMAGE_DETAIL`

**Costs.** 1 per batch, using the vision model.

!!! warning "Know this"
    This is the only path needing a multimodal model. An install configured with a text-only model silently produces no screenshot events. If OCR redaction cannot read a screenshot, the whole call stops and **nothing is sent** — OCR fails closed.

### Finding → task

**Where.** no button — it just happens — automatic.

**Sees.** Your findings, not your timeline: undismissed Critical and High ones whose task is stale.

**Caps.** 25 findings (`DFIR_FINDING_TASKS_MAX`), 8 events and 6 IOCs each

**Costs.** 1 per synthesis, or 0, using the synthesis model.

!!! warning "Know this"
    Best-effort and **silent**. If the call fails, or a finding falls past the 25 cap, you get the deterministic fallback task instead — and the card looks identical either way.

### Investigate (MCP agent)

**Where.** ▶ Investigate — you press it.

**Sees.** Whatever the agent decides to read through the MCP servers you allowed — evidence files, live hosts, whatever those servers expose. The Companion does not choose the calls.

**Caps.** 40 turns, 1 hour, 8 MB of output

**Costs.** an autonomous loop — cost is unbounded in advance, using the the Claude Code CLI, not a configured provider model.

!!! warning "Know this"
    **No masking anywhere on this path**, and the command allowlist cannot be enforced in this mode — an allowed command-runner tool lets the loop choose its own command lines on your host. Its results merge into the case with an undo checkpoint.

## Runs that only read

Nothing these do reaches your case file. Press them as often as you like; the only cost is the call.

### Missed evidence review

**Where.** Missed evidence · Review — you press it.

**Sees.** The raw archive, minus every row already in your forensic timeline — the rows nothing else looks at.

**Caps.** 2,000 rows by default (`DFIR_JEV_MAX_ROWS`) — a default, not a ceiling; “Read every row” covers the archive

**Costs.** one per 40 rows — scales, about 50 calls per 2,000 rows, using the decision model (not a writer).

!!! warning "Know this"
    Off unless `DFIR_JEV_ENABLED` is set. The panel **hides rows it scores above 0.5 as your own tooling, ticked by default** — a real finding misjudged that way is invisible until you untick it. And nothing it grades Critical enters your case; you act on it by hand.

### View summary

**Where.** ✨ Summarize view — you press it.

**Sees.** The raw archive directly, filtered the way your screen is filtered. The one sanctioned exception to the boundary rule.

**Caps.** 500 rows, a constant with no setting

**Costs.** 1, using the synthesis model.

!!! warning "Know this"
    The count it reports is what *matched your filters*, not what was read. Filter down to 40,000 rows and you get a summary of 500 of them. The truncation flag deliberately cannot tell the row cap from the token budget.

### Watson message

**Where.** The Watson chat (or `/dfir ask` from the war-room bot) — you send it. It replaced Ask the case.

**Sees.** The scoped forensic timeline, the causal graph, the attacker path, up to 150 findings — and your own work: hypotheses, host scope, dwell windows, prior hunts, tags and comments (the notebook only when you opt in). Also the chat's recent turns, Watson's memory and the key questions.

**Caps.** 120 graph edges (`DFIR_AI_WATSON_GRAPH_MAX_EDGES`; the deprecated `DFIR_ASK_GRAPH_MAX_EDGES` still works), 150 findings, a bounded case context

**Costs.** 1, or 2 when Watson searches a stored paste, using the Watson model (blank = the synthesis model). Counts toward the case's Watson cost and token limits.

!!! warning "Know this"
    It answers from the forensic timeline only — **the raw archive is invisible to it**. When the case context was trimmed, the answer says from how many of the in-scope events it was built.

### Executive summary

**Where.** ✨ Generate (exec) — you press it.

**Sees.** The scoped timeline, attacker path, 150 findings.

**Caps.** 150 findings

**Costs.** 1, using the synthesis model.

!!! warning "Know this"
    Findings are passed without ids, so the summary cannot be traced back to specific findings the way a hypothesis review can.

### Remediation plan

**Where.** ✨ Generate remediation plan — you press it.

**Sees.** Up to 100 findings with their techniques, plus the ATT&CK mitigations and D3FEND countermeasures your techniques map to.

**Caps.** 100 findings, 30 mitigations, 40 countermeasures

**Costs.** 1, using the synthesis model.

!!! warning "Know this"
    The mitigations are supplied deterministically — the model builds steps from them and cannot invent one. If a technique is unmapped, the grounding says “none” and the plan turns generic.

### Hypothesis review

**Where.** 🔎 Review — you press it.

**Sees.** Your open, non-exhausted hypotheses, each with its supporting and contradicting event ids, plus the scoped timeline.

**Caps.** answers sanitised against the hypothesis and event ids it was offered

**Costs.** 1, or 0 when nothing is open, using the synthesis model.

!!! warning "Know this"
    Advisory only — it never changes a hypothesis status. And it excludes settled hypotheses, so **it will never tell you one was settled wrongly**.

### Hypothesize gaps

**Where.** ✨ Hypothesize gaps — you press it.

**Sees.** The silent windows a deterministic detector already found, with the events either side, and the catalog of collections it ranks against.

**Caps.** 5 gaps (`DFIR_GAP_HYPOTHESIS_MAX`), 8 events either side

**Costs.** 1 for all gaps, or 0, using the synthesis model.

!!! warning "Know this"
    The recommended collections are deterministic — the model only picks from the catalog. A gap it skips still carries its collections, so an empty answer is not “nothing to collect”.

### Suggest hunts

**Where.** ✨ Suggest hunts — you press it.

**Sees.** The scoped timeline, findings, IOCs, techniques, the causal graph, and the hunt feedback ledger — what previously hit and missed.

**Caps.** 8 suggestions (`DFIR_HUNT_SUGGEST_MAX`)

**Costs.** 1, or 0 with nothing to pivot on, using the velociraptor model.

!!! warning "Know this"
    Any suggestion matching a hunt already deployed in this case is **silently dropped**. You can get fewer than 8, or none, and nothing tells you why.

!!! note "Artifact not on this server"
    The model is not given your server's artifact list here. After it answers, each `Artifact.<Name>()` the VQL calls is checked against the connected Velociraptor server's client artifacts. A hunt that calls one the server does not have is kept, marked **Artifact not on this server**, and its Deploy button stays off until you edit the VQL. With no Velociraptor connected, or when the list cannot be read, nothing is marked.

### Playbook hunts

**Where.** ✨ Suggest Velociraptor hunts — you press it.

**Sees.** Your playbook tasks, the case's observed endpoints, the *real* artifact names from your Velociraptor server, findings, a small timeline sample.

**Caps.** 120 events, 150 artifacts, 30 suggestions

**Costs.** 1 for the whole playbook, using the velociraptor model.

!!! warning "Know this"
    Whether a suggestion deploys to one host or the fleet is decided deterministically from your endpoints, not by the model — and a host it invents is rejected.

### Technique hunt

**Where.** per-technique hunt button — you press it.

**Sees.** No timeline at all — the technique id, your pivotable IOCs, and the hunt feedback.

**Caps.** technique id must be well-formed or it returns nothing

**Costs.** 1, using the velociraptor model.

!!! warning "Know this"
    By definition the technique has *not* been observed in your case. The query is generic detection, not case evidence.

!!! note "Artifact not on this server"
    As with Suggest hunts, the model is not given your server's artifact list here. After it answers, each `Artifact.<Name>()` the VQL calls is checked against the connected Velociraptor server's client artifacts. A hunt that calls one the server does not have is kept, marked **Artifact not on this server**, and its Deploy button stays off until you edit the VQL. With no Velociraptor connected, or when the list cannot be read, nothing is marked.

### Query translation

**Where.** Translate — you press it.

**Sees.** Almost nothing about your case: the data sources you have, your pivotable IOCs, and the schema guide. It works on an empty case.

**Caps.** platforms you selected

**Costs.** 1 for all platforms, using the synthesis — deliberately not the hunt model model.

!!! warning "Know this"
    It does not read your timeline. “This host” resolves only through the IOC list handed to it. The hunt-tuned model is avoided here on purpose, because it biases everything toward VQL.

### Memory next steps

**Where.** ✨ Suggest next steps — you press it.

**Sees.** Your in-scope memory-forensics events, worst first, and which plugins you already imported.

**Caps.** 8 suggestions (`DFIR_MEMORY_NEXTSTEP_MAX`)

**Costs.** 1, or 0 without memory evidence, using the synthesis model.

!!! warning "Know this"
    It proposes commands you run yourself, and nothing verifies the plugin exists in your Volatility build.

### Suggest tagger rule

**Where.** ✨ Suggest rule — you press it.

**Sees.** No case data at all — the matchable field list and your plain-English description.

**Caps.** single-event field matches only; it declines anything else

**Costs.** 1, using the synthesis model.

!!! warning "Know this"
    A new rule changes what **future** imports surface, never what past ones did. Your existing evidence is not re-graded.

### Ask AI for similar

**Where.** 🔎 Ask AI for similar — you press it.

**Sees.** The label of the item you are dismissing and a narrowed candidate list of labels. No timeline.

**Caps.** answers validated twice against the candidate list

**Costs.** 1, using the synthesis model.

!!! warning "Know this"
    It sees labels, not evidence. Accepting its suggestions removes those events from **every later AI prompt**.

### Session summary

**Where.** ✨ Summarize session — you press it.

**Sees.** The forensic events of one session, re-derived at the moment you press it.

**Caps.** 600 events then token-fitted

**Costs.** 1, using the synthesis model.

!!! warning "Know this"
    The session is re-segmented at call time, so changing your segmentation settings changes what the same session id covers.


## Passes that are not AI at all

These run with the AI switched off. If you have ever asked why an event has a severity when AI is
off, the answer is the first row.

| Pass | What it does |
|---|---|
| **Content tagger** | A rule set run over the **newly imported** events only, straight after import. It raises severity and adds ATT&CK techniques. **This is why an event has a severity with AI off.** A rule you write next week changes what future imports surface, never what past ones did. |
| **Severity gate** | Splits imports: `Low` and above into the forensic timeline, `Info` into the raw archive only. A row carrying a promotion stamp, a manual event and the four [coverage rows](importing.md#coverage-rows-on-the-timeline) are exempt whatever their severity, which is why the forensic timeline can hold rows below the gate. |
| **Named demoters** | Lower one narrow class of row to `Info` with a stated reason — a Windows updater talking to a Microsoft edge, for instance. Never lowers High or Critical, never touches a row you promoted. |
| **Burst grouping** | Collapses four or more repeats of the same detection within an hour into one prompt row, which says how many records and how many caller addresses it joins. Prompt only — your case keeps every row. |
| **Prevalence** | A per-case baseline of command *shapes*. Feeds a rarity bias into what synthesis is shown, and the common/rare tag on a row. |
| **Attack phases** | Groups the timeline into phases by time gap and labels each with its dominant tactic. Pure arithmetic. |
| **High-severity backfill** | Mints findings the model did not: any Critical or High event it left unlinked, Defender episodes, script-block commands, coverage gaps. A High or Critical row that a finding cites but does not name gets its own finding when it sits in a different folder from the finding's other rows (the finding must cite at least 3 rows with a file path). Rows of one act (same host, account and technique, close in time) share one finding. **A finding can exist with no model involvement at all.** |
| **Refutation gate** | Downgrades a model "refuted" verdict to unknown when the host scope never collected the evidence class being denied. A computer name, a transcript's file name or a scan template's name does not count as collected evidence. A typed hunt title does not count either: only a query that collects a whole artifact with no filter counts, as that artifact. It can only ever weaken a claim. |
| **Screenshot OCR** | Local Tesseract. Makes screenshots searchable, and blacks out entities before an image reaches an external vision model. |

## Masking

Nearly every model call passes one choke point that swaps real hostnames, users, paths and
addresses for tokens before anything leaves the machine, then restores the real values into the
answer.

Three things about that gate are worth knowing. The **system prompt is never masked** — safe for
the shipped prompts, but a custom prompt file holding real case values would go out in the clear.
An **OCR failure stops the call**: if OCR cannot read a screenshot, nothing is sent. And if you turn anonymisation off
for a case, the whole chain is skipped, **including the PII scanner**.

!!! danger "Three paths do not use the gate"
    **Investigate (the MCP agent) is the real bypass.** It reads evidence through MCP servers and
    streams it to the Claude Code CLI. Nothing masks that text, because the Companion never sees
    it. The command allowlist also cannot be enforced in that mode — only the tool list survives.

    **The missed-evidence review and the containment check call the decision model through their own
    client.** They mask with the same masking step as every other call, and the PII scanner checks
    what they send. There is no restore step — which is fine, because a grade is a number.

    **Import extraction skips the PII scanner per batch**, safe only because the whole payload is
    scanned once up front. The skip and the pre-scan are a pair; neither is correct alone.

### Preview what the AI will see

Open the **Anon** toolbar dialog and press **Preview what the AI will see**. Pick an AI action, fill
in what it needs (an event id, a question, a technique, a file), and press **Preview**. You see the
first request that action would send:

- the **clear text** (left) and the **masked text** (right) lined up line by line, like a code diff —
  the masked side is exactly what the provider receives (see "Reading the changes" below);
- the **system prompt**, labelled as sent **unmasked**;
- what **Presidio** would do: nothing, or the values it would hold for your approval, or that its
  scan cannot run — the real action would stop at that point;
- for an action that sends screenshots, which ones would be OCR-redacted first (OCR itself is not
  run in the preview);
- notes on anything the preview could not do exactly as the real press does (below).

#### Reading the changes

- A **changed line** has a red background on the left and a green background on the right. Inside
  it, the original value is **bold red** on the left and the token that replaced it is **bold green**
  on the right. Lines with nothing replaced stay plain.
- **Hover** a value or a token: its partner on the other side is outlined, and the tip shows the pair
  (for example `WS-FIN-07 → ANON_HOST_1`). The same value is the same token everywhere in the request.
- The **summary line** above the panes counts what was replaced, by kind — for example "14 values
  replaced in 9 lines: 4 hosts, 3 users, 5 IP addresses, 2 custom terms".
- **Amber** marks text on the masked side that *looks like* an IP address, an email address, a domain,
  a host name, a card number, a phone number or a national ID number and was sent as it is. The tip
  names the masking category behind it — for example "looks like a phone number (PHONE masking is on)
  — not masked". It is a guess from the text's shape, not a finding: an attacker's public domain is
  often meant to stay visible. Check each one, and add a custom value in the Anon dialog if it should
  be hidden.
  - A kind is marked **only when its masking category is on** for the case. Turn a category off and
    its values are meant to go out in clear, so they get no amber mark. (Earlier versions marked IP,
    email, domain and host values even with that category off.)
  - Card, phone and national ID marks use the masking's own detectors, so they mark the formats the
    masking reads: a card number that passes the card check digit, a phone number written as `+` and
    digits, a dashed or dotted US-style number, or an Israeli number, and a nine-digit ID that passes
    its check digit. A value the masking would not read is not marked either.
  - User names, file paths, commands and registry values are not marked: the masking finds them from
    the case's known names and their context, not from a shape the preview can check.
- **Show only changed lines** (off by default) hides the unchanged lines and keeps every changed or
  amber line with its line numbers; a bar shows how many unchanged lines were hidden between them.
- A secret (a password, a key, a token) is removed one way and has no token to pair with: it is
  marked red and green but not linked.
- The pairs come from the masking step itself, not from guessing. A line that changed in a way the
  preview cannot match value by value — a decision-model row that was cut to its length limit after
  masking — is shown as changed with no inline marks. If nothing can be lined up, the two texts are
  shown side by side with a note.
- The **system prompt** is sent unmasked, so it gets no diff.
- The value-to-token pairs exist only in the dialog. They are not sent, logged or saved.

**Nothing is sent and nothing is saved.** The preview runs the real action — the same prompt, built
from the forensic timeline the same way — and stops it just before the provider call. It does not
spend tokens, does not add a Presidio approval, does not promote rows, and writes nothing to the run
ledger, the activity log or the case. The clear text exists only in the dialog. The masked text comes
from the same masking code the real request uses, so the preview cannot look safer than the send.

What to keep in mind:

- It uses the **saved** anonymization settings. Save a change first, then preview it.
- **Only the first request is shown.** A deep pass asks once per batch, a second opinion asks two or
  three models; their later requests carry the model's earlier answers, so they cannot be previewed
  without running. The dialog says so when it applies.
- A second look shows its re-synthesis request as it would look after the promotion — the promotion
  is simulated in memory only.
- **Import-time AI reads** (CSV, log and screenshot): choose the file in the dialog. The preview reads
  it the way the AI import would and shows the first batch. **The file is not imported** and nothing
  is saved. The source label is the stored name the file would get if you imported it now. A
  screenshot preview takes **one image**; a real capture can send several in one request. The main
  Import button sends a file to these AI reads only when no built-in importer recognises it.
- **Playbook hunts**: the real press first refreshes the case's Velociraptor fleet list and fetches
  the server's artifact list. The preview does neither — it contacts nothing and saves nothing. It
  uses the fleet list **stored** for the case and tells you when it was stored, and the artifact list
  the server last fetched (or an empty one, and says so). If the fleet changed since then, the real
  prompt can name a host differently.
- **Missed-evidence review and containment check** (decision model): the preview shows the structured
  state the decision model receives — clear and masked, for exactly the rows the first request
  carries — and the questions it is asked. These need the decision model set up, not the chat model.
- **Not covered:** only the provider "test connection" calls in Settings. They carry no case data.
- It needs the same team permission as running the action, and it is disabled on the public demo.

## The archive boundary

The rule is that the model reads the forensic timeline, and nothing automatic reads the raw
archive. Six paths touch the archive, each under a stated constraint.

| Path | How it stays inside the rule |
|---|---|
| Explain event | Promotes the one event first, then explains from the forensic timeline. |
| Starred report | Promotes the starred rows first, then reports from the forensic timeline. |
| Second look | Analyst-pressed. Deterministic search, promote with provenance, then re-synthesise. |
| View summary | **Exception 1.** Reads the archive directly. Analyst-pressed, ephemeral, capped at 500 rows with the truncation disclosed. |
| Remediation check | **Exception 2.** Reads the archive, but **no model ever sees it**. Persists counts and ids only, never a row's text. |
| Missed evidence review | **Exception 3.** Reads the archive and a model does see it. |

!!! warning "Eviction loses evidence"
    The raw archive is capped and eviction is permanent. It sheds in three tiers, oldest first:
    ordinary rows at any severity go first; rows a named rule deliberately graded `Info` go next,
    bounded so they cannot fill the cap; **rows you starred or tagged are never evicted** and do
    not count against the cap.
