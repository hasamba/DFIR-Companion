# Architecture — the module map

The target structure for `companion/src`, and the dependency rules that hold it in place.

This exists because of [#384](https://github.com/hasamba/DFIR-Companion/issues/384): `analysis/pipeline.ts`
was 6,136 lines and `server.ts` 4,275, and they got that way because there was never a written answer
to "where does this code go?" Decomposing them without that answer just produces smaller files in
arbitrary places, and the tangle regrows. So the map came first, the extractions follow it, and
`npm run check:boundaries` stops the next tangle forming.

#384 is closed. See [Who owns what](#who-owns-what) for where the remaining size targets live.

**To find existing code,** run `npm run find-code -- <words>` from `companion/`. It searches the glossary
(`scripts/code-glossary.json`), the feature list (`feature-user-stories.csv`) and every source file's own
description, read live on each run.

**How to use it:** before adding a module, find its domain below. Before adding an import, check the
edge is allowed. If the code you want to write does not fit any domain, that is worth a conversation
in the PR — not a new top-level directory.

**Status:** every file in `companion/src` is assigned to a domain **today**, in
`scripts/module-map.json`. The rules are enforced from day one; they do not wait for files to move.
The domain *directories* are the target — `src/analysis/` is 296 files in one flat directory right
now, and files move into their directory as extraction PRs touch them (see [Migration](#migration)).

**Moving a file is not free for the gate**, and it is worth knowing why before you try it. The map
classifies by domain, but the violation ledger keys on the *physical path*. So relocating a file
that appears in the ledger retires its old entries and creates new ones at the new path — the gate
reports both, fails, and `--update` refuses to add the replacements because it only ever shrinks.
That is deliberate rather than an oversight: a move is exactly when a boundary violation should be
re-examined rather than carried along. Land the move with `--init` and say in the PR which entries
are the same debt at a new address and which are genuinely new.

---

## The five layers

Every module belongs to exactly one layer. **An import may go down a layer or sideways within one;
it may never go up.**

**Type-only imports count.** `import type` is exempt from `check:imports`, because an erased import
cannot form a runtime initialisation cycle — that reasoning is correct there and does not carry over
here. A type import still means one domain knows another's shape, which is the coupling this map
exists to control. It is not a rounding error either: **15 of the 38 recorded violations are
type-only**, so exempting them would have hidden a third of the problem on day one.

| Layer | Contents | May import |
|---|---|---|
| **Composition** | `server.ts` and `src/composition/` | everything |
| **Delivery** | `routes/`, `reports/`, `integrations/`, `enrichment/`, `live/` | Domain, Platform, Shared |
| **Domain** | `analysis/*` (11 domains, below) | Domain (per the tier order), Platform, Shared |
| **Platform** | `storage/`, `providers/`, `auth/`, `http/`, `settings/`, `logging/`, `config/`, `ingest/`, `dedup/` | Platform, Shared |
| **Shared** | `types.ts`, `version.ts`, `serverAssets.ts` | Shared only |

Two placements that look surprising and are deliberate:

- **`integrations/` is Delivery, not Platform.** It contains outbound push clients (IRIS, MISP,
  Timesketch, Notion, Jira, ServiceNow) that take domain objects and send them somewhere. Anything
  that consumes a `Finding` is downstream of the domain that defines one. The inbound half —
  `integrations/velociraptor/velociraptorApi.ts` — is a raw API client with no domain knowledge and
  reads as Platform; it is Delivery here only because splitting the directory is a separate change.
  See [Known structural debt](#known-structural-debt).
- **`serverAssets.ts` is Shared, not Composition.** `readPublicAsset` is a file reader that four
  route families and `reports/` use. Grouping it with `server.ts` would make every one of those a
  layer violation for no reason.

## The `analysis/` domains

Eleven domains, ordered into tiers. Within `analysis/`, the same rule applies: **a domain may import
a lower tier or its own, never a higher one.** The tiers are read off what the code actually does
today, not invented — `ai` importing `ingest` 39 times is why `ai` is at the top.

| Tier | Domain | Owns | Files | Lines |
|---|---|---|---|---|
| **5** | `ai/` | `pipeline`, the ~25 prompt constants, `synth*`, `deepPass*`, `hypothesis*`, `secondOpinion`, `secondLook`, `uncertainty`, `queryTranslate`, `aiCost` | 47 | 11,081 |
| **4** | `workflow/` | `cockpit*`, `dashboardViews`, `collectionPlan*`, `scope*`, `presentation`, `notebook`, `activityLog`, `priorWork`, `summary` | 23 | 4,483 |
| **3** | `ingest/` | the ~40 `*Import.ts` modules, `importDetect`, `importerSpec`, `importResume`, `importUndo`, `declarativeImporter`, `zip*` | 48 | 15,768 |
| **2** | `findings/` | `ioc*`, `finding*`, `falsePositive*`, `fp*`, `tagger*`, `tags`, `confidence*`, `severityFloor` | 36 | 4,116 |
| **2** | `detect/` | deterministic detectors: `beaconDetect`, `burstDetect`, `exfilCorrelate`, `sshBruteForce`, `timestompDetect`, `tradecraftRules`, `sessionSegmentation`, `assetGraph`, `evidenceGraph` | 26 | 4,663 |
| **2** | `hunt/` | `huntQuery*`, `huntSuggest`, `huntOutcomes`, `savedHunt*`, `playbookHunt*` | 16 | 3,355 |
| **2** | `notify/` | `notifications`, `push*`, `slackSocketMode`, `telegramPoller`, `slashCommand*` | 10 | 1,684 |
| **1** | `case/` | `case*`, `custody*`, `analysisRun*`, `job*`, `updateCheck*`, `preflight`, `diagnostics` | 34 | 5,837 |
| **1** | `privacy/` | `anonymize`, `anon*`, `presidio*`, `ocrRedact`, `redact*`, `imageRedact`, `secretSpillRules`, `deobfuscate` | 18 | 2,697 |
| **1** | `intel/` | reference data and mapping: `attack*`, `d3fend*`, `kev*`, `nsrl*`, `adversary*`, `playbook*`, `compliance*`, `geoMap`, `incidentType*` | 33 | 5,261 |
| **0** | `timeline/` | the event record itself: `superTimeline*`, `forensicGate`, `forensicSort`, `correlate`, `stateMerge`, `searchFilter`, `time*`, `clockSkew` | 16 | 2,773 |

Five placements worth stating outright, because each one is a decision someone will otherwise
relitigate:

- **`detect/` is separate from `ai/`.** The deterministic detectors are the thing that must keep
  working when no AI provider is configured. Folding them into `ai/` would make that guarantee
  invisible, and it is the difference between a tool that degrades and a tool that stops.
- **`ai/` sits above `workflow/`, not beside it.** They started on the same tier, which would have
  permitted imports in both directions — and both directions already exist: 5 runtime imports
  `ai → workflow`, 3 type imports `workflow → ai`. A same-tier rule would have blessed a cycle. AI
  orchestration consumes workflow state, not the reverse; the 3 back-references are ledgered.
- **`timeline/` is tier 0 and owns `correlate.ts`.** Correlation and de-duplication of events are
  properties of the record, not detections over it. Filing it with the detectors made three
  `superTimeline`/`clockSkew`/`stateMerge` imports look like violations when the misfiling was the
  problem; the map assigns it to `timeline/` and those entries are gone.
- **`responseSchema.ts` is Shared too.** It defines `deltaSchema` — the shape of a *change* to
  investigation state — and it was filed under `ai/` because the AI extraction path parses model
  responses with it. That was wrong: it imports only `zod` and `canonicalEvent`, `stateMerge.ts` at
  tier 0 already imported it as a recorded violation, and every deterministic importer validates its
  constructed delta with it. A delta is vocabulary, not an AI concept. Moving it cleared six
  violations the ingest extraction would otherwise have created, and retired the `stateMerge` one.
- **`stateTypes.ts` and `canonicalEvent.ts` are Shared, not `timeline/`.** `stateTypes.ts` is
  imported by 189 files in every area of the tree — it is the application's event vocabulary in the
  same sense `types.ts` is, and their mutual type reference makes them one unit. Filing them in a
  domain would make every Platform module that touches a `ForensicEvent` a layer violation. Their
  target home is `src/eventTypes/`, alongside `types.ts`.
- **`stateStore`, `stateLock`, `investigationStateFiles`, `caseSqliteWorker` and `sqliteRuntime`
  leave `analysis/` for `storage/`.** They are persistence, and `storage/backupManager.ts` already
  reaches up into `analysis/` for all five. The map files them under `storage` today, which is why
  `storage → analysis` is nearly absent from the ledger despite those imports existing.

## The forensic / super-timeline boundary

This is the one rule here about forensic correctness rather than tidiness. It is **decided,
enforced and tested**.

### The rule

`forensicGate.ts` partitions imported events by severity — `Low` and above into the **forensic
timeline**, `Info` telemetry into the **super-timeline** only. Then:

> **The model reads the forensic timeline. Nothing automatic reads the raw record.**

Automatic, keyed reads are named exceptions: the S3 ransomware-precursor promotion (#2563), the
Athar-matched IP promotion (#3169), the Azure traffic analytics threat-flow promotion (#3724) and the
served-location fetch promotion (#3921), each below. They promote; the model still never reads the
raw record.

The reason is not tidiness. A real case carries tens of thousands of prefetch, amcache and shellbag
rows. Feeding them to a model exhausts the token budget and drowns the signal that earned the
forensic cut in the first place.

### Two importers write the super-timeline directly

A sandbox report (`importSandbox`) writes its lab rows straight to the super-timeline, and so does
a streamed cloud export (#2303, `analysis/ingest/cloudStream*.ts`): its Info and Low rows go to the
super-timeline batch by batch, within a per-import room, while only graded rows and counted
aggregates enter the forensic delta. Because those rows never cross the settle seam's tagger, the
tagger's severity rules are applied to each batch first (`cloudStreamPreGrade.ts`), so a row a rule
would raise reaches the forensic timeline instead of being counted away. The import only appends
to the super-timeline and reads its row count; `forensicBoundary.test.ts` enforces both. The one
exception is that a streamed CloudTrail import hands the store to the S3 precursor promotion
(#2563, below), which makes its own keyed, capped read.

### One pass lowers a grade, and it runs before the tagger

The seam has a second deterministic step, and its position is part of the rule. `firstPartyEgress.ts`
drops one narrow class of row to `Info` at import: a first-party Windows updater (OneDrive, the Edge
updater, Defender) connecting on 80/443 to an address inside a vendor range nobody can rent —
Microsoft's own service edges, never a CDN edge, which can front a compromised origin. The
Velociraptor Sigma pack grades "Net Conn (Sysmon Alert)" medium on every Sysmon EID 3, so OneDrive's
update traffic entered the record as graded signal and was read as C2 (#1530).

It runs **before** the dual-write and **before** the tagger, in `routes/importSettle.ts` and in the
bulk driver's per-batch flush. Before the dual-write so the super-timeline keeps the graded copy;
before the tagger so the order stays **merge-all → lower → tag → hunt grade → demote** — a tagger
rule that matches the row raises it straight back, which is the only escape hatch this pass needs.
(The hunt step does nothing outside a threat-hunt case; see "Threat-hunt grading runs at the seam"
below.) It never
lowers a High or Critical, never touches a row that carries an ATT&CK technique or an analyst
promotion, and is skipped entirely when no super-timeline store is wired, because demote would then
delete the row rather than move it.

### The raw record has a cap, and it evicts in three tiers

An `Info` row never reaches the forensic timeline, so the super-timeline is its ONLY home. That
store is capped (`DFIR_SUPERTIMELINE_MAX`, 100,000 by default) and the cap evicts — which means a
row it drops has left the case. The forensic timeline has no cap and evicts nothing, so this
exposure is the raw record's alone.

Eviction order, oldest imported first WITHIN a tier and never across one:

1. **Everything ordinary**, at any severity. A `Low`-or-above row is here because it was
   dual-written and the forensic timeline still holds it; losing the raw copy loses no evidence. An
   ordinary `Info` row is here too, and keeps the behaviour it always had: oldest out first,
   re-import to recover.
2. **Rows a named rule deliberately graded `Info`** — the collector footprint (#1500), first-party
   update egress (#1530), a build-time window (#1529). This is evidence the case decided to set
   aside, not bulk telemetry, so it goes behind everything above (#1535).
3. **Protected** — starred or analyst-tagged (#958). Never evicted.

`analysis/setAsideRows.ts` decides tier 2, from the stored row itself: the row must read `Info`
**and** carry the stated reason its rule wrote into its description. Both halves matter —
`veloDetectionNoise.ts` appends the collector note to a `Critical` row it refuses to demote, and
`buildTimeWindow.ts` caps at `Low`. No pass can pin a row: `append` takes no new argument from its
callers, and the store derives the relation, so every named demoter qualifies on the same footing
and a new one qualifies for rows the case ALREADY holds (the relation is re-derived whenever the
marker registry changes).

**Tier 2 is bounded and tier 3 is not.** A protected row does not count against the cap, so
protection can only grow the store; a set-aside row does count, so a store whose cap had filled with
them would put every newly imported ordinary row at the head of the order and evict it on arrival —
the store would stop taking evidence. The tier stops at the cap minus a tenth of it: 90,000 rows of
priority and 10,000 rows of guaranteed forward progress at the default cap.

**"Evicted last" is not "never evicted."** A case large enough still loses these rows, and the
answer is still to re-import the artifact. What the cap owes the analyst instead is to say what it
took: the import card reports the count, how many were set aside and the evicted rows' event-time
span (a span, not a window — eviction age is insertion order, deliberately independent of event
time). That number comes from the seam's own append, atomically: `appendReporting` returns the
retained count and the eviction together, so nothing has to read a "last append" side channel that
a concurrent append could overwrite. `append` still returns only the retained count, unchanged for
every caller that does not report.

The bulk Velociraptor driver — the path most likely to hit the cap — accumulates the summaries
across its batches and prints them on its `bulk done` line. A case's COMPLETE record is
`SuperTimelineStore.meta().evictedTotal` / `.lastEviction`, which also covers evictions no import
caused: unstarring a row releases protection and enforces the cap at once, and a couple of
super-only direct-append paths (`veloExternalIngest`'s super-only branch, `platformImports`) write
no import card at all.

### The attacker-address raise is a layer over the row's own grade

An IP address labelled `attacker` raises its Low and Medium forensic rows to High (#4029). The raise is
never a grade: `analysis/attackerAddressRaise.ts` puts `attackerRaise { from, address, basis }`, one
derived note and the High severity on top of a row, and takes exactly those three off again. Two rules
keep "label, do anything, unlabel" equal to "do anything":

- **Every step that grades, folds or compares rows works on the own row.** It lifts the layer, does its
  work, and lays the layer again (`onOwnGrades`, `liftRaises` / `relayRaises`, `rewriteRows`). A new
  writer of stored rows does the same; `tests/architecture/attackerRaiseSweep.test.ts` lists the ones
  that write rows directly. The super-timeline, undo snapshots and tagger revisions never hold the layer.
- **Only the labels decide.** `analysis/attackerAddressSync.ts` brings a whole case in line with them:
  after a label change, before every demote (so a raised row survives the case minimum), and after an
  import Undo. It finds rows through the severity index and a partial index of the marked rows, writes
  only what changes, and copies a lowered row that falls below the case minimum to the super-timeline
  before it leaves. It reads the forensic timeline only.

The model and MCP agents see the raised rows, so a row they repeat back is read as the stored one, not
as a new High (`analysis/attackerRaiseMerge.ts`). An unreadable label file changes no grade.

Before a label is set, `analysis/attackerAddressImpact.ts` counts what it would change, with the sync's
own decision (`wantedRow`). It also counts the Low and Medium rows of the address that only the
super-timeline holds, for the analyst's message: at most 2,000 rows and three seconds, disclosed when cut, nothing
promoted or written, never a model. `forensicBoundary.test.ts` enforces that.

### The content tagger's promotion window is the import that collected the event

The deterministic content tagger is what lifts high-value telemetry out of `Info` — but it can only
do so during the import that collected it. The order is **merge-all → lower → tag → hunt grade →
demote**: merge-all puts every event in the forensic timeline, the tagger raises the ones its rules
match, and demote then removes whatever is still `Info`. The hunt step between them never changes an
imported row's grade, so the tagger is still the only thing that can lift one across the cut. `runAndApplyTagger` **maps over the forensic timeline and never
appends to it**, so once demote has run, the event is in the super-timeline only and out of reach.
The first row demote never touches is a promoted one: `promoteSuperTimeline` stamps `promotedAt` on
every row it pulls up (any intent), and `demoteBelowSeverity` keeps a stamped row whatever its
severity — otherwise the next import silently undid the promotion (#1432). A manual event (#1919)
and the four coverage notes the merge builds (#2497, recognised by fixed id plus the `Coverage`
source in `coverageEventTime.ts`) are exempt the same way; the order is unchanged.

A whole-file import also reads the tagger's rules **before** its own event cap and severity floor
(#3727). `analysis/importPreGradeScope.ts` carries the tagger's grader through one import, and the
shared aggregator (`eventAggregate.ts`) raises each row it adds, raise-only, so a row a rule would
grade High is not cut by the 2,000-group cap or a remembered floor before the settle tagger can see
it. The pre-grade keeps the settle tagger's exemptions (collector rows, lab-setup rows capped at
Medium, vendor-graded and Critical rows) and stamps `taggerRaisedFrom`; the floor's "ungraded file"
exemption reads the importer's own grade, not the pre-graded one. Watson chat pastes opt out, so their
raises stay held proposals (#2918). The settle order above is unchanged: the import-time pre-grade
only decides which rows survive the cut. An importer that cuts before the aggregator grades with the
same grader first: THOR and Azure DNS before their own caps (#3746), the Azure DNS add-time group bound
and the Google Workspace summary caps (#3752); a file read from disk opens the scope in
`importWindowsLogFileLogged` for every disk kind (#3752). The rules hash of that read is what the import's run record
names (#3747): `loadPreGradeRules` reports it to the per-file collector the route opens around the
import (`analysis/importRulesRead.ts`), so a pack switched before the record is written does not
change it. An importer that reads the rules any other way must report its read there too.

The second row demote never touches is one whose promotion window has not happened yet (#2891). The
import stamp writes `gradePending` in the same row write as `importedAt` / `importBatchId`, and only
the tagger's finished run removes it (`analysis/gradeMark.ts`). The case-wide demote
(`composition/importDemote.ts`) keeps a row that still carries it, unless the settle vouches that the
tagger just finished on it. A crash between the stamp and the tag, or a tagger that failed internally
(`autoTagNewEvents` now reports the rows it did not finish on), therefore leaves the rows in the
forensic timeline instead of demoting them untagged. Start-up recovery (`composition/ungradedRecovery.ts`)
finds them with one SQL query of the forensic timeline and runs dual-write → tag → demote on them. The
mark means "pending", not "graded", so rows written before it existed count as graded, and so do rows
from writers that never cross the settle stamp. The super-timeline copies never carry it.

#2909 closed the gaps around it. An import section that ends in the settle arms the case for the
importer's merge window (`analysis/caseSqliteWorkerGrade.ts`): every forensic row inserted while armed
carries the mark from its insert, so an importer that throws after a partial merge, or a crash before
the stamp, cannot leave unmarked rows for the next demote. The settle drops the arm first. The next
import's settle grades the marked rows earlier imports left (`routes/importRegrade.ts`, bounded and
backed off when its own tagger fails), with the same caps a full settle runs; start-up stays the
backstop. A Watson paste marks its rows `"held"`: only a held tagger (tags, proposals, no raise) ever
grades them, and "held" wins over a plain mark in a fold or a stamp. Report exports strip the mark.

The consequence to hold on to: **a new tagger rule changes what future collections surface to the
model, not what past ones do.** A later "Run tagger" still evaluates the historical super-timeline
rows and still writes their tags — so they become findable by tag — but it cannot raise them back
across the cut. Surfacing old evidence to the model means re-collecting it.

Do not close that gap by appending inside `runAndApplyTagger`. Promoting historical rows in bulk is
precisely the flooding this boundary exists to prevent; a backfill has to be analyst-initiated,
previewed and capped, like every other path below. `tests/analysis/taggerPromotionBoundary.test.ts`
pins both halves — that the import-time promotion works and survives demote, and that a post-demote
run moves nothing.

### The seam is one function, and every import route runs it

The dual-write → tag → hunt grade → demote sequence is `routes/importSettle.ts: settleForensicImport`. It used
to be six inline copies (the generic import route twice, the streamed ingest, the hunt collector,
both Velociraptor external-ingest paths) and **zero** copies on the dedicated `import-*` routes,
which called their importer and resynthesized. The consequence was the exact thing the rule forbids: an Info row imported through
a dedicated route stayed in the forensic timeline where the model reads it, and never reached the
super-timeline at all — with no import lock and no import record either. `/import-leapp` was put
on the seam first (#932 item 12); the other 22 dedicated routes followed in
[#956](https://github.com/hasamba/DFIR-Companion/issues/956) through one commit orchestrator,
`routes/importCommit.ts: commitDedicatedImport` — lock + snapshot, importer, seam, import record,
activity line, undo checkpoint, run record, resynthesis — so a route cannot half-run it.
`tests/server/dedicatedImportSpine.test.ts` drives every one of them and asserts the persisted
stores. A new dedicated import route calls `commitDedicatedImport` — or `settleForensicImport`
directly when it cannot — or it is not on the boundary. The resume path
(`routes/importRecovery.ts`) keeps its own copy on purpose: it re-selects every row of the
artifact by name, not the rows added since a snapshot, because a resumed import has no clean
pre-import snapshot to diff against.

### Threat-hunt grading runs at the seam, before demote (#2670)

A case whose incident type is in hunt mode (the built-in "Threat hunt (proactive)" type) gets one more
deterministic step in `settleForensicImport`: after the tagger and the caps, before demote
(`huntSettlePaged` → `analysis/huntSettle.ts`, registered by `composition/huntGrading.ts`). In any
other case the step does nothing. It sits before demote for the same reason the tagger does: the
import's `Info` rows are still in the forensic timeline there, and after demote nothing automatic may
read them.

What it reads, writes and starts:

- **Reads only this import's own rows**, by the ids the import added, page by page under the state
  lock. It never names the super-timeline.
- **Records host counts**, not rows: which program was seen on which host, in the case's derived hunt
  inventory (`state/hunt-inventory.json`).
- **Writes one grouped summary entry per graded item** into the forensic timeline: a deterministic id
  per kind and item, graded above `Info` so the gate keeps it, marked as a hunt summary, capped per
  kind with one visible "N more" entry for the rest. Every settle recalculates them, updates the ones
  whose wording changed and removes the ones that no longer apply. An entry the analyst promoted is
  never removed.
- **Never changes an imported row.** A detection keeps its own grade. The client's baseline can only
  remove hunt summary entries for an approved item; it never lowers that item's detection.
- **Starts no AI** and never writes `promotedAt`. The model reads the summary entries later, like any
  other forensic-timeline row, and never the rows they were counted from.
- **"New since the last comparable hunt"** looks at another case of the same client. It reads that
  case's client link, hunt jobs and derived inventory, never its rows
  (`composition/huntBaselineGrades.ts: previousComparableHunt`).

A grading failure is logged and skipped, and never fails the import. A hunt collect also re-runs the
step once with no new rows after its final job write (`composition/veloHuntCompleteness.ts:
regradeAfterCollect`), so a collection that is now partial does not keep entries from an earlier,
complete one. `forensicBoundary.test.ts` → "hunt grading reads no raw record and starts no AI
(#2670)" pins the module list (no super-timeline, no AI import, no `promotedAt`) and the seam order.
What makes an item rare, how completeness is judged and how an approval matches belong to the user
manual (`mkdocs-docs/reference/threat-hunting.md`), not to this boundary.

**The APPROVED BY CLIENT block.** In a hunt case, synthesis and Watson both read a HUNT MODE block
(`analysis/huntFramingLoad.ts: loadHuntFramingFor`), followed by an "APPROVED BY CLIENT" block that
names what the client's baseline approves (`renderApprovedBlock`). Synthesis appends both to the
incident-type block, so they are hashed with it (`ai/synthesisInputs.ts`). Watson puts them at the
head of its case context (`ai/watson/roundContext.ts: buildWatsonCaseHead`). The block:

- is built from the labels grading saved in the hunt inventory record (program and path labels of the
  approved items), never from the raw record;
- names at most 40 (`APPROVED_LISTED`) and counts the rest;
- says that a detection on an approved item still stands;
- carries no client name, note or audit text. The client's name and approved or blocked domains are
  registered with the AI-call masker for that case (`analysis/huntMaskNames.ts`), and approval notes
  are in no prompt block.

`tests/analysis/huntFraming.test.ts` pins the block, and the eval corpus case
`threat-hunt-rare-binary` checks that it reaches the synthesis prompt.

### Three analyst-initiated paths touch the raw record

None of them run on their own — each is a button the analyst presses. Two now satisfy the rule
**literally**, by promoting before asking:

| Path | How it obeys |
|---|---|
| `explainEvent` | promotes the one event, then explains it from the forensic timeline |
| `starredReport` | promotes the starred raw events, then reports from the forensic timeline |

Promotion is not a workaround, it is the honest record of what happened: clicking "explain this" or
starring an event **is** the analyst declaring it interesting, and the forensic timeline is where
interesting events live. Each promotion carries a note saying which action caused it, so it can be
told apart from an import six months later. This is the seam the second look uses too —
deterministic search, promote with provenance, then re-synthesize.

The per-finding **containment check** (#1925, `routes/containmentCheck.ts`) is not a fourth path
and not an exception. It sends Jev one finding and the events it cites, resolved against the
forensic timeline only (`analysis/ai/jev/containmentState.ts`); a cited id that is not there is
counted as missing, never fetched from the raw record. `forensicBoundary.test.ts` pins both.

### Two re-grades read the raw record, and no model sees what they read

Both are buttons the analyst presses, both write an activity-log line, and neither feeds a model. So
they are not exceptions to "the model never reads the raw record", but they are reads of it, and an
audit should find them listed here.

- **Sigma re-grade (#2206, `routes/sigmaRegrade.ts`).** It re-grades an imported case with the
  current Sigma rules. The preview writes nothing. The apply rewrites the super-timeline copies by
  id, and a row a rule now grades above the gate re-enters the forensic timeline as a normal graded
  row through the same-id merge, never through `promoteSuperTimeline`. It writes no `promotedAt` and
  starts no synthesis; it marks the conclusions out of date. Pinned by "the Sigma re-grade reads the
  raw record but feeds no AI (#2206)".
- **Re-grade with current baseline (#2670, `POST /cases/:id/hunt/regrade`, `analysis/huntRegrade.ts`).**
  It is modelled on the Sigma re-grade. It works only on a hunt case (another case gets a 409). Under
  the state lock it re-reads the case's rows from the forensic timeline and, when a super-timeline
  store is wired, from the raw record too, so demoted rows count. It adds their host counts to the
  inventory, keeps the counts recorded at import, re-pins the case to the client's current baseline
  version and rewrites only the grouped hunt entries. No imported row changes, and it writes no
  `promotedAt`. The raw record evicts at its cap, so the answer and the activity line state how many
  host observations are "no longer in the raw record"; re-importing the hunt is the only way to read
  them again. The import seam never calls it, so a delivered report never changes silently. Pinned by
  "the hunt re-grade reads the raw record but feeds no AI (#2670)".

### The Data leaving rollup reads the raw record, and no model sees it (#3235)

The "Data leaving the network" panel and report section add up byte counters (Zeek conn, AWS / Azure /
GCP flow logs, VMConnection, nfdump, SRUM, rclone run summaries). Most of those rows are `Info`, so
they live only in the super-timeline; a forensic-only read would call almost every host "unknown". It
reads the raw record the way the Host Scope ledger does:

- The ledger's own scan (`hostEvidenceBatches`, `analysis/superTimelineHostScan.ts`) reads only the
  fields it counts. Only the store calls it, through `memoizeScan`; no AI module may.
- `analysis/dataLeavingLoad.ts` is the only module that touches the store: one memoized scan
  (`memoizeScan`, or `eventBatches` without a cache) that keeps a projection of the byte-bearing rows
  and the host names, plus `meta().evictedTotal` so an evicted record is disclosed.
- It is deterministic and analyst-facing: no AI import, no write, no promotion, no `promotedAt`. The
  counters are an importer-only event field (`transfer`, `analysis/transferVolume.ts`) that
  `stripAiExtractedFrom` drops from every model delta, so a model can never assert a byte count.
- The report section is fed by the same loader through a composition callback, with the report's
  scope window and false-positive marks applied to the raw rows. Reports are human deliverables; no
  model reads them.

Pinned by "the Data leaving rollup reads the raw record but feeds no AI (#3235)" in
`forensicBoundary.test.ts`, which also checks that no AI module imports it.

### The login and TLS graphs read the raw record, and no model sees them (#3507)

The Login Graph (`/login-graph`, `/login-graph/edge-events`) and the TLS graph (`/tls-graph`) are
analyst views over the super-timeline, where plain logons and every TLS-graph row live. They write
nothing and promote nothing. `analysis/loginGraphLoad.ts` and `routes/tlsGraph.ts` reuse one
memoized scan each (`memoizeScan`) until the rows change. One edge's drill-down reads
`eventBatchesWithText`, which is `eventBatches` with the text-search prefilter applied inside each
page, so the batches and the answer stay the same. Pinned by "the login and TLS graphs read the raw
record for analyst views only (#3507)" in `forensicBoundary.test.ts`.

### One automatic read: the S3 ransomware-precursor promotion (#2563)

This is a **deliberate, named exception**, decided by the user on 2026-11-11 ("join in any order").
A CloudTrail bucket recovery check (`GetBucketVersioning`, `GetBucketObjectLockConfiguration`,
`PutBucketVersioning` set to Suspended) is raised to High when the same access key made a
successful privileged change earlier (a policy grant to itself, or `CreateAccessKey`). A trail
delivered as one file per region and five-minute slice splits the two across files. When the check
arrives first it is `Info` in its own file and the demote moves it to the super-timeline, so no
merge pass can raise it later. Obeying "nothing automatic reads the raw record" literally would
lose the one link that says the recovery check was a ransomware step.

So when a CloudTrail import (whole-file or streamed) brings a precursor change, or a check whose key
already has a change in the forensic timeline, `analysis/ingest/cloudPrecursorPromote.ts` looks the
check up in the super-timeline and puts it into the import's forensic delta at High, with a note
that says it was promoted. The bounds:

- **Keyed and fixed.** The import's own change and check rows name the access keys (an AWS key-id
  shape only, at most 20 per import). The read is the super-timeline's text query on that key, at
  most 5,000 rows per key. A row is kept only if its importer-stamped `canonical.awsPrecursor` block
  says it is a check by that key with an occurrence later than the change (a folded row's last
  occurrence counts). No other row is ever promoted.
- **Capped and disclosed.** At most 50 rows per import, earliest first. The import's case timeline
  note gives the number promoted, the number left behind, and says when the key cap or the per-key
  scan cap stopped the lookup.
- **No AI.** The lookup is deterministic and starts no analysis. The model sees a promoted row only
  once it is in the forensic timeline, the same promote-first shape as `explainEvent` and
  `starredReport`. The AI still never reads the super-timeline.

The change-first order needs no exception. The merge chain's `cloudPrecursorMerge.ts` pass raises a
check over a stored change, and the incremental merge holds both halves as LOAD rows. Rows imported
before #2563 carry no `awsPrecursor` block and are not joined. `forensicBoundary.test.ts` enforces
the bounds: only this module reads the super-timeline from an import path, only through `query`
with the key as the search term, under the caps, and it imports nothing AI-related.

### One automatic read: the Azure traffic analytics threat-flow promotion (#3724)

A **deliberate, named exception**, decided by the user on #3724. An NTAIpDetails row marks an address as
a threat; a traffic analytics flow to or from it is High when allowed and Low when denied. A Log
Analytics export puts the two tables in separate files. When the flow file comes first, an ordinary
flow is `Info` and the demote moves it to the super-timeline, so no merge pass can raise it when the
threat file arrives.

So when a traffic analytics import puts threat rows into the forensic timeline (after the ledger's
dedup and the severity floor), `analysis/ingest/azureThreatPromote.ts` looks their addresses up in the
super-timeline and puts the flows into the import's forensic delta, raised, with a
`[threat address: …]` note that says they were promoted. The bounds:

- **Keyed and structured.** At most 50 threat addresses per import, IP shapes only. The read is the
  super-timeline's prefiltered batch reader on the address (a keyset scan with the stored-JSON
  prefilter in SQL, no counts or facets), at most 5,000 candidate rows per address. A row is kept only if
  its importer-stamped envelope says it is a traffic analytics flow no threat has graded yet, with
  that exact source or destination address.
- **Capped and disclosed.** At most 200 rows per import, allowed (High) before denied (Low), earliest
  first. The import's case timeline note says how many were promoted, how many were left (with the
  advice to search the address), and when an address or scan cap stopped the lookup.
- **No AI.** The model sees a promoted row only once it is in the forensic timeline.

The other two orders need no exception. A flow file imported after its threat file is seeded with the
threat rows the forensic timeline holds (`azureThreatSeed.ts`), so it is graded before the event cap
and the floor, as in one upload. A flow already in the forensic timeline is raised by the merge chain's
`azureThreatMerge.ts` pass, and the incremental merge holds threat rows and open flows as LOAD rows.
Threat rows imported before #3724 carry no `azureThreatIntel` block and are not joined.
`forensicBoundary.test.ts` enforces the bounds.
The App Gateway access ↔ WAF join across uploads (#3718) uses the same two orders (`agwJoinSeed.ts`, `agwJoinMerge.ts`) and **no** super-timeline read: a WAF match on an Info request is only counted in the import note.
The gateway ↔ web server fold of file-transfer rows (#4172, `webTransferFold.ts`) runs right after correlation and reads the forensic timeline only.

### One more automatic read: the Athar-matched IP promotion (#3169)

A second **deliberate, named exception**, decided in #3169. When Shodan enrichment gives an IP a
`suspicious` Athar verdict (a high-confidence C2 panel, malware panel or phishing kit, #3168), the
events that involve the IP would otherwise keep their old grade — and an `Info` row never reaches the
forensic timeline the model reads, so a connection to a known C2 panel stays invisible to synthesis.

So after an enrichment run saves, `composition/atharSeverity.ts` (rules in
`analysis/atharRaise.ts`) raises the forensic-timeline events linked to the IP from below High to
High, and promotes the IP's linked `Info` rows from the super-timeline at Medium. Each carries the
reason `[Athar: <family> (<rule title>, by <author>)]`. The bounds:

- **Triggered, keyed and structured.** Only a live `suspicious` Athar row whose matched rules were not
  acted on yet (the IOC's `atharEvents` record), never the case's own infrastructure. "Linked" is a
  structured link only: the IOC's `extractedFrom` ids, an event whose `srcIp`/`dstIp` is the IP, or a
  decoded payload that names the IOC — never description text. The super-timeline is read only by
  those ids (`get`, at most 5,000) and by the store's text query on the IP value (at most 5,000 rows),
  every queried row re-checked against the structured fields.
- **Capped and disclosed.** At most 50 rows promoted per IP across every trigger, newest first; the
  IP's Athar row says "50 of N raw events promoted" (N a floor when a scan cap stopped it). Severity is
  never lowered, and a row the case already holds is never restated (new-rows-only promotion).
- **No AI.** It starts no synthesis — the conclusions are marked out of date (#1599) — and the model
  sees a promoted row only once it is in the forensic timeline.

`forensicBoundary.test.ts` enforces the bounds: only this module reads the super-timeline on this path,
only through `get` and that keyed `query`, under named caps, and it imports nothing AI-related.

### The served-location fetch promotion (#3921)

A **deliberate, named exception**, decided by the user on #3921 (option A, limited). A combined access
log grades a successful fetch Info, so it lives only in the super-timeline, and the Web Data Exposure
panel (`servedExposure.ts`), which reads the forensic timeline, could never reach "retrieval requested"
for a dump that was fetched. Served locations are often declared after the import, so no import-time
grade can know which paths matter.

So `analysis/servedFetchPromote.ts` (rules in `analysis/servedFetchPlan.ts`) promotes the declared
host's successful fetches of the panel's **listed resources** (paths with file evidence under the
declared root) at Low, marked `[served location: <host> <prefix>]`. Two triggers: the analyst declaring
a location (an analyst-initiated promotion, like `explainEvent`), and an import settling on a case
that declares one (automatic, like the other promotions in this section; through the import API, a
file upload, a dedicated importer, a streamed push or the drop folder). An import triggers it when it
is an Apache/nginx/Squid/IIS access log (`combinedlog`, new fetches), or when a row it added is file
evidence under a declared root on that location's host, by the panel's own test (a new listed
resource, #3931) — then only for the locations it touched. So file evidence that arrives after the log
and the declaration is joined on its own import. Any other import costs the location-list read and a
scan of its own added rows: no state load, no super-timeline read. Drop-folder batches of several
files and the Velociraptor, offline-collection and CrowdStrike paths still trigger on the access-log
kind only, or not at all. The bounds:

- **Keyed and structured.** The read is the super-timeline's text query on a listed resource's file
  name (plain and URL-encoded), at most 100 names per action and 5,000 rows per name. A row is kept
  only when it is an `Info` web row on the declared host with a 2xx status and the panel's own path
  contract maps it to a listed resource; a directory request never counts. A root prefix (`/`)
  therefore promotes no ordinary site traffic.
- **Capped and disclosed.** At most 200 rows per action, one fetch of every resource before a second of
  any. The promotion's case timeline note and the activity log say "N of M"; what a cap or a search
  limit left behind is recorded on the location and shown in the panel as a gap until a later action
  brings it up. The new-rows-only path means a repeated declaration or import promotes nothing twice.
- **No AI.** It starts no synthesis (a declaration marks the conclusions out of date; an import
  resynthesizes as it always does), and the model sees a promoted row only once it is in the
  forensic timeline.

`forensicBoundary.test.ts` → "the served-location fetch promotion is a bounded super-timeline read
(#3921)" enforces the bounds.

### The second look became a button (#1554)

It used to run at the end of every synthesis, and it was the one automatic path that WROTE into the
forensic record — the sentence at the top of this section was true of reads and quietly false of
writes. It is now analyst-pressed, and `tests/analysis/forensicBoundary.test.ts` asserts both halves
of what that means: a bare `synthesize()` promotes nothing, AND never queries the raw store at all.
Either assertion alone can pass while the other is broken, which is why both are written down.

Three things about the sweep were measured on a real case before the change, and each is a cap with
a reason rather than a number:

- **The per-question allowance is filled from rows that are actually new.** It used to cap first and
  drop already-analysed rows second, so rows the model could already read consumed the budget and
  produced nothing. Three of six open questions promoted ZERO rows for that reason.
- **The budget is spent round-robin, not first-claimed-wins.** Requests are built hypotheses first,
  questions next, then IOCs, then the model's own evidence requests — so the requests most often
  starved were the ones where the model had explicitly said it was not shown something.
- **Repeats of an already-promoted row stop after three.** 40% of one case's promotions were
  near-duplicates: 38 copies of one Sigma hit, 25 of a rule that describes itself as in development.
  A held-back row is not deleted — it stays in the super-timeline, searchable.

The allowance is 12 per request, not 50. With at most 22 requests against a 200-row sweep, an equal
share is about 9; 12 leaves depth for a case with few live questions while stopping any one request
claiming more than 6% of what enters the record. The measured effect was better coverage with FEWER
rows promoted, which is the shape to preserve if these numbers are ever revisited.

**The sweep reads the whole active window, page by page (#3290, #3345, #3351).** It used to take the
first 500 rows of the window, so a request whose evidence sat later became a false collection lead.
It now pages through the window on a lean keyset read (no per-page count or facets) up to the
super-timeline row budget, matches each page as it arrives and keeps only the earliest 12 new and
12 analysed rows per request, so memory stays flat. A cut-short read says "searched N of M rows".
The dashboard's automatic preview runs one at a time, only while the section is shown, and is cached
on the case read revision plus a hash of the built requests; the analyst-pressed run never uses it.

**Selection by model judgement was tried and rejected — see #1553.** Scoring the rows one real case
actually promoted, against that case's own open questions, put the rows its findings cite at median
position 117 of 265 where chance is 132. A relevance floor kept 17 rows and dropped all 15 the
findings used. The model does separate one question from another; that is not the same as knowing
which rows will matter, and only the first was true when the work was proposed.

### The indicator list check reads the raw record, without AI

The indicator list check (#4385) is analyst-pressed and deterministic. It reads every super-timeline
row, calls no AI, and writes to neither timeline. It promotes only the rows the analyst ticks, through
the existing promote route. Its list and result (`state/indicator-check.json`) are not part of the
investigation state, so synthesis never sees them.

### Unusual sign-ins stay in their own panel

The person sign-in record (#4386) is a separate per-case list of successful sign-ins, filled at import.
The "Unusual Sign-ins" panel reads it, and one import check: an account that registers an MFA method after
30 days without a sign-in becomes one Medium forensic row (`dormantMfa.ts`). The record itself is not part
of either timeline, and no AI pass or report reads it (`signInLeadsBoundary.test.ts`). A lead reaches the forensic timeline only when the analyst
presses "Add to timeline", as one Low manual event.

### `viewSummary` is one of several exceptions

It is one of several exceptions that let a model read the raw record. The others are below, including
Watson's super-timeline search. The S3 precursor promotion (#2563,
above) is the one automatic read, and it promotes before any model sees a row.

It summarizes whatever the analyst has filtered the raw view down to, which can be thousands of
rows. Promotion is not available to it: writing thousands of Info events into the forensic timeline
would permanently drown the record — **obeying the rule that way would cause exactly the harm the
rule prevents.**

So it reads the raw record directly, under three constraints that keep it safe:

1. **Analyst-initiated only.** Nothing automatic reaches it.
2. **Ephemeral.** No promotion, no state change; nothing it reads enters the case.
3. **Capped** at `VIEW_SUMMARY_MAX_ROWS` (500, was 10,000), and it *tells the analyst* when the cap
   truncated their view rather than silently summarizing a slice.

The old 10,000 was more than a model summarizes usefully and more than an analyst can check, which
made the single exception the widest path into the raw record in the codebase.

### Watson's super-timeline search is a documented exception that lets a model read the raw record

Watson answers an analyst's question by searching the raw record when the forensic timeline has no
answer. It is a documented exception, and it keeps four clauses. Tests in
`tests/analysis/forensicBoundary.test.ts` pin each one.

1. **Targeted and bounded.** Up to `DFIR_AI_WATSON_MAX_TOOL_CALLS` (default 4, at most 10) lookups per
   analyst question, of which at most 2 (`WATSON_MAX_SUPER_SEARCHES`) search the super-timeline. Each
   search is bounded as before and the cap is checked per call, before the call runs: 100 rows / 20,000
   characters / 5,000 candidates, so at most 200 raw rows reach the model per question. Only rounds the
   analyst started search; a reaction never does. A search must name text (3 or more
   characters), a hash, a host or a time window (7 days or less), alone or together; a search with
   none of these is refused. At most 100 rows (`WATSON_SUPER_MAX_ROWS`) and 20,000 characters reach the
   model. The store returns and counts at most 5,000 rows for each query (`WATSON_SUPER_SCAN_ROWS`; up
   to 5 queries for a host with aliases). This bounds the rows returned and counted, not the rows the
   store examines. Only `superTimelineSearch.ts`
   may read the store, and only through `query` and `meta`. Pinned by "only superTimelineSearch.ts
   reads the store", "a real tool-mode round calls reader.query and reader.meta and no other reader method", "with a cap of 10 and only super searches, at most 2 x 100 = 200 raw rows reach the model", "a search with no narrowing field is refused, and the bound constants are fixed" (constants
   only) and "the store is queried with the 5,000-row return-and-count bound".
2. **A cited row is promoted first.** Every row Watson cites is promoted into the forensic timeline
   before the turn is saved: intent `watson`, provenance `[watson]`, one undoable record. Where a round
   may not write (writes off for this message, frozen case, AI off) or a promotion fails, each item that
   uses the row is dropped; if rows had already landed, the card offers Apply to finish and Undo. A
   row a stuck (pending) promotion landed counts like a promoted one. Watson's chat answer keeps its
   text, but "Add to open questions" refuses an answer that names a raw row that is not in the
   forensic timeline, and the question it adds records the promoted rows it rests on. Undo is refused
   while an applied item (finding, next step, report text, key question or key question answer)
   depends on the promoted row. Pinned by "a cited raw row is promoted before the turn is saved", "a
   cited id the search never showed is dropped, never fetched" and
   `tests/analysis/watson/roundSuperAnswerEvidence.test.ts`.
3. **Rows that were searched but not cited are not promoted.** The search shows rows to the model; only
   a citation promotes. Pinned by the same test (the uncited row stays out of the forensic timeline).
4. **Synthesis and the deep pass are unchanged.** They never read the super-timeline. Pinned by "the
   deep pass never touches the raw record" and by the Task 11 test that the forensic lookup files have
   no path to the store.

Three decisions sit under these clauses.

- **Info rows (D5).** A promoted Info row keeps its Info grade, as `explainEvent` does. It is stamped as
  promoted, so a later demote keeps it.
- **The door rule (D6).** Only the analyst opens the door. Watson's own reaction rounds (after an
  import, a note or a star) never search the super-timeline; they get a short note that says why. Pinned by "a reaction round never searches the super-timeline".
- **The cap note (D7).** The super-timeline has a size cap and drops old rows. When it has dropped
  rows, the prompt and the card say that the search may have missed some.

A masking roster lets the anonymizer mask the host, user and IP names it recognises in the shown rows. It is heuristic: a name it is unsure of is left out of the roster. The roster is case-private and is masked on every AI call on the case, not only Watson's (synthesis, the deep pass, Explain, Jev: `watson/rosterNames.ts` through the shared masker). No host or user is ever evicted, because memory, chat history and applied items can still carry it. With anonymization on, at 500 hosts or 500 users a search that needs a new name is refused for that round (with it off the search runs and the roster still records the names); IPs keep the newest 500, since the anonymizer also masks them by pattern.

### The remediation check is the second, narrower exception (#969)

A post-remediation recurrence check (`remediationVerify.ts`, `remediationRun.ts`) reads the raw
record for rows on one host inside one analyst-declared window, and no model sees any of it. Its
constraints are the same three, tightened:

1. **Analyst-initiated only** — a button on a boundary the analyst declared. Nothing re-checks.
2. **Ephemeral in the record's terms.** What it persists is a **receipt** of aggregate facts: row
   counts per store and source, coverage per telemetry family, the ids of the rows that named the
   artifact, the read's own flags (truncated, undated, at-cap, inconsistent). Never a row's text,
   never an envelope. A raw row enters the case only when the analyst **attaches** it, and that is
   a promotion with intent `remediation-check`.
3. **Bounded** — the window, a 200,000-row read budget, 200 hits in the response — and it tells
   the analyst when the budget stopped the read.

And a fourth that is this exception's own: it **never emits a negative verdict**. Absence of rows is
a coverage fact; the residual-risk status is the analyst's, recorded against the receipt.
`tests/server/remediationRoutes.test.ts` asserts the receipt on disk holds ids and counts and no
raw text, and that a verify leaves both stores unchanged.

### The Jev second grader is the third exception (#1540)

The content tagger gets **one** promotion window per import and only promotes what its rule set
names. Everything else is graded Info, leaves at demote, and no rule written later can reach back
for it — so an attack class with no matching rule is invisible for the life of the case. Measured
against a synthetic collection, twelve techniques with no matching rule (Kerberoasting, DCSync, AD
CS abuse, BYOVD, cloud credential theft, rclone exfil, Linux cron and systemd persistence,
named-pipe lateral movement, OAuth consent grant, LOLBIN download, cleartext AMSI bypass) all
graded Medium or above; twelve deliberately similar benign rows all stayed below Low.

So a decision model grades the left-behind rows and hands the analyst a ranked list. The GRADING
PASS may not promote, for `viewSummary`'s reason at `viewSummary`'s scale — a real case's archive
runs to thousands of Info rows, and promoting what a pass read would drown the record. The analyst
may promote what they pick out of that list (#1568), which is a different act; the paragraph after
the constraints says why. The same three constraints:

1. **Analyst-initiated only.** A button. Nothing automatic reaches it, and it is off by default.
2. **Ephemeral until an analyst ticks a row.** The grading pass promotes nothing, writes no case
   state, and never mutates an event; the only thing it persists is the run's cost. Promotion is a
   second, explicit act on a separate route (`POST /cases/:id/jev/promote`,
   `routes/jevPromote.ts`), and it moves exactly the rows the analyst selected.
3. **Bounded by default, never silently.** An ordinary press reads `JEV_REVIEW_DEFAULT_ROWS`
   (2000) rows; the analyst can ask for every matching row instead, and the route pages to get
   them. That is a weaker bound than `viewSummary`'s and deliberately so: `viewSummary`'s cap
   protects the *record*, because summarising or promoting thousands of rows is the harm there.
   The grading pass writes nothing, so its cap protects only money and wall-clock, which are the
   analyst's to spend — and a review whose whole question is "what did the grading miss?" answers a
   different question quietly if it can only ever see a slice. Coverage is reported as separate
   facts —
   how many matched, how many were read, how many were skipped as already analyzed, how many were
   graded — with `capped` true only when the cap itself held rows back, and `readAll` true when the
   analyst asked for the whole archive.

   The first version collapsed those into one `truncated` flag, inferred from "graded < matched".
   On a real case that made the panel say *the row cap stopped the read* when 1,344 rows matched a
   2,000 cap and the shortfall was 366 rows already in the forensic timeline. Naming a cause the
   code cannot distinguish is worse than stating the fact — the same failure `viewSummary`'s
   caption made when it blamed the AI input budget for rows the row cap had dropped. The route owns
   the disclosure now, because only the route can tell the two apart.

**Why an analyst-gated promotion is not the thing the boundary forbids.** What the boundary is
built against is a pass that writes to the evidence record on its own — the analyst never asked for
those rows, never saw them coming, and cannot tell them from an import's. #1554 removed the last
one. A promotion the analyst ticks row by row is the opposite: it is a decision being recorded, and
it has two standing precedents in `starred-report` and `explain`, each of which promotes exactly
what the analyst picked and nothing else. `tests/analysis/forensicBoundary.test.ts` asserts BOTH
halves, because either one alone passes while the other is broken: a review that promoted every row
it graded would still contain the ticked ones, and a promote route that promoted nothing would still
leave grading clean.

Three rules the promotion carries:

- **The severity is the model's grade, and the row says so.** A promoted row takes the grade the
  decision model gave it, because a row promoted at Info would be visible to the analyst and still
  invisible to synthesis (`promptIncludesInfo`, off by default) — the feature would look like it
  worked and change nothing. The row is stamped
  `[missed-evidence: <grade> conf <0.00> by <model>]`, so a severity a model chose can be told
  apart from one the deterministic content tagger set (no provenance at all) and from `[promoted]`,
  which means an analyst's own judgement. One short bracketed tag, in the shape of the markers
  beside it, because provenance is read inline on a timeline row.
- **Raise only.** A promotion takes the more severe of the row's own severity and the model's
  grade (`worstSeverity`). A model can never demote evidence.
- **A lab row is refused,** as it is for the automatic loop: the analyst picked the row but not the
  grade, and a model's Medium on sandbox behaviour must not enter the incident chronology.

A row the analyst ticked that is already in the forensic timeline is a no-op reported in
`skipped`/`reasons`, not a failed batch. That includes a row the case lineage (#1715) maps to a live
event under another id: the review counts it as already analyzed. Inside the promotion seam, under
the state lock, the `missed-evidence` intent refuses any row the forensic timeline already holds,
under its own id or through the lineage (#1761) — a same-id merge would otherwise restate the event
at the model's grade. Every count the route reports —
promoted, skipped, the case timeline note, the activity log — comes from the seam's per-row outcome
(`analysis/ingest/promotionOutcome.ts`), never from "is the requested id there now?", which cannot
tell a fold into an existing event from a refusal.

Two properties specific to this path:

- **It masks like every other model call.** Row text goes through the same anonymizer the chat
  models sit behind. There is no restore step and none is needed: a Jev answer is a number and an
  option key the caller chose, so no masked value can ride home inside it. Masking costs almost
  nothing here — graded with paths, addresses and domains tokenized, all twelve attacks above were
  still caught and the mean grade moved 3.01 to 2.98, because the verb survives tokenization.
- **It still does not write back by itself.** Grading at import time — a second tagger inside the
  one legal promotion window, raise-only — is the obvious next step and is **not** this. It waits until
  the read-only report has earned trust on real cases, because the measured false-positive class is
  the collection tooling itself: on a real archive, 39 of 45 Medium+ rows were Velociraptor's own
  binary and service, or detection-pack rule FILES whose names read like the tools they hunt
  (`…pypykatz_cred_dump_lsass_access.yml`). A companion question that asks whether a row is about
  the investigator's own tooling removes most of them, and the panel filters on it.

### How it is enforced

`tests/analysis/forensicBoundary.test.ts` asserts each half: that `starredReport` promotes exactly
the starred events and records why, that `viewSummary` promotes **nothing**, that the cap holds, and
that truncation is disclosed. Each was mutation-tested — removing the promotion or restoring the
10,000 cap fails. The Jev review is pinned in the same file: that a row graded Critical leaves the
forensic timeline empty, that the raw record keeps its `Info` severity and gains no `promotedAt`,
that the cap holds, and that truncation is disclosed both ways — and, since #1568, that an
analyst's selection promotes exactly the ticked rows at the model's grade while grading still
promotes nothing. `tests/server/jevPromoteRoute.test.ts` pins the route: raise-only, the lab-row
refusal, the already-promoted no-op, and the refusals (400/404/501).

Fixing `explainEvent` also closed [#406](https://github.com/hasamba/DFIR-Companion/issues/406): its
old paged lookup searched only the first 500 rows, so explaining an event past that threw
`event not found` for an event that plainly existed, and the failure scaled with case size.
`starredReport` likewise stopped calling `.all(caseId)`, which materialized the entire
super-timeline to resolve a handful of ids.

## The `network.source.provenance` trust flag

The second rule about forensic correctness, and the same shape as the boundary above: one rule,
many writers, one sweep that enforces it. This section is the contract's only home. Every comment
in the code that touches the flag is a pointer here, and the registries in
`tests/architecture/networkSourceProvenanceSweep.test.ts` are the list of record for who stamps
and who reads — this section names no writer or reader count on purpose, because a hand-kept
total drifted from the test that enforced it on the day it was written
([#1314](https://github.com/hasamba/DFIR-Companion/issues/1314)).

### The rule

`canonical.network.source.address` is written by importers of two trust classes. A sensor,
exporter or kernel records the TCP peer it **observed** — Zeek's `id.orig_h`, a Squid access
log's first column, a VPC flow log's `srcaddr`, an EVTX 4624's `IpAddress`, an auditd `SOCKADDR`.
An email header names whatever the client **claimed** — `X-Originating-IP`, `X-Forwarded-For`, a
`Received:` line. Both land in the same field, and nothing in the value tells them apart.

> **A writer stamps `provenance: "edge-observed"` only when its own recorder edge observed the
> peer. A reader that turns the address into a host-name claim fail-closes on that stamp.**

Fail-closed means: an absent stamp is read as *not* edge-observed. It nulls the **address**, never
the event and never the account. An event that also carries an eligible account still resolves
through the account path; an event whose only identity was an unstamped address produces no
attribution at all, the same as an event with no address.

Why a flag on the envelope and not a filter in the reader: a category-based allowlist cannot
separate the two classes. `exchangeAuditImport.ts` and `mailboxChain.ts` are genuinely
edge-observed and share `category: "email"` with `emailImport.ts`, whose `originatingIp` is a
client header. The one forgeable writer found by the audit
([#1184](https://github.com/hasamba/DFIR-Companion/issues/1184),
[#1267](https://github.com/hasamba/DFIR-Companion/pull/1267)) had its address write removed
rather than marked; the flag itself landed in
[#1265](https://github.com/hasamba/DFIR-Companion/issues/1265).

The stamp is **not type-enforced**. The schema field is optional and independent of `address`, so
a writer that forgets it compiles cleanly, and its rows silently fall out of every gated reader.
That is the gap the sweep closes.

### Who stamps, who is exempt

- **Writers** — every `src/analysis` file that builds a `source: { address }` literal is
  registered in the sweep's `SITES` map with its site count, and every site must carry the
  stamp. The judgement that a site is genuinely edge-observed is the audit's, recorded per site
  beside the entry.
- **Exempt** — `canonicalEvent.ts`'s legacy-upgrade path copies whatever `srcIp` the original
  pre-canonical importer wrote. Its provenance is unknowable at upgrade time, so it is registered
  in `EXEMPT` and must **not** stamp. A legacy event with no envelope at all stays fail-closed
  on that branch, and fail-closed is the honest reading of it.
- **Re-stamped on read** — an envelope that is already canonical names its writer in
  `producer.importer`, so for it the provenance *is* knowable. Every audited writer persisted
  unstamped envelopes before it stamped, and once the readers gated
  ([#1342](https://github.com/hasamba/DFIR-Companion/pull/1342)) those rows fell out of every
  IP-to-host binding although the same evidence imported a day later bound
  ([#1352](https://github.com/hasamba/DFIR-Companion/issues/1352)).
  `canonicalProvenanceRestamp.ts` runs inside `upgradeForensicEvent`, on the same read path as
  the legacy upgrade: an unstamped address whose importer id is one an audited `SITES` writer
  declares is stamped on that writer's basis; any other importer, the legacy-upgrade id and
  `email` included, is left alone. The sweep pins the allowlist to the ids the `SITES` files
  declare, in both directions. The stamp is persisted on the next normal case save, like the
  legacy envelope. No `schemaVersion` bump accompanied the field or the re-stamp — an optional
  field filled in on its writer's own terms — see the schema policy in
  `mkdocs-docs/reference/canonical-events.md`.

### Who must gate

The reader audit ([#1313](https://github.com/hasamba/DFIR-Companion/issues/1313)) found that the
writer sweep made every new writer decide and nothing made a new reader decide. Every
`src/analysis` file that reads the field is now registered in the sweep's `READERS` map as one
of:

- **gated** — the address becomes a **host-name claim** (`resolveIpAtTime` and the like). The
  gate's presence is asserted. `proxyWorkstationChain.ts` and
  `dnsEndpointCrossUploadConnJoin.ts` are this class.
- **agnostic** — display attributes, join keys, search, already-caveated detections: a wrong value
  degrades a lead but never names a host, and a gate would drop genuine legacy sensor evidence
  to defend against a forged-address producer that does not exist. The reason is recorded per
  entry and the gate's **absence** is asserted, so a gate cannot creep in without revisiting it.
- **tracked** — the decision is deferred to a named open issue. `hostBinding.ts`'s IP index was
  this class until [#1292](https://github.com/hasamba/DFIR-Companion/issues/1292) landed in
  #1342; it is gated now.

### How it is enforced

`tests/architecture/networkSourceProvenanceSweep.test.ts` scans every file under `src/analysis`.
A file with a `source: { address }` literal that is in neither `SITES` nor `EXEMPT` fails; a file
that reads the field and is not in `READERS` fails. Both failure messages point back to this
section. The sweep is plain-text, not AST-based: property shorthand, computed keys and writes
routed through a helper are invisible to it, and it verifies that the two literals sit together,
not that the stamped value is truly edge-observed. `tests/analysis/proxyWorkstationChain.test.ts`
pins the reader side — an unstamped address yields no attribution, an old-shaped envelope with no
`provenance` field still parses.

## Enforcement

`npm run check:boundaries` — the third gate in the family `check:size` and `check:imports` already
established, and it works the same way.

- `scripts/module-map.json` assigns **every file** in `companion/src` to a domain, and declares the
  allowed edges. Files are listed by exact path, not by count, so deleting one file never creates
  room for a different one.
- `scripts/boundary-violations.json` records the **38 violations** that break the map today, as
  concrete `source-file → target-file [kind]` entries spanning 26 domain edges — an edge being one
  ordered `source-domain → target-domain` pair, resolved through this map, so the number is
  reproducible rather than remembered. Not domain pairs,
  and not counts: an already-recorded edge must not become a licence to add more imports along it.
  The `[kind]` suffix is `runtime` or `type`, and it is part of the key so that a grandfathered
  type-only edge turning into a runtime one reads as a **new** violation rather than passing
  silently — the coupling got strictly worse without either file changing name.
- The scanner sees `import … from`, bare `import "x"`, **`await import("x")`** and the
  **`import("x").Type`** type query. The last two matter: a dynamic import is precisely how someone
  routes around a boundary error, since the static form fails the gate and `await import()` did not.
- The list only shrinks. `--update` refuses to add an entry, so removing a violation is a visible
  deletion in review and adding one requires an argument rather than a silent edit.
- A test asserts the tables in this document match `module-map.json`. The JSON is what CI enforces,
  but a document that is allowed to drift from it is worse than no document — people read this file,
  not the JSON.

The graph is built the same way `check-imports.mjs` builds it: a regex over relative `.js`
specifiers, because the companion imports its own modules exclusively that way. No resolver needed.

For context: all but the 38 recorded violations of the several thousand cross-domain file
dependencies already comply. The map is mostly a description of how this codebase is already
written, which is the only kind of rule people follow. The exact comply/total pair is printed by
`npm run check:boundaries -- --json`, in the same pass that finds the violations, and is
deliberately **not** written here: both halves move with every import added anywhere in the tree, so
a committed copy made any two concurrent PRs conflict on this sentence and cost a CI cycle per lost
race ([#1368](https://github.com/hasamba/DFIR-Companion/issues/1368)). The violation count above
moves only when the ledger does, so it stays, and a test asserts it against the ledger — and asserts
that the pair is absent.

### The initial ledger

Every entry is small. Grouped by domain edge, with the shape of the problem:

| Files | Edge | What it is |
|---|---|---|
| ~~4~~ 0 | `detect -> integrations` | **CLEARED.** Five detectors importing `integrations/iris/mitreTactics.ts` for ATT&CK tactic names — reference data filed under a push client. The predicted fix was the one that worked: the file moved to `analysis/` (intel), and IRIS now imports it downward like any other consumer. |
| ~~3~~ 0 | `intel -> integrations` | **CLEARED** by the same move — it was the same `mitreTactics.ts` import. |
| 3 | `timeline -> detect` | `correlate.ts` and `timelineChain.ts` reaching for `chainSignature`, `exfilCorrelate`, `initialAccess` |
| 3 | `case -> integrations` | Velociraptor stores importing the API client's types |
| 3 | `intel -> workflow` | `playbook.ts` and `incidentTypes.ts` importing collection directives and templates |
| 3 | `workflow -> ai` | type-only back-references from `cockpit.ts` and `priorWork.ts`; see the tier note above |
| 2 each | `case -> ingest`, `intel -> detect`, `timeline -> findings`, `timeline -> ai`, `routes -> composition` | `routes -> composition` is the two `AppOptions` type imports |
| 1 each | `privacy -> detect`, `privacy -> findings`, `privacy -> ingest`, `case -> detect`, `case -> ai`, `case -> workflow`, `case -> enrichment`, `timeline -> intel`, `timeline -> workflow`, `findings -> ingest`, `detect -> ingest`, `intel -> ingest`, `intel -> findings`, `workflow -> reports`, ~~`workflow -> integrations`~~ (cleared — the third `mitreTactics.ts` importer), `shared -> findings`, `storage -> privacy`, `auth -> case`, ~~`providers -> ai`~~ (cleared — `extractJson.ts` is a pure JSON-repair helper with no imports, used by a platform provider, the AI gate and now the import detector; it was filed under `ai` and is now `shared`, #953) | `shared -> findings` is `stateTypes.ts` importing an `IocExcludeRule` type — the event vocabulary should not know about IOC exclusion rules, and it is the one entry that is a genuine modelling wart rather than a misfiling |

### Known structural debt

Two tangles the map records rather than hides, because both need a design decision and neither
belongs in a boundary ledger pretending to be a small fix:

1. **`integrations/` mixes two layers.** The outbound push clients consume domain objects (Delivery);
   `velociraptorApi.ts` is a raw HTTP client with no domain knowledge (Platform). Until it is split
   into `integrations/push/` and `integrations/clients/`, one direction of every
   `analysis ↔ integrations` edge has to be ledgered whichever layer the directory is assigned.
2. **`public/dashboard.html` is decomposed, and all three of its targets are met.** Its inline
   JavaScript is 1,964 lines against the 2,000-line target, down from 19,203 when #384 wired the
   gates in. **That is all five `<script>` blocks without a `src`, which is what `check:size`
   ratchets** — 1,776 in the main block plus 82, 45, 43 and 18 in the four small ones. The main
   block alone is the flattering number and has never been the measure; #490 caught it circulating
   as if it were, at a point when choosing it would have closed #415 with 170 extractable lines
   still inline. The CSS half finished first: 3,234 lines of `<style>` became `public/css/dashboard-*.css`
   — since split by concern into seven files, the largest 488 lines — leaving 4 lines that are a DOM
   node the runtime writes into rather than a stylesheet. #415 is closed.

   What remains inline is the part that was never the target: the page's own wiring, `esc`/`escAttr`
   (pinned, at 694 and 263 call sites), and the shared keys like `targetKey` and `investigatorName`
   that belong to no single feature. 137 feature modules under `public/js/` hold the rest.

   `check:size` holds `public/js/**.js` to the same 800-line limit and freezes `dashboard.html`'s
   inline JS and CSS as separate shrink-only budgets — shrink-only, so meeting the target locks it
   in rather than reopening it as headroom. The markup itself is deliberately not measured — ~3,000
   lines of HTML is fine; a 16,000-line program inside a markup file was not.

   **`check:imports` does not cover the extracted modules, and no longer claims to.** It includes
   `public/js/**` so that "the first cycle between extracted feature modules fails a PR", but all
   138 modules #415 has produced are classic scripts publishing onto `window` — none uses
   `import`/`export`, so the regex-based graph sees 138 nodes and 0 edges. That pattern is
   deliberate (a feature must survive a sibling 404; see `public/js/dashboard-facade.js`), and it
   routes every inter-module dependency around that gate. The root stays for the pre-#415 ES modules
   under `public/js`, which do import.

   The ~463-edge global graph is governed instead by
   `companion/tests/dashboard/dashboardLoadOrder.test.ts`. **It does not look for cycles**, because
   that question is borrowed from ES-module semantics and does not transfer: here every cross-module
   name resolves through `window` at call time, so two features whose handlers call each other are
   fine, and 32 such cycles exist today, harmlessly. It asks about ORDER instead — whether a module
   calls a sibling's published name *during load*, before that sibling's `<script>` tag has run.
   Unguarded that throws inside the load-time IIFE and takes the rest of the module with it; guarded
   with `typeof` it is skipped in silence and the feature is simply never there. That is the blank
   page `check:imports` was reaching for.

   Standing it up found one: `dashboard-ioc-provenance.js` probed `window.DfirFacade` at its own
   load, ten module tags before the facade publishes it, so the guard was always false and its
   "feature unavailable" notice could never appear. That probe now sits with its siblings in the
   inline script, which runs after every module. With it fixed the count is zero, so the gate is
   hard and unbaselined. Closed by #482.

   It is **not** in the domain map above, and that is the remaining gap: the layer/tier rules cover
   `companion/src` only. Two extraction patterns now exist and they are not interchangeable:
   `public/js/hunt-workbench.js` and five siblings are ES modules with direct vitest coverage —
   those six predate #415 and are **not** what the extraction produces — while the 138
   `dashboard-*.js` feature modules are classic scripts whose contract is enforced by the manifest
   gate in `companion/tests/dashboard/dashboardFeatureModules.test.ts` and whose load order is
   enforced by `dashboardLoadOrder.test.ts`. Most have no behavioural test of their own; the
   swimlane's execution fixture (`dashboardSwimlaneWiring.test.ts`, #479) is the pattern for one.

## Migration

Nothing is sorted in a big bang. The map classifies every file now, so the gate is live from day one;
what happens incrementally is the *physical* move into domain directories.

Each extraction PR: moves one cohesive group into its domain directory, re-records the smaller number
with `npm run check:size -- --update` (shrink-only, so the new size becomes a permanent floor), and
deletes any ledger entries it resolves.

The order, by ascending risk:

1. **Resolve the forensic / super-timeline rule** (above). It gates only the `analysis/ai/` boundary
   rule, not the rest of the map — the other ten domains carry no forensic semantics and should not
   wait on a product decision.
2. Land the map, `module-map.json`, the exact violation ledger, `check:boundaries`, and CI wiring.
3. ~~Extend the size **and cycle** ratchets to `public/js/**`; add inline JS/CSS budgets for
   `dashboard.html`.~~ **Done** — `check:size` covers `public/js/**.js` plus `#inline-js` and
   `#inline-css` budgets for every `public/*.html`; `check:imports` covers `public/js/**`.
4. Characterization tests before anything moves: route/middleware inventory, environment-factory
   behaviour, persisted-state and report-format compatibility, per-dashboard-feature regression.
5. `server.ts` integration factories → `src/composition/` (~500 lines, pure env reads, no domain logic).
6. `pipeline.ts` prompts → `analysis/ai/prompts/`. **Four consumers read `pipeline.ts` for prompts and
   must move atomically with it, or `pipeline.ts` stays as a compatibility facade:**
   `tests/eval/changeGate.ts` (string-searches for the constants and *throws* if absent),
   `tests/eval/checkChange.ts:36`, `tests/eval/identity.ts:21` (both read the file path directly), and
   `scripts/eject-prompts.ts:11` (imports the constants).
7. The 35 `importX` methods → `analysis/ingest/` per-format modules.
   **Done, and #418 finished the rest of `pipeline.ts` on the same pattern:** the AI-backed families
   (the analyst reports, hunt generation, extraction, the provider-call gate, synthesis, Deep Pass,
   second opinion) are free functions in `analysis/ai/` taking a narrow context interface, and the
   class holds one-line delegations. `AnalysisPipeline` is now a facade — 591 lines, of which the 36
   import delegations are the largest single block. What made this harder than the ingest extraction
   is written up in the module headers: synthesis's context is deliberately wide because synthesis
   genuinely touches most of `PipelineOptions`, and `tests/analysis/synthesizeCharacterisation.test.ts`
   is the substitute for the machine attestation the prompt move could rely on.
8. `mitreTactics.ts` → `intel/`; `correlate.ts` → `timeline/`; the five persistence modules →
   `storage/`; `stateTypes.ts` + `canonicalEvent.ts` → `src/eventTypes/`. Together these clear
   roughly a third of the ledger, because the map already files them where they belong and only the
   files themselves have yet to move.
9. ~~`createApp`'s middleware (~2,350 lines in one function)~~ — done in #416: it is now 19 factories
   under `src/composition/`, each taking its dependencies by name. Then dashboard features as small
   vertical slices.

### Who owns what

#384 established the map and the gates, and took the two extractions that could be made provably
safe. It is closed. The size targets it defined did not disappear with it — each one now sits with
the issue that owns the work, so no number is a blocker without an assignee:

| Target | ≤ | Today | Owner |
|---|---|---|---|
| `analysis/pipeline.ts` | 800 | **591 — met** | [#418](https://github.com/hasamba/DFIR-Companion/issues/418) |
| `server.ts` | 800 | **623 — met** | [#416](https://github.com/hasamba/DFIR-Companion/issues/416) |
| `public/dashboard.html` inline JS | 2,000 | 1,964 — met | [#415](https://github.com/hasamba/DFIR-Companion/issues/415) |
| `public/dashboard.html` inline CSS | 800 | **4 — met** | [#415](https://github.com/hasamba/DFIR-Companion/issues/415) |
| `public/css/dashboard-*.css` (8 parts) | 800 | **489 max — met** | [#415](https://github.com/hasamba/DFIR-Companion/issues/415) |
| Files in `src/` over 800 lines | 0 | 10 | the ledger below |
| Flat files in `src/analysis/` | 0 | 296 | whichever extraction touches them |
| Boundary ledger | 10 | 39 | shrinks as the above land |

**The ratchets hold every one of these flat in the meantime.** `check:size` freezes each file at its
recorded length, `check:imports` at one known cycle, `check:boundaries` at the recorded violations.
Nothing on this list can get worse while nobody is working on it — which is the whole reason the
gates were built before the extractions rather than after.

Two of these numbers moved the *wrong* way during #384, from ordinary parallel work: the dashboard's
inline script grew by 110 lines and `src/analysis/` gained six files. That is not a failure of the
gates — they froze the new numbers as soon as they landed — but it is the argument for #415 and #416
having owners rather than waiting.

**`public/css/dashboard-*.css` was a new row, not a new problem.** #415 moved the CSS out of the
`<style>` blocks, which would otherwise have retired the `inline CSS` budget by making the gate stop
looking: `check-file-size.mjs` walks `public/js` and now `public/css` too, so the 3,224 lines are
still ledgered and still shrink-only, at their new address. A budget a file can escape by changing
extension is not a budget.

---

## The dashboard client

The five layers above describe `companion/src`. The browser half has its own shape, and since #415
it has a written answer to the question that governs it.

- **`public/css/dashboard-*.css`** — the stylesheet, in eight cascade-ordered parts. Was fourteen
  inline `<style>` blocks, then one 3,261-line file. The parts are a pure byte split: concatenating
  them in link order reproduces that file exactly, which is what keeps the cascade unchanged.
- **`public/js/dashboard-*.js`** — pure helpers extracted from the inline script: escaping, time
  formatting, text and prevalence shapes, glyphs, filters, IOC verdicts, value derivations and HTML
  fragment builders. Classic scripts rather than ES modules, deliberately;
  [`dashboard-escape.js`](public/js/dashboard-escape.js) carries the argument.
- **`public/js/<feature>.js`** — feature modules with their own DOM: the graph views, the command
  palette, settings search, the hunt workbench, the diagnostics panel, the case-load progress bar.
- **`public/js/dashboard-state.js`** — **who owns dashboard state.** Read this before moving
  anything else out of the inline script.

The last one is the one that matters, because it is what the remaining ~18,000 lines are blocked on.
Move a function that reads `lastState` and you have to decide who owns `lastState` first. The file
answers that from measurement rather than taste — of 422 top-level bindings, 145 are never written,
231 more are read by five functions or fewer, and the two hottest have **one writer each** — and
draws three tiers from it: the case snapshot and the cross-cutting selection are owned centrally,
and the other 231 bindings move into their feature's module and stay private. It also records what
was rejected (one store for all 408; a reactive layer; per-feature objects with no centre) and why.

Every module under `public/js/` and `public/css/` must be listed in `STATIC_ASSETS`
(`src/http/staticAssets.ts`) or it 404s in production with no other symptom.
`tests/settings/settingsSearch.test.ts` pins that, walking the import graph so a transitive import
cannot be missed either.

