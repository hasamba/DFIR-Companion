// Every file and folder the server keeps under a case's state/ folder is in exactly one of two lists
// here: restored by a state backup (SNAPSHOT_STATE_FILES, SNAPSHOT_BINARY_STATE_FILES), or never
// restored, with the reason (NEVER_RESTORED_STATE_FILES). tests/architecture/stateFileClasses.test.ts
// finds the paths from the code and fails on one that is in neither.
//
// The rule: an analyst decision or assertion about the evidence, and data derived from the evidence
// that must stay in step with the restored timeline, is restored. Never restored: an audit record, a
// secret, mask data (a rewind could let a name leak), a record of something done in the real world, an
// in-flight marker, a cost record, a machine or display setting, and a cache that is rebuilt.
//
// Used by BackupManager to decide which files to snapshot before synthesis/import so a bad run can be
// rolled back. A restore writes only the files the bundle holds, so a backup made before a file was
// listed leaves the current file alone. Never move a name OUT of this list: a restore refuses a bundle
// that names an unlisted file, so every older backup holding it would stop restoring.
export const SNAPSHOT_STATE_FILES = [
  "investigation.json", // legacy pre-SQLite core; retained in snapshots while a case still has one
  "false-positive.json", // analyst false-positive / known-good markers
  "ioc-attribution.json", // #2543 analyst IOC labels (attacker / ours / responder / unknown)
  "scope.json", // analyst investigation time-window
  "comments.json", // investigator comments on entities
  "tags.json", // analyst triage labels
  "notebook.json", // analyst notebook (hypotheses, notes)
  "hypotheses.json", // #140 status-tracked investigative hypotheses (analyst + auto-generated) — investigation data
  "report-meta.json", // human-authored report sections (title page, distribution, BIA, glossary…)
  "playbook.json", // response playbook (tracked checklist)
  "playbook-control.json", // per-case IR-templates toggle
  "asset-overrides.json", // analyst edits to the asset ↔ IoC graph (graph state)
  "customer.json", // customer-exposure targets (victim org domains/emails the analyst entered)
  "customer-exposure.json", // exposure summary (already password-stripped at write time)
  "synth-meta.json", // when synthesis last ran + findings diff (investigation history)
  "import-meta.json", // when the last import ran + timeline/IOC diff (investigation history)
  "hunt-outcomes.json", // #157 per-case hunting profile (what was hunted, what hit/missed) — investigation data
  "hunt-run-snapshots.json", // #80 per-fingerprint latest run snapshot, so a hunt re-run diff stays in sync with hunt-outcomes.json across an undo
  "saved-hunts.json", // #376 typed hunt templates and their execution history
  "dwell-windows.json", // analyst-defined attacker-presence windows (label/start/end) — investigation data
  "pinned-findings.json", // #220 analyst-pinned key findings (ordered shortlist) — analyst decision, travels with the case
  "cockpit.json", // #375 per-investigator review timestamps + audited cockpit decisions
  "host-scope.json", // host scope ledger decisions (clearances, out-of-scope) — signed analyst assertions, travel with the case
  "evidence-attestations.json", // #1111 analyst-attested EvidenceClass coverage — signed assertions, same reason as host-scope.json
  "collection-generations.json", // #1108/#1128 collection-generation ledger — signed analyst assertions, same reason as host-scope.json (#1138: was missing since #1108 shipped)
  "mobile-backup-generations.json", // #1132 mobile backup-pairing ledger — same reason as collection-generations.json
  "watson-chat.json", // Watson per-case AI chat (turns, proposals, memory) — investigation data, travels with the case
  "watson-held-queue.json", // #2918 held Watson promotions a re-grade queued for the chat — rewinds with the chat and the rows
  // Analyst decisions and assertions.
  "finding-outcome.json",
  "finding-workflow.json",
  "finding-severity-restore.json",
  "finding-tasks.json", // the steps written for each finding; keyed by the findings a restore rewinds
  "attribution-assertions.json",
  "remediation-boundaries.json",
  "source-trust.json",
  "clock-skew.json",
  "correlation-profile.json",
  "ioc-aliases.json", // merged IOCs: must rewind with the merge it records
  "host-duplicate-dismissals.json",
  "lateral-path-dismissals.json",
  "incident-type.json",
  "static-report-attestations.json",
  "served-locations.json",
  "sensitive-locations.json",
  "hunt-requirements.json",
  "collection-plan.json",
  "compliance-control.json", // the analyst's discovery date for the notification clocks
  "main-source.json",
  "learned-patterns.json", // learned from the dismissals a restore rewinds
  // Read from the imported evidence, so it must stay in step with the restored timeline.
  "cloud-coverage.json",
  "cloud-coverage-seen.json",
  "cloud-weaknesses.json",
] as const;

// Binary state is copied beside the JSON backup manifest rather than base64-encoded into it. A
// multi-gigabyte SQLite case must never be turned into one V8 string merely to make a backup.
export const SNAPSHOT_BINARY_STATE_FILES = ["investigation.sqlite"] as const;

/** Watson's durable mask roster (watson/rosterRead.ts): a superset of every roster the chat saved. */
export const WATSON_ROSTER_FILE = "watson-mask-roster.json";

const SECRET = "a secret, never copied into a backup (caseSecretPaths.ts)";
const MASK = "mask data: a rewound list could let a hidden name leak";
const REAL_WORLD = "a record of something done outside the case; a restore does not undo it";
const AUDIT = "an audit record; a rewind would erase what the restore rolls back";
const IN_FLIGHT = "tracks work in flight or on disk now, not case content";
const SETTING = "a machine, account or display setting";
const CACHE = "rebuilt from the case on demand";
const LEGACY = "the source of a one-time migration, no longer written";
const FOLDER = "a folder of write-once records; a backup copies single files only";

/**
 * State files and folders a restore must never touch, each with the reason. The backup never reads
 * them and the restore never writes them. They still travel with a case export, which walks the folder.
 */
export const NEVER_RESTORED_STATE_FILES: Readonly<Record<string, string>> = {
  "push-token.json": SECRET,
  "collector-build-secrets.json": SECRET,

  // Watson's history keeps every turn, also turns a restored chat no longer holds, and old answers
  // may carry names: the roster that masks them is never rewound.
  "watson-history.jsonl": AUDIT,
  [WATSON_ROSTER_FILE]: MASK,
  "anon-control.json": MASK,
  "anon-entities.json": MASK,
  "anon-discovered.json": MASK,
  "anon-map.json": MASK,
  "presidio-pending.json": MASK,
  "ai-authored-text.json": MASK,

  // A restore must not make a hunt that really ran look un-run: it would be launched again (#3309).
  "hunt-fingerprints.json": REAL_WORLD,
  "hunt-reported-runs.json": REAL_WORLD,
  // #3230: an import undo or a synthesis rollback does not un-isolate a host.
  "containment.json": REAL_WORLD,
  "collector-builds.json": REAL_WORLD, // #3336
  "indicator-check.json": REAL_WORLD, // #4385: the list the analyst checked and what it found
  "iris-export.json": REAL_WORLD,
  "jira-export.json": REAL_WORLD,
  "servicenow-export.json": REAL_WORLD,
  "clickup-export.json": REAL_WORLD,
  "notion-export.json": REAL_WORLD,
  "velo-hunt.json": REAL_WORLD,
  "velo-monitor.json": REAL_WORLD,
  "socrates-jobs.json": REAL_WORLD,
  "socrates-settled.json": REAL_WORLD,
  "ai-agent-runs.json": REAL_WORLD,
  "ai-agent-rows": REAL_WORLD,
  "ai-agent-filed-runs.json": REAL_WORLD,
  "hunt-client.json": REAL_WORLD,
  "tool-runs.json": REAL_WORLD,

  "analysis-runs": AUDIT, // #2143: append-only, hash-chained
  "handoff-checkpoints": FOLDER, // #3239: a handoff is a record of what was handed over
  "report-versions": FOLDER,
  "report-workflows": FOLDER,
  "report-releases": FOLDER,
  "safety-stops": FOLDER,
  "jev-grades.json": AUDIT, // what a paid AI review graded; the promote route reads it
  "ai-cost.json": "a cost record; money spent stays spent",
  "second-opinion.json": "QA scratch; accepted findings are in the case state",

  "jobs.sqlite": IN_FLIGHT,
  "hunt-held.json": IN_FLIGHT,
  "drop-status.json": IN_FLIGHT,
  "drop-review.json": IN_FLIGHT,
  "drop-inflight.json": IN_FLIGHT,
  "drop-batch-pending.jsonl": IN_FLIGHT,
  "drop-zip-progress": IN_FLIGHT,
  "stream-inflight.json": IN_FLIGHT,
  "pending_analysis.json": IN_FLIGHT,
  "watson-flow-stage": IN_FLIGHT,
  "hunt-upload-tmp": IN_FLIGHT,
  "offline-upload": IN_FLIGHT,
  backups: "the backups themselves",
  "import-undo-stack.json": "this machine's undo history; not part of the case",

  "ai-control.json": SETTING,
  "enrich-control.json": SETTING,
  "forensic-gate.json": SETTING,
  "confidence-control.json": SETTING,
  "report-template.json": SETTING,

  "playbook-hunts.json": CACHE,
  "playbook-language-hunts.json": CACHE,
  "starred-report.json": "a saved AI summary; synthesis and import never write it",
  "hunt-inventory.json": "built up from collected hunt results, and can be very large",

  "legitimate.json": LEGACY,
  "super-timeline.json": LEGACY,
  "super-timeline-labels.json": LEGACY,
};

export const NEVER_SNAPSHOT_STATE_FILES: readonly string[] = Object.keys(NEVER_RESTORED_STATE_FILES);
