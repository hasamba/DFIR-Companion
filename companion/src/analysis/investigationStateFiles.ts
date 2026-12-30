// The state/*.json files that hold INVESTIGATION DATA — timeline, findings, IOCs, the asset graph
// state, analyst decisions (scope/legitimate/tags/comments/playbook) — as opposed to machine/
// account/transient config (AI run status, external-enrichment opt-in, anonymization config, remote
// export ids, in-flight hunts, forensic-gate display preference). Used by BackupManager to decide
// which files to snapshot before synthesis/import so a bad run can be rolled back.
//
// The state/analysis-runs/ ledger is deliberately NOT listed (#2143). It is an append-only,
// hash-chained audit record of every run; a restore rewinds state, and rewinding the ledger would
// erase the record of the very run being rolled back. It travels with the case in .dfircase
// archives instead, which walk the whole case directory.
//
// Three Watson files are also deliberately NOT listed (R6, NEVER_SNAPSHOT_STATE_FILES below):
// - watson-history.jsonl is append-only across a restore. A restore rewinds watson-chat.json, but
//   the history keeps every turn it ever had, including turns the restored chat no longer holds. It
//   is a record, like the analysis-runs/ ledger.
// - watson-mask-roster.json is never rewound. It holds every name Watson's chat ever had to mask; the
//   history keeps old answers that may carry those names, so a rewound roster would let them leak.
// - hunt-fingerprints.json is never rewound. A restore must not make a hunt that already ran look
//   un-run, because that would let a duplicate launch through the re-run check.
//
// Published shift handoffs (#3239) live in the state/handoff-checkpoints/ FOLDER, one write-once file
// each, and are deliberately in neither list: a handoff is a record of what was handed over, so a
// restore must not erase one. Only the files named here are snapshotted or restored; the export walks
// the whole case folder, so the checkpoints travel with the case.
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
] as const;

// Binary state is copied beside the JSON backup manifest rather than base64-encoded into it. A
// multi-gigabyte SQLite case must never be turned into one V8 string merely to make a backup.
export const SNAPSHOT_BINARY_STATE_FILES = ["investigation.sqlite"] as const;

// State files a restore must never touch. Not in SNAPSHOT_STATE_FILES, so the backup never reads them
// and the restore never writes them. They still travel with a case export, which walks the folder.
/** Watson's durable mask roster (watson/rosterRead.ts): a superset of every roster the chat saved. */
export const WATSON_ROSTER_FILE = "watson-mask-roster.json";

export const NEVER_SNAPSHOT_STATE_FILES = [
  "watson-history.jsonl",
  WATSON_ROSTER_FILE,
  "hunt-fingerprints.json",
  // #3309: every hunt the analyst reported running. A restore must not make a run they really did
  // look un-run, or it would be suggested again.
  "hunt-reported-runs.json",
  // #3230: analyst records of real-world containment actions (a host isolated, an account reset). An
  // import undo or a synthesis rollback does not un-isolate a host, so a restore never rewinds them.
  "containment.json",
  // #3336: offline-collector build records (a restore must not erase that a collector was built) and
  // their auto passwords (a secret, never copied into a backup — see caseSecretPaths.ts).
  "collector-builds.json",
  "collector-build-secrets.json",
  // #4385: the indicator list the analyst checked and what it found. A rollback must not rewind it.
  "indicator-check.json",
] as const;
