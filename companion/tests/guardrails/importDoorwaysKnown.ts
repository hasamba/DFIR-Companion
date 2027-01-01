// What a doorway is known to leave differently from the Import button, and why. Each entry states what
// the doorway leaves instead, so any other difference still fails, and an entry that no longer differs on
// any fixture fails too. "DEFECT, open" marks one that should be fixed; the others are by design.
import { createHash } from "node:crypto";
import type { Doorway, Fixture, Seen } from "./importDoorways.js";

export interface Known {
  why: string;
  expect(upload: Seen, fixture: Fixture): unknown;
}

const known = (why: string, expect: Known["expect"]): Known => ({ why, expect });
const sha = (f: Fixture): string => createHash("sha256").update(f.text).digest("hex");

const NO_ACTIVITY = known(
  "DEFECT, open: no `import` entry in the case's activity log, so its history does not show the import",
  () => [],
);
const NO_RUN = known(
  "DEFECT, open: no `import` analysis run is recorded, so the import cannot be replayed or compared",
  (u) => u.runs.filter((r) => r !== "import"),
);
const NO_MESSAGE = known(
  "DEFECT, open: no `import finished` message reaches the notification channels",
  () => [],
);
const NO_UNDO = known("by design: an unattended import has no Undo step", () => 0);
const NO_RECEIPT = known("by design: a `received` custody entry is written for web uploads only", () => 0);
const NO_JOB = known(
  "by design: a tool run answers inside the request and registers no import job",
  () => [],
);
const FAILED_MESSAGE = known(
  "by design: nobody waits on the answer of this doorway, so a refused file is also notified",
  (u) => (u.refused ? ["Import failed"] : u.notified),
);

export const DIFFERS: Partial<Record<Doorway, Partial<Record<keyof Seen, Known>>>> = {
  drop: {
    received: NO_RECEIPT,
    runs: NO_RUN,
    undo: NO_UNDO,
    notified: FAILED_MESSAGE,
    jobs: known(
      "DEFECT, open (minor): the sweep's job ends `succeeded` when every file in it was refused",
      (u) => (u.refused ? ["succeeded"] : u.jobs),
    ),
  },
  push: {
    received: NO_RECEIPT,
    notified: NO_MESSAGE,
    activity: NO_ACTIVITY,
    runs: NO_RUN,
    undo: NO_UNDO,
  },
  toolRun: {
    received: NO_RECEIPT,
    activity: NO_ACTIVITY,
    runs: NO_RUN,
    notified: FAILED_MESSAGE,
    jobs: NO_JOB,
  },
  toolUpload: {
    received: NO_RECEIPT,
    activity: NO_ACTIVITY,
    runs: NO_RUN,
    notified: FAILED_MESSAGE,
    jobs: NO_JOB,
    custody: known(
      "by design: the uploaded original is preserved beside the tool's output, also when the run fails",
      (_u, f) => [sha(f), sha(f)].slice(0, _u.refused ? 1 : 2),
    ),
  },
  paste: {
    received: NO_RECEIPT,
    activity: NO_ACTIVITY,
    runs: known("by design: a paste records no run of any kind before a synthesis", () => []),
    jobs: NO_JOB,
    notified: known("by design: the chat answers the paste, so no message is sent", () => []),
    importMeta: known("by design: a chat paste does not move the 'new since last import' marks", () => null),
    undo: known("by design: a chat paste pushes no Undo step", () => 0),
    stale: known("by design: a paste starts a chat round, and the case runs with AI on for it", () => false),
    refused: known("by design: text no importer reads is kept as evidence Watson can search", (u, f) =>
      f.name === "unrecognised" ? false : u.refused,
    ),
    custody: known("by design: the pasted text is evidence whether or not an importer reads it", (u, f) =>
      f.name === "unrecognised" ? [sha(f)] : u.custody,
    ),
    forensic: known(
      "the content tagger's changes to a pasted row are held for approval, its MITRE technique too",
      (u) => u.forensic.map((row) => row.replace(',"T1021"', "")),
    ),
  },
  replay: {
    received: known("by design: a replay re-reads stored evidence", () => 0),
    custody: known("by design: a replay re-reads stored evidence", () => []),
    jobs: known("by design: a replay is not an import job", () => []),
    activity: NO_ACTIVITY,
    notified: NO_MESSAGE,
    importMeta: known("DEFECT, open: after a replay the case says nothing about what it added", () => null),
    undo: known("DEFECT, open: a replay adds rows to the case and pushes no Undo step", () => 0),
  },
};
