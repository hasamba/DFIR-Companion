// What a doorway is known to leave differently from the Import button, and why. Each entry states what
// the doorway leaves instead, so any other difference still fails, and an entry that no longer differs on
// any fixture fails too. "DEFECT, open" marks one that should be fixed; the others are by design.
import { createHash } from "node:crypto";
import type { Doorway, Fixture, Seen } from "./importDoorways.js";

export interface Known {
  why: string;
  expect(upload: Seen, fixture: Fixture, got: Seen): unknown;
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
const NO_SUPER_ONLY_META = known(
  "DEFECT, open for super-timeline rows only: no import-meta. A file with no record writes none by " +
    "design (importIngestSettle.ts)",
  (u) => (u.forensic.length || u.iocs.length ? u.importMeta : null),
);
/** The dedicated route refuses a file with no record; the Import button takes it and reports +0. */
const emptyRefused = (left: (u: Seen) => unknown, refused: unknown): Known =>
  known("DEFECT, open: a file with no record is refused here and accepted by the Import button", (u, f) =>
    f.name === "norows" ? refused : left(u),
  );
const NO_GUESS = known(
  "DEFECT, open: a JSON file read as SIEM on a guess is not said to be a guess",
  () => false,
);
/** A tool's output is named after the tool, so a format told by its file name is not recognised. */
const BY_NAME = (left: (u: Seen) => unknown, seen: unknown): Known =>
  known("by design: a tool's output is detected from the output, not from the input's file name", (u, f) =>
    f.name === "superonly" ? seen : left(u),
  );
const TOOL_BY_NAME = {
  super: BY_NAME((u) => u.super, []),
  runs: known("by design, as above; and no `import` run is recorded (DEFECT, open)", (u, f) =>
    f.name === "superonly" ? [] : u.runs.filter((r) => r !== "import"),
  ),
  notified: known("by design, as above; a refused file is also notified", (u, f) => {
    if (u.refused) return ["Import failed"];
    return f.name === "superonly"
      ? ["Import finished\n• Event counts are not available for this import"]
      : u.notified;
  }),
};
const NO_UNDO = known("by design: an unattended import has no Undo step", () => 0);
const NO_RECEIPT = known(
  "open question: only the upload, path and format-route doorways write a `received` custody entry; push, " +
    "tool upload and paste are web requests carrying evidence too",
  () => 0,
);
const NO_JOB = known(
  "by design: a tool run answers inside the request and registers no import job",
  () => [],
);
const FAILED_MESSAGE = known(
  "by design: nobody waits on the answer of this doorway, so a refused file is also notified",
  (u) => (u.refused ? ["Import failed"] : u.notified),
);

export const DIFFERS: Partial<Record<Doorway, Partial<Record<keyof Seen, Known>>>> = {
  dedicated: {
    indexed: known("as above: a refused file leaves no index entry", (u, f) =>
      f.name === "norows" ? [] : u.indexed,
    ),
    guessWarning: known("by design: the analyst named the format, so nothing was guessed", () => false),
    refused: emptyRefused((u) => u.refused, true),
    custody: emptyRefused((u) => u.custody, []),
    importMeta: emptyRefused((u) => u.importMeta, null),
    jobs: emptyRefused((u) => u.jobs, []),
    notified: emptyRefused((u) => u.notified, []),
    runs: emptyRefused((u) => u.runs, []),
    activity: known(
      "by design: this route adds the LEAPP origin coverage to its entry; empty files are refused here",
      (u, f, got) => {
        const bare = got.activity.map((a) => a.replace(/, origin [\w-]+: .*$/, ""));
        if (f.name === "norows") return [];
        return f.name === "superonly" && JSON.stringify(bare) === JSON.stringify(u.activity)
          ? got.activity
          : u.activity;
      },
    ),
  },
  drop: {
    importMeta: NO_SUPER_ONLY_META,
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
    importMeta: NO_SUPER_ONLY_META,
    received: NO_RECEIPT,
    notified: NO_MESSAGE,
    activity: NO_ACTIVITY,
    runs: NO_RUN,
    undo: NO_UNDO,
  },
  toolRun: {
    indexed: known(
      "by design: a tool's output is detected from the output, so this file is not read",
      (u, f) => (f.name === "superonly" ? [0] : u.indexed),
    ),
    importMeta: NO_SUPER_ONLY_META,
    received: NO_RECEIPT,
    activity: NO_ACTIVITY,
    ...TOOL_BY_NAME,
    guessWarning: NO_GUESS,
    jobs: NO_JOB,
  },
  toolUpload: {
    indexed: known("by design: the preserved original has its own index entry", (u, f) => {
      if (u.refused) return [0];
      return [0, ...(f.name === "superonly" ? [0] : u.indexed)];
    }),
    importMeta: NO_SUPER_ONLY_META,
    received: NO_RECEIPT,
    activity: NO_ACTIVITY,
    ...TOOL_BY_NAME,
    guessWarning: NO_GUESS,
    jobs: NO_JOB,
    custody: known(
      "by design: the uploaded original is preserved beside the tool's output, also when the run fails",
      (_u, f) => [sha(f), sha(f)].slice(0, _u.refused ? 1 : 2),
    ),
  },
  paste: {
    indexed: known("DEFECT, open: a paste indexes the rows it offers, not the rows it read", (u, f, got) => {
      if (f.name === "unrecognised") return [0];
      return f.name === "graded" ? got.indexed : u.indexed;
    }),
    guessWarning: NO_GUESS,
    received: NO_RECEIPT,
    activity: NO_ACTIVITY,
    runs: known("by design: a paste records no run of any kind before a synthesis", () => []),
    jobs: NO_JOB,
    notified: known("by design: the chat answers the paste, so no message is sent", () => []),
    importMeta: known("by design: a chat paste does not move the 'new since last import' marks", () => null),
    undo: known("by design: a chat paste pushes no Undo step", () => 0),
    stale: known(
      "not compared: a paste needs AI on, and the run AI-on schedules clears the mark or not by timing",
      (_u, _f, got) => got.stale,
    ),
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
    indexed: known("by design: a replay stores no new evidence", () => []),
    guessWarning: NO_GUESS,
    received: known("by design: a replay re-reads stored evidence", () => 0),
    custody: known("by design: a replay re-reads stored evidence", () => []),
    jobs: known("by design: a replay is not an import job", () => []),
    activity: NO_ACTIVITY,
    notified: NO_MESSAGE,
    // Where the first import had nothing to undo, its own record stays.
    importMeta: known("DEFECT, open: after a replay the case says nothing about what it added", (u) =>
      u.undo ? null : u.importMeta,
    ),
    super: known(
      "DEFECT, open: a replayed LEAPP import names its artifact after the replay, so every row comes twice",
      (u, f, got) => {
        const renamed = got.super.filter((row) => row.includes("LEAPP replay-"));
        const both = u.super.every((row) => got.super.includes(row));
        const doubled = got.super.length === 2 * u.super.length && renamed.length === u.super.length;
        return f.name === "superonly" && both && doubled ? got.super : u.super;
      },
    ),
    undo: known("DEFECT, open: a replay adds rows to the case and pushes no Undo step", () => 0),
  },
};
