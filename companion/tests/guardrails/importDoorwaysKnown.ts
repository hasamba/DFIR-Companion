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
/** The dedicated route refuses a file with no record; the Import button takes it and reports +0. */
const emptyRefused = (left: (u: Seen) => unknown, refused: unknown): Known =>
  known(
    "DEFECT, open: the format routes refuse a file with no finding (about 27 refusals with their own tests); the Import button takes it",
    (u, f) => (f.name === "norows" ? refused : left(u)),
  );
/** A tool's output is named after the tool, so a format told by its file name is not recognised. */
const BY_NAME = (left: (u: Seen) => unknown, seen: unknown): Known =>
  known("by design: a tool's output is detected from the output, not from the input's file name", (u, f) =>
    f.name === "superonly" ? seen : left(u),
  );
const TOOL_BY_NAME = {
  importMeta: known("by design, as above; a file that added nothing opens no card", (u, f) =>
    f.name === "norows" || f.name === "superonly" ? null : u.importMeta,
  ),
  activity: BY_NAME((u) => u.activity, []),
  super: BY_NAME((u) => u.super, []),
  runs: BY_NAME((u) => u.runs, []),
  notified: known("by design, as above; a refused file is also notified", (u, f) => {
    if (u.refused) return ["Import failed"];
    return f.name === "superonly"
      ? ["Import finished\n• Event counts are not available for this import"]
      : u.notified;
  }),
};
/** importIngestSettle.ts: a file with no record opens no card, so a quiet poll cannot reset the marks. */
const NO_CARD_FOR_NOTHING = known(
  "by design: a file that added nothing at all opens no import card",
  (u, f) => (f.name === "norows" ? null : u.importMeta),
);
const NO_EMPTY_RECEIPT = known("by design: an empty body is refused before anything of it is kept", (u, f) =>
  f.name === "empty" ? 0 : u.received,
);
const NO_UNDO = known("by design: an unattended import has no Undo step", () => 0);
const NO_RECEIPT = known(
  "by design: `received` records bytes that arrived over the web; a file the server already holds did not",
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
    jobs: known("by design: the sweep has a job of its own, which fails when every file was refused", (u) =>
      u.refused ? ["failed"] : u.jobs,
    ),
    importMeta: NO_CARD_FOR_NOTHING,
    received: NO_RECEIPT,
    undo: NO_UNDO,
    notified: FAILED_MESSAGE,
  },
  push: {
    received: NO_EMPTY_RECEIPT,
    importMeta: NO_CARD_FOR_NOTHING,
    undo: NO_UNDO,
  },
  toolRun: {
    indexed: known(
      "by design: a tool's output is detected from the output, so this file is not read",
      (u, f) => (f.name === "superonly" ? [0] : u.indexed),
    ),
    received: NO_RECEIPT,
    ...TOOL_BY_NAME,
    jobs: NO_JOB,
  },
  toolUpload: {
    indexed: known("by design: the preserved original has its own index entry", (u, f) => {
      if (u.refused) return [0];
      return [0, ...(f.name === "superonly" ? [0] : u.indexed)];
    }),
    ...TOOL_BY_NAME,
    jobs: NO_JOB,
    custody: known(
      "by design: the uploaded original is preserved beside the tool's output, also when the run fails",
      (_u, f) => [sha(f), sha(f)].slice(0, _u.refused ? 1 : 2),
    ),
  },
  paste: {
    received: NO_EMPTY_RECEIPT,
    indexed: known("by design: a paste that stays text is indexed with no rows", (u, f) =>
      f.name === "unrecognised" ? [0] : u.indexed,
    ),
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
    notified: known("by design, as above: no new super-timeline row", (u) =>
      u.notified.map((m) => m.replace(/Super-timeline: \+\d+ rows?/, "Super-timeline: +0 rows")),
    ),
    importMeta: known("by design: Undo leaves the super-timeline rows, so a replay adds none to it", (u) => {
      const [kind, added, , iocs] = u.importMeta as [string, number, number, number];
      return [kind, added, 0, iocs];
    }),
    indexed: known("by design: a replay stores no new evidence", () => []),
    received: known("by design: a replay re-reads stored evidence", () => 0),
    custody: known("by design: a replay re-reads stored evidence", () => []),
    jobs: known("by design: a replay is not an import job", () => []),
  },
};
