// GUARDRAIL: rows that are joined because they name one file lose no detection's words. Two findings of
// one format about one file, imported together: each is found in the case afterwards, in a row or in a
// row's "also reported" note, or in the count of a row that says the same. An Info finding is counted,
// never quoted. See otherFindingsNote.ts.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { eventHashes } from "../../src/analysis/correlate.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { FILE_HASH, NO_FILE_HASH, SECOND_ADDR, TEXT_FEEDS, withHash } from "./importFoldFeeds.js";
import { startImportHarness, type ImportHarness } from "./importHarness.js";
import { IMPORT_SAMPLES, type ImportSample } from "./importSamples.js";

/** What makes the second record another finding: words of the sample's record, and what replaces them. */
const SECOND_FINDING: Readonly<Record<string, readonly (readonly [string, string])[]>> = {
  siem: [['"LogonType":"3"', '"LogonType":"10"']],
  chainsaw: [["Suspicious Encoded PowerShell", "Renamed System Binary"]],
  velociraptor: [["ESTAB", "SYN_SENT"]],
  mdehunting: [["ConnectionSuccess", "ConnectionFailed"]],
  thor: [
    ["ProcessCheck", "Filescan"],
    ["Malicious process found", "Known hacktool on disk"],
    ["YARA rule Test_Rule / test", "Hash IOC match"],
  ],
  socrates: [["Test_Rule_", "Other_Rule_"]],
};

/** Formats whose second finding can still be missing, each with why it is not this law's cause. */
const OTHER_REASON: Readonly<Record<string, string>> = {};

type Doc = Record<string, unknown>;

/** Every record of the file gets the same file hash, so the two findings name one file. */
const hashed = (record: Doc): Doc => {
  const out: Doc = { ...record, sha256: FILE_HASH };
  for (const key of ["EventData", "event_data"])
    if (out[key]) out[key] = { ...(out[key] as Doc), Hashes: `SHA256=${FILE_HASH}` };
  return out;
};

/** The hash on every object of a document, however its records are nested. */
const everyObject = (value: unknown): unknown => {
  if (Array.isArray(value)) return value.map(everyObject);
  if (!value || typeof value !== "object") return value;
  return hashed(Object.fromEntries(Object.entries(value).map(([k, v]) => [k, everyObject(v)])));
};

const records = (s: ImportSample, text: string): Doc[] =>
  s.form === "json"
    ? (JSON.parse(text) as Doc[])
    : text
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as Doc);

const file = (s: ImportSample, list: readonly Doc[]): string =>
  s.form === "json" ? JSON.stringify(list) : list.map((r) => JSON.stringify(r)).join("\n") + "\n";

/** The text as a note holds it: no brackets, one dash. */
const plain = (text: string): string =>
  text.replace(/[[\]]/g, "").replace(/ - /g, " — ").replace(/\s+/g, " ").trim();

const isJson = (s: ImportSample): boolean => s.form === "json" || s.form === "ndjson";

/** The findings of `said` that the joined rows neither show nor, for an Info one, count. */
const missing = (said: readonly ForensicEvent[], rows: readonly ForensicEvent[]): string[] => {
  const held = rows.map((e) => plain(e.description));
  const counted = held.some((text) => /and \d+ Info records? /.test(text));
  return said
    .filter((e) => !(e.severity === "Info" && counted))
    .map((e) => plain(e.description))
    .filter((text) => !held.some((h) => h.includes(text)));
};

describe("two findings about one file, joined into one row", () => {
  let harness: ImportHarness;
  beforeAll(async () => {
    harness = await startImportHarness();
  }, timeBudget(60_000));
  afterAll(() => harness?.stop());

  it(
    "covers every JSON format whose row can name a file and is no process of its own",
    async () => {
      const unlisted: string[] = [];
      for (const s of IMPORT_SAMPLES.filter((x) => x.form === "json" || x.form === "ndjson")) {
        const text = s.render([{ host: "ACME-WS01", addr: "203.0.113.5", minute: 10 }]);
        const whole =
          s.form === "json"
            ? JSON.stringify(everyObject(JSON.parse(text)))
            : file(s, records(s, text).map(hashed));
        const { events } = await harness.parse(s, whole);
        const named = events.some((e) => e.sha256 && e.pid === undefined && e.severity !== "Info");
        if (named && !SECOND_FINDING[s.kind]) unlisted.push(s.kind);
      }
      expect(unlisted).toEqual([]);
    },
    timeBudget(60_000),
  );

  it(
    "keeps the words of both, in every format that can name a file twice",
    async () => {
      const lost: string[] = [];
      let joined = 0;
      for (const [kind, changes] of Object.entries(SECOND_FINDING)) {
        const s = IMPORT_SAMPLES.find((x) => x.kind === kind)!;
        const first = hashed(
          records(s, s.render([{ host: "ACME-WS01", addr: "203.0.113.5", minute: 10 }]))[0],
        );
        let other = JSON.stringify(first);
        for (const [from, to] of changes) {
          expect(other, `${kind}: ${from}`).toContain(from);
          other = other.replaceAll(from, to);
        }
        const second = JSON.parse(other) as Doc;
        const said: ForensicEvent[] = [];
        for (const one of [first, second]) said.push(...(await harness.parse(s, file(s, [one]))).events);
        const both = await harness.parse(s, file(s, [first, second]));
        if (both.events.length < said.length) joined++;
        if (missing(said, both.events).length) lost.push(kind);
      }
      expect(lost.filter((kind) => !OTHER_REASON[kind])).toEqual([]);
      expect(Object.keys(OTHER_REASON).filter((kind) => !lost.includes(kind))).toEqual([]);
      expect(joined).toBeGreaterThan(1);
    },
    timeBudget(60_000),
  );

  it(
    "keeps the words of both in the CSV, XML and plain-line formats that can name a file",
    async () => {
      const kinds = IMPORT_SAMPLES.filter((s) => !isJson(s)).map((s) => s.kind);
      expect([...Object.keys(TEXT_FEEDS), ...Object.keys(NO_FILE_HASH)].sort()).toEqual(kinds.sort());
      const lost: string[] = [];
      let joined = 0;
      for (const [kind, feed] of Object.entries(TEXT_FEEDS)) {
        const s = IMPORT_SAMPLES.find((x) => x.kind === kind)!;
        const rows = ["203.0.113.5", SECOND_ADDR].map((addr) => ({
          host: "ACME-WS01",
          addr,
          minute: 10,
          hash: FILE_HASH,
        }));
        const said: ForensicEvent[] = [];
        for (const one of rows) said.push(...(await harness.parse(s, withHash(s, feed, [one]))).events);
        expect(
          said.some((e) => eventHashes(e).length),
          `${kind} shows no file hash`,
        ).toBe(true);
        const both = await harness.parse(s, withHash(s, feed, rows));
        if (both.events.length < said.length) joined++;
        if (missing(said, both.events).length) lost.push(kind);
      }
      expect(lost).toEqual([]);
      expect(joined).toBeGreaterThan(1);
    },
    timeBudget(90_000),
  );
});
