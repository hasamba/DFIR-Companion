// GUARDRAIL: however a record writes its time, the stored time is ISO UTC and the record's own, or it
// is empty (shown as unknown). Never the raw text, and never another moment.
//
// Every sample that writes an ISO time is imported once per spelling in importTimeSpellings.ts. A new
// time pattern anywhere in src/ that no spelling matches fails the second test: add the spelling.
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { startImportHarness, type ImportHarness } from "./importHarness.js";
import { at } from "./importSampleKit.js";
import { IMPORT_SAMPLES, sampleId, VARIANT_SAMPLES, type Row } from "./importSamples.js";
import { spell, TIME_SPELLINGS } from "./importTimeSpellings.js";

// Two server zones, east and west of UTC and neither of them the +03:00 spelling: a time read in the
// server's zone shows, and the answer must be the same under both.
const SERVER_ZONES = ["Asia/Kolkata", "America/Sao_Paulo"];

const WRITTEN = /2026-05-14[T ]12:\d\d:\d\d(\.\d+)?(Z|\+00:?00)?/g;
const WRITTEN_ONCE = new RegExp(WRITTEN.source);
const STORED = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/;

/** Kept as written on purpose: day or month first cannot be told (#3750); a date states no clock. */
const NUMERIC_OR_DATE = "date only; us; us, twelve hour";

/**
 * What breaks the law today, by sample: the spellings it gets wrong. An entry that keeps it fails.
 * "other" is a record that holds no time of its own and is dated at import.
 */
const KNOWN: Readonly<Record<string, string>> = {
  wazuh: NUMERIC_OR_DATE,
  thor: NUMERIC_OR_DATE,
  sysdig: NUMERIC_OR_DATE,
  hayabusa: NUMERIC_OR_DATE,
  aws: NUMERIC_OR_DATE,
  azurestoragelog: NUMERIC_OR_DATE,
  chainsaw: NUMERIC_OR_DATE,
  cloud: NUMERIC_OR_DATE,
  evtxxml: NUMERIC_OR_DATE,
  graph: NUMERIC_OR_DATE,
  guardduty: NUMERIC_OR_DATE,
  gws: NUMERIC_OR_DATE,
  hindsight: NUMERIC_OR_DATE,
  kape: NUMERIC_OR_DATE,
  leapp: NUMERIC_OR_DATE,
  mdehunting: NUMERIC_OR_DATE,
  memory: NUMERIC_OR_DATE,
  network: NUMERIC_OR_DATE,
  okta: NUMERIC_OR_DATE,
  plaso: NUMERIC_OR_DATE,
  securityonion: NUMERIC_OR_DATE,
  siem: NUMERIC_OR_DATE,
  linuxpersist: "other",
  m365: "date only",
  macfsevent: "date only",
  macos: NUMERIC_OR_DATE,
  macospersist: "other",
  macspotlightusage: "date only",
  socrates: "date only",
};

const ROWS: Row[] = Object.keys(TIME_SPELLINGS).map((_, i) => ({
  host: `ACME-WS${String(i + 1).padStart(2, "0")}`, // one machine each: rows of one machine aggregate
  addr: `203.0.113.${i + 1}`,
  minute: i,
}));
const OWN = ROWS.map((r) => at(r).toISOString());

/**
 * The spellings no reader has to place. Every other one states a date and a clock, so a record read
 * from the iso spelling must be read from it too: "unknown" there is a lost time.
 */
const UNPLACED: Readonly<Record<string, string>> = {
  "date only": "no clock",
  us: "month-first and day-first cannot be told for most days (#3750)",
  "us, twelve hour": "month-first and day-first cannot be told for most days (#3750)",
};
const names = Object.keys(TIME_SPELLINGS);

/**
 * OPEN: spellings with a full date and time that a sample's importer drops before the shared reader
 * sees them, so the record's time is lost. By name, per sample; an entry that is read again fails.
 */
const EPOCH_AND_COMPACT = "compact; compact, dashed; epoch milliseconds; epoch seconds";
const ISO_ONLY =
  "apache; apache, bracketed; compact; compact, dashed; compact, iso; epoch milliseconds; epoch seconds";
const FSEVENTS =
  "apache; apache, bracketed; compact; compact, dashed; compact, iso; ctime; epoch milliseconds; epoch seconds; iso, no zone; kibana; slashed; spaced; syslog";
const NOT_READ: Readonly<Record<string, string>> = {
  ...Object.fromEntries(
    "aws azureappgateway azuredns azurestoragelog azuretraffic chainsaw evtxxml exporterflow gcpflowlog graph guardduty gws hayabusa leapp m365 mdehunting nuclei plaso siem"
      .split(" ")
      .map((id) => [id, ISO_ONLY]),
  ),
  ...Object.fromEntries(
    "cloud hindsight kape macos memory network okta sysdig thor wazuh"
      .split(" ")
      .map((id) => [id, EPOCH_AND_COMPACT]),
  ),
  securityonion: "apache; apache, bracketed; compact; compact, dashed; compact, iso",
  velociraptor: "apache; apache, bracketed; compact; compact, iso; ctime; rfc1123; slashed; syslog",
  sentinellinux:
    "apache; apache, bracketed; compact; compact, dashed; compact, iso; ctime; epoch milliseconds; epoch seconds; rfc1123; slashed; syslog",
  syslog:
    "apache; apache, bracketed; compact; compact, dashed; compact, iso; ctime; epoch milliseconds; epoch seconds; go; kibana; rfc1123; slashed; spaced; spaced, UTC; spaced, Z; syslog",
  linuxpersist: FSEVENTS,
  macospersist: FSEVENTS,
  macspotlightusage:
    "apache; apache, bracketed; compact; compact, dashed; compact, iso; ctime; epoch milliseconds; epoch seconds; kibana; rfc1123; slashed; syslog",
  // These fold the rows into one and order the raw texts, so mixed spellings lose the first time.
  k8s: "iso",
  socrates: "iso",
};

/** The rows, by spelling index, whose own time some event carries (the year may be assumed). */
const placed = (events: readonly { timestamp: string; endTimestamp?: string }[]): string[] => {
  const held = new Set(
    events
      .flatMap((e) => [e.timestamp, e.endTimestamp ?? ""])
      .map((t) => (STORED.test(t) ? t.slice(4, 19) : "")),
  );
  return names.filter((_, i) => held.has(OWN[i].slice(4, 19)));
};

/** Whether `stored` can be one of the records' own times: a date only, or a time with no year. */
const own = (stored: string): boolean =>
  stored.startsWith(`${OWN[0].slice(0, 10)}T00:00:00`) ||
  OWN.some((iso) => iso.slice(4, 19) === stored.slice(4, 19));

let harness: ImportHarness;
beforeAll(async () => {
  harness = await startImportHarness();
});
afterAll(async () => {
  await harness?.stop();
});

describe("import time formats", () => {
  it(
    "stores a full date and time as that UTC instant, and anything else as unknown",
    async () => {
      const broke: Record<string, string> = {};
      let reached = 0;
      const lost: Record<string, string[]> = {};
      const control = new Map<string, string[]>();
      const samples = [...IMPORT_SAMPLES, ...VARIANT_SAMPLES];
      for (const [zone, sample] of SERVER_ZONES.flatMap((z) => samples.map((s) => [z, s] as const))) {
        process.env.TZ = zone;
        if (!sample.timed || !WRITTEN_ONCE.test(sample.render(ROWS.slice(0, 1)))) continue;
        reached++;
        const id = sampleId(sample);
        if (!control.has(id)) {
          const plain = await harness.parse(sample, sample.render(ROWS)).catch(() => null);
          control.set(id, placed(plain?.events ?? []));
        }
        // One file, one spelling per record: record `i` is minute `i`, so its time says how to write it.
        const text = sample.render(ROWS).replace(WRITTEN, (found) => {
          const t = new Date(`${found.slice(0, 10)}T${found.slice(11, 19)}Z`);
          return spell(names[t.getUTCMinutes()] ?? "iso", t);
        });
        const parsed = await harness.parse(sample, text).catch(() => null);
        for (const { timestamp } of parsed?.events ?? []) {
          if (timestamp === "" || (STORED.test(timestamp) && own(timestamp))) continue;
          const name = names.find((n, i) => spell(n, at(ROWS[i])) === timestamp) ?? "other";
          broke[`${sampleId(sample)} | ${name}`] = timestamp;
        }
        const read = new Set(placed(parsed?.events ?? []));
        const missing = control.get(id)!.filter((n) => !read.has(n) && !(n in UNPLACED));
        if (missing.length) lost[id] = [...new Set([...(lost[id] ?? []), ...missing])].sort();
      }
      expect(reached).toBeGreaterThan(30 * SERVER_ZONES.length);
      const got: Record<string, string[]> = {};
      for (const key of Object.keys(broke)) {
        const [id, name] = key.split(" | ");
        if (!got[id]?.includes(name)) (got[id] ??= []).push(name);
      }
      const listed = Object.fromEntries(Object.entries(got).map(([id, n]) => [id, n.sort().join("; ")]));
      expect(listed, JSON.stringify(broke, null, 1)).toEqual(KNOWN);
      expect(Object.fromEntries(Object.entries(lost).map(([id, n]) => [id, n.join("; ")]))).toEqual(NOT_READ);
    },
    timeBudget(120_000),
  );

  it("has a spelling for every time pattern the code holds", () => {
    const root = fileURLToPath(new URL("../../src", import.meta.url));
    const at0 = new Date(Date.UTC(2026, 4, 4, 9, 5, 7));
    const samples = Object.keys(TIME_SPELLINGS).map((name) => spell(name, at0));
    const unmatched: string[] = [];
    for (const file of readdirSync(root, { recursive: true, encoding: "utf8" })) {
      if (!file.endsWith(".ts")) continue;
      const source = ts.createSourceFile(
        file,
        readFileSync(`${root}/${file}`, "utf8"),
        ts.ScriptTarget.Latest,
      );
      const visit = (node: ts.Node): void => {
        if (ts.isRegularExpressionLiteral(node) && isTimePattern(node.text)) {
          const cut = node.text.lastIndexOf("/");
          const re = new RegExp(node.text.slice(1, cut), node.text.slice(cut + 1).replace("g", ""));
          if (!samples.some((s) => re.test(s))) unmatched.push(`${file.replaceAll("\\", "/")} ${node.text}`);
        }
        ts.forEachChild(node, visit);
      };
      visit(source);
    }
    expect(unmatched.filter((u) => !NOT_A_RECORD_TIME.some((name) => u.includes(name)))).toEqual([]);
  }, 60_000);
});

/** A four-digit year and a clock. */
const isTimePattern = (literal: string): boolean =>
  literal.includes("\\d{4}") && /\\d\{[\d,]+\}\)?:/.test(literal);

/** Files whose pattern reads a whole log line, the time with the text after it. */
const NOT_A_RECORD_TIME = ["analysis/rcloneImport.ts", "analysis/dropReviewClassify.ts"];
