// The record laws: what must hold for the records of ANY import format, asked of every sample in
// importSamples.ts through the product's dispatch and pipeline, in this process (importHarness.ts).
// importRecordLaws.test.ts and importKeyLaws.test.ts each run half of them, to keep each file short.
//
// Each law returns what is wrong for one sample, or null where the sample cannot be asked (what it
// declares says so). KNOWN lists the samples that break a law today, each with why. A listed sample
// that stops breaking its law fails the test, so the lists only get shorter.
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { decodeImportedText } from "../../src/ingest/decodeText.js";
import { detectImportKind } from "../../src/analysis/importDetect.js";
import { timeBudget } from "../helpers/poll.js";
import { startImportHarness, type ImportHarness, type Parsed } from "./importHarness.js";
import { KNOWN, type Law } from "./importRecordKnown.js";
import { at } from "./importSampleKit.js";
import { sampleId, IMPORT_SAMPLES, VARIANT_SAMPLES, type ImportSample, type Row } from "./importSamples.js";
import { sayings, type Event } from "./snapshot.js";

// A zone that is not UTC, so a time read as the server's local time shows on every machine.
process.env.TZ = "Asia/Kolkata";

const SAMPLES = [...IMPORT_SAMPLES, ...VARIANT_SAMPLES];
const ADDRS = ["203.0.113.7", "203.0.113.70", "198.51.100.7"];
const ROWS: Row[] = ADDRS.map((addr, i) => ({ host: "ACME-WS01", addr, minute: 10 + i }));
/** A day and an odd number of hours and minutes, so a swapped day, month or hour shows. */
const SHIFT = 24 * 60 + 67;

/** A format whose whole file is one record: there is no "other record" to compare or to break. */
const ONE_RECORD = new Set(["diskimagelog", "wer", "email", "mobsfpermission", "pstranscript", "sandbox"]);
/** Formats whose rows name no year: the importer takes one, so only the rest of the time is compared. */
const NO_YEAR = new Set(["asa", "snort"]);
/** Formats a file's NAME announces: giving another file one of their names is not a neutral rename. */
const NAME_SAYS = new Set(["leapp", "bashhistory", "combinedlog"]);
const OTHER: Record<string, string> = {
  host: "ACME-WS02",
  addr: "203.0.113.99",
  user: "bob",
  hash: "cd".repeat(32),
  path: "C:\\Windows\\Temp\\other.exe",
  pid: "5151",
};

type Check = (s: ImportSample) => Promise<string[] | null> | string[] | null;

let harness: ImportHarness;
const cache = new Map<string, Promise<Parsed>>();
const parsed = (s: ImportSample, text: string): Promise<Parsed> => {
  const key = `${s.kind} ${s.file} ${text}`;
  let found = cache.get(key);
  if (!found) cache.set(key, (found = harness.parse(s, text)));
  return found;
};
const said = (p: Parsed) => ({
  events: sayings(p.events as unknown as Event[]),
  iocs: p.iocs.map((i) => `${i.type}:${i.value}`).sort(),
});
const same = async (s: ImportSample, a: string, b: string, what: string): Promise<string[]> =>
  JSON.stringify(said(await parsed(s, a))) === JSON.stringify(said(await parsed(s, b))) ? [] : [what];

const reverseKeys = (v: unknown): unknown =>
  Array.isArray(v)
    ? v.map(reverseKeys)
    : v && typeof v === "object"
      ? Object.fromEntries(
          Object.entries(v)
            .reverse()
            .map(([k, x]) => [k, reverseKeys(x)]),
        )
      : v;

/** One quoted-CSV or tab-separated line, cut into its raw cells. */
const cells = (line: string, tab: boolean): string[] =>
  tab ? line.split("\t") : (line.match(/("(?:[^"]|"")*"|[^,]*)(,|$)/g) ?? []).map((c) => c.replace(/,$/, ""));

function reordered(s: ImportSample, text: string): string | null {
  if (s.form === "json") return JSON.stringify(reverseKeys(JSON.parse(text)));
  if (s.form === "ndjson")
    return text
      .split("\n")
      .map((l) => (l ? JSON.stringify(reverseKeys(JSON.parse(l))) : l))
      .join("\n");
  if (s.form !== "csv" && s.form !== "tsv") return null;
  const tab = s.form === "tsv";
  return text
    .split("\n")
    .map((l) => {
      if (!l) return l;
      const all = cells(l, tab);
      if (!tab && all.at(-1) === "" && !l.endsWith(",")) all.pop();
      return all.reverse().join(tab ? "\t" : ",");
    })
    .join("\n");
}

/** The same file with one record that cannot be read, between the good ones. */
function broken(s: ImportSample, text: string): string | null {
  // One bad record inside a JSON document makes the whole document invalid: only line-based files.
  if (ONE_RECORD.has(s.kind) || s.form === "document" || s.form === "json") return null;
  const all = text.split("\n");
  // After the first record, and never inside a "#" head.
  const head = all.findIndex((l) => !l.startsWith("#"));
  const first = head + (s.form === "csv" || s.form === "tsv" ? 2 : 1);
  all.splice(first, 0, s.form === "ndjson" ? '{"broken": ' : "@@ not a record @@");
  return all.join("\n");
}

const represented = (p: Parsed): number => p.events.reduce((n, e) => n + (e.count ?? 1), 0);
const sum = (counts: Record<string, number>): number => Object.values(counts).reduce((a, b) => a + b, 0);
const leftOut = (p: Parsed): number => (p.counts.dropped ?? 0) + sum(p.skipped) + sum(p.omitted);
const NOTE_OF_LOSS = /malformed|skipped|unparse|could not|not read|dropped|truncat|omitted|capped|over the/i;

async function grows(s: ImportSample, one: Row, two: Row): Promise<boolean> {
  const alone = await parsed(s, s.render([one]));
  const both = await parsed(s, s.render([one, two]));
  return both.events.length > alone.events.length;
}

const LAWS: Record<Law, Check> = {
  async time(s) {
    const base = await parsed(s, s.render(ROWS));
    if (base.events.length === 0) return ["no event"];
    if (!s.timed) return base.events.filter((e) => e.timestamp).map((e) => `a time: ${e.timestamp}`);
    const moved = await parsed(s, s.render(ROWS.map((r) => ({ ...r, minute: r.minute + SHIFT }))));
    const odd = base.events.find((e) => !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/.test(e.timestamp));
    if (odd) return [`not a UTC time: "${odd.timestamp}"`];
    const cut = NO_YEAR.has(s.kind) && s.file !== "asa-dated.log" ? 4 : 0;
    const times = (p: Parsed, minus: number) =>
      p.events
        .map((e) => new Date(Date.parse(e.timestamp) - minus * 60_000).toISOString().slice(cut, 19))
        .sort();
    const own = new Set(ROWS.map((r) => at(r).toISOString().slice(cut, 19)));
    const wrong = times(base, 0).filter((t) => !own.has(t));
    if (wrong.length) return [`not a record's time: ${wrong.join(" ")}`];
    return JSON.stringify(times(moved, SHIFT)) === JSON.stringify(times(base, 0))
      ? []
      : [`shifted: ${times(moved, SHIFT).join(" ")} for ${times(base, 0).join(" ")}`];
  },

  async layout(s) {
    const text = s.render(ROWS);
    const forms: Record<string, string> = {
      "byte-order mark": `\uFEFF${text}`,
      "CRLF line ends": text.replaceAll("\n", "\r\n"),
      "trailing blank line": `${text.replace(/\n$/, "")}\n\n`,
      "no final newline": text.replace(/\n$/, ""),
    };
    // A report's head is written from its first record, so its records cannot be reordered from here.
    if (s.form !== "document" && !ONE_RECORD.has(s.kind))
      forms["reversed records"] = s.render([...ROWS].reverse());
    const out: string[] = [];
    for (const [what, other] of Object.entries(forms)) out.push(...(await same(s, text, other, what)));
    return out;
  },

  async order(s) {
    const text = s.render(ROWS);
    const other = reordered(s, text);
    return other === null ? null : same(s, text, other, "key or column order");
  },

  async utf16(s) {
    const text = s.render(ROWS);
    const decoded = decodeImportedText(Buffer.from(`\uFEFF${text}`, "utf16le"));
    const out = decoded.replace(/^\uFEFF/, "") === text ? [] : ["decoded to other text"];
    const kind = detectImportKind(s.file, decoded);
    return kind === s.kind ? out : [...out, `read as ${kind}`];
  },

  async malformed(s) {
    const text = s.render(ROWS);
    const other = broken(s, text);
    if (other === null) return null;
    const clean = await parsed(s, text);
    const hurt = await parsed(s, other).catch((e: Error) => e);
    if (hurt instanceof Error) return [`the whole file failed: ${hurt.message.slice(0, 80)}`];
    const out: string[] = [];
    const after = said(hurt).events;
    if (said(clean).events.some((e) => !after.includes(e))) out.push("a good record changed or was lost");
    // The bad line may stay as a row of its own that shows it; otherwise its loss must be counted.
    const kept = hurt.events.some((e) => e.description.includes("not a record"));
    const noted = hurt.notes.some((n) => NOTE_OF_LOSS.test(n));
    if (!kept && leftOut(hurt) <= leftOut(clean) && !noted) out.push("the lost record is not counted");
    return out;
  },

  async identity(s) {
    if (ONE_RECORD.has(s.kind)) return null;
    const fields = [...(s.hasHost ? ["host"] : []), ...(s.hasAddr ? ["addr"] : []), ...s.carries];
    const one: Row = { host: "ACME-WS01", addr: "203.0.113.7", minute: 10 };
    const folded: string[] = [];
    for (const field of new Set(fields)) {
      const value = field === "pid" ? Number(OTHER[field]) : OTHER[field];
      if (!(await grows(s, one, { ...one, [field]: value }))) folded.push(field);
    }
    return folded;
  },

  async hostNames(s) {
    if (!s.hasHost || ONE_RECORD.has(s.kind)) return null;
    const out: string[] = [];
    for (const pair of [
      ["ACME-DC01.acme.example", "ACME-DC01.contoso.example"],
      ["192.0.2.10", "192.0.2.11"],
    ]) {
      const [a, b] = pair.map((host) => ({ host, addr: "203.0.113.7", minute: 10 }));
      const both = await parsed(s, s.render([a, b]));
      const text = JSON.stringify(both.events).toLowerCase();
      // The name a row is filed under: one shared by both machines merges them on the asset graph.
      const assets = both.events.map((e) => e.asset?.toLowerCase()).filter(Boolean);
      const shared = assets.length > 1 && new Set(assets).size === 1;
      if (shared || !(await grows(s, a, b)) || !pair.every((h) => text.includes(h.toLowerCase())))
        out.push(`${pair.join(" and ")} are one machine`);
    }
    return out;
  },

  async words(s) {
    const p = await parsed(s, s.render(ROWS));
    const all = JSON.stringify([p.events, p.iocs, p.notes]);
    return all.match(/\[object Object\]|\bundefined\b|\bNaN\b|Invalid Date/g) ?? [];
  },

  async accounting(s) {
    const p = await parsed(s, s.render(ROWS));
    if (ONE_RECORD.has(s.kind) || s.form === "document" || p.counts.total === undefined) return null;
    const out: string[] = [];
    if (p.counts.total !== ROWS.length) out.push(`${ROWS.length} records, counted ${p.counts.total}`);
    if (represented(p) + leftOut(p) < ROWS.length)
      out.push(`${ROWS.length} records, ${represented(p)} in events and ${leftOut(p)} reported left out`);
    // "aggregated" is records folded into a row that counts them; any other reason is a good record lost.
    const lost = leftOut(p) - (p.omitted.aggregated ?? 0);
    if (lost > 0) out.push(`${lost} good records reported left out`);
    return out;
  },

  async detection(s) {
    const out: string[] = [];
    for (const [what, rows] of [
      ["the file", ROWS],
      ["one record", ROWS.slice(0, 1)],
    ] as const) {
      const kind = detectImportKind(s.file, s.render(rows));
      if (kind !== s.kind) out.push(`${what} read as ${kind}`);
    }
    const ext = s.file.slice(s.file.lastIndexOf("."));
    const others = SAMPLES.filter((other) => !NAME_SAYS.has(other.kind)).map((other) => other.file);
    const names = new Set([`upload${ext}`, "export.txt", "data", ...others]);
    // csv and log are the AI's reading of a file no importer claimed, and unknown is a refusal.
    const fine = new Set([s.kind, "csv", "log", "unknown"]);
    const claimed = new Set<string>();
    for (const name of names) {
      const kind = detectImportKind(name, s.render(ROWS));
      if (!fine.has(kind)) claimed.add(kind);
    }
    return [...out, ...[...claimed].map((k) => `renamed, claimed by ${k}`)];
  },

  async cap(s) {
    if (ONE_RECORD.has(s.kind)) return null;
    const rows = Array.from({ length: 30 }, (_, i) => ({
      host: "ACME-WS01",
      addr: `203.0.113.${i + 1}`,
      minute: 10 + i * 7,
    }));
    vi.stubEnv("DFIR_MAX_EVENTS", "5");
    try {
      const all = await harness.parse(s, s.render(rows));
      // Against the rows given, not the count stated: an importer that cut the list may count what is left.
      const cut = represented(all) < rows.length;
      const noted = leftOut(all) > 0 || all.notes.some((n) => NOTE_OF_LOSS.test(n));
      return cut && !noted ? [`30 records, ${represented(all)} in events, no note`] : [];
    } finally {
      vi.unstubAllEnvs();
    }
  },
};

/** One test per law: the samples that break it are exactly the ones KNOWN lists. */
export function runLaws(title: string, laws: readonly Law[]): void {
  describe(title, () => {
    beforeAll(async () => {
      harness = await startImportHarness();
    });
    afterAll(async () => {
      await harness?.stop();
    });

    it.each(laws)(
      "%s",
      async (law) => {
        const broke: Record<string, string> = {};
        for (const s of SAMPLES) {
          const wrong = await Promise.resolve()
            .then(() => LAWS[law](s))
            .catch((e: Error) => [`threw: ${e.message.slice(0, 120)}`]);
          if (wrong?.length) broke[sampleId(s)] = wrong.join("; ");
        }
        const known = KNOWN[law] ?? {};
        const fresh = Object.entries(broke).filter(([id]) => !(id in known));
        expect(Object.fromEntries(fresh), `${law}: fix the importer, or add a reason to KNOWN`).toEqual({});
        const fixed = Object.keys(known).filter((id) => !(id in broke));
        expect(fixed, `${law}: these keep the law now; take them out of KNOWN`).toEqual([]);
      },
      timeBudget(150_000),
    );
  });
}
