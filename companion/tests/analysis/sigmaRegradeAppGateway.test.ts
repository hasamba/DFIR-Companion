import { afterEach, describe, expect, it, vi } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { parseAppGateway } from "../../src/analysis/appGatewayImport.js";
import { parseCombinedLog } from "../../src/analysis/combinedLogImport.js";
import { sourceArtifactHash } from "../../src/analysis/canonicalEvent.js";
import { openCloudRecordStream } from "../../src/analysis/cloudStreamReader.js";
import { loadBundledSigmaRuleSet } from "../../src/analysis/sigmaBundledRules.js";
import { createSigmaImportGrader, type SigmaGradingSnapshot } from "../../src/analysis/sigmaImportGrade.js";
import { sameRecordNumbering, sigmaRuleMitreIndex } from "../../src/analysis/sigmaRegradeSources.js";
import { sigmaMatchRecordOf } from "../../src/analysis/sigmaMatchRecord.js";
import { loadRegradePlan } from "../../src/routes/sigmaRegradePlan.js";
import type { RegradeRow } from "../../src/analysis/sigmaRegrade.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";
import { jsonl } from "../helpers/appGatewayFixtures.js";
import { HAFNIUM, HAFNIUM_PATH, agwRequest, agwWaf } from "../helpers/appGatewaySigmaFixtures.js";
import { blobRecord } from "../helpers/appGatewayFixtures.js";

// #3719 AC 8 (narrowed by R1, R3, S5) — a Sigma re-grade parses a stored App Gateway file again with
// the importer's own mapper and pairs its rows by record locator and base text. Synthetic values.

const statuses = ["stable", "test"];
const on = loadBundledSigmaRuleSet({ statuses }).set;
const off = loadBundledSigmaRuleSet({ statuses, disabled: new Map([[HAFNIUM, "test: disabled"]]) }).set;
const snapOn = createSigmaImportGrader(on).snapshot()!;
const snapOff = createSigmaImportGrader(off).snapshot()!;
const ruleMitre = sigmaRuleMitreIndex(on);

async function stored(file: string, body: Buffer): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "dfir-regrade-agw-"));
  await writeFile(join(dir, file), body);
  return dir;
}

const asStored = (rows: SiemEvent[], file: string): ForensicEvent[] =>
  rows.map((e, i) => ({ ...e, id: `r${i + 1}`, relatedFindingIds: [], sourceScreenshots: [file] }));

const plan = (dir: string, rows: ForensicEvent[], snapshot: SigmaGradingSnapshot) =>
  loadRegradePlan(
    {
      stateStore: {
        async *forensicTimelineBatches() {
          yield rows;
        },
      },
      importsDir: dir,
      snapshot,
      gate: "Low",
      ruleMitre,
    },
    "c1",
  );

const after = (r: RegradeRow): ForensicEvent => (r.forensic ?? r.super)!.after;
const hits = (e: ForensicEvent) => (sigmaMatchRecordOf(e) ?? []).map((m) => m.id);

// A 3xx answered request the in-file WAF matched with an attack rule and did not block: Medium from
// the WAF evidence (letThrough needs a 2xx), and answered, so a Sigma match may raise it.
const JOINED = () =>
  jsonl([
    agwRequest(1, { HttpMethod: "POST", RequestUri: HAFNIUM_PATH, HttpStatus: 302 }),
    agwWaf(1, { RequestUri: HAFNIUM_PATH }),
    agwRequest(2),
  ]);

// protects=re-grade pairs App Gateway access rows (with an in-file WAF verdict) and moves their grade
// both ways; fails_when=a row is unmatched, not raised by a newly enabled rule, or not lowered back to
// the importer's own grade; no_claim=WAF and connection rows, which carry no producer and are never
// selected.
describe("re-grade of an App Gateway import (#3719 AC 8, R3)", () => {
  it("raises an ungrouped access row carrying an in-file WAF verdict when the rule is enabled", async () => {
    const file = "0001_agw.jsonl";
    const rows = asStored(parseAppGateway(JOINED(), { sigma: snapOff }).events, file);
    const access = rows.find(
      (e) => e.description.includes(HAFNIUM_PATH) && e.sources?.includes("Azure Application Gateway"),
    )!;
    expect(access.severity).toBe("Medium");
    expect(access.description).toMatch(/\[waf: /);
    const p = await plan(await stored(file, Buffer.from(JOINED())), rows, snapOn);
    expect(p.counts.unmatched).toBe(0);
    const row = p.rows.find((r) => r.id === access.id)!;
    expect(row).toMatchObject({ before: "Medium", after: "High", kind: "changed" });
    expect(hits(after(row))).toContain(HAFNIUM);
  });

  it("reports zero changes when the rule set is unchanged", async () => {
    const file = "0001_agw.jsonl";
    const rows = asStored(parseAppGateway(JOINED(), { sigma: snapOn }).events, file);
    const p = await plan(await stored(file, Buffer.from(JOINED())), rows, snapOn);
    expect(p.counts).toMatchObject({ unmatched: 0, changed: 0, tokenOnly: 0, raised: 0, lowered: 0 });
    expect(p.rows.length).toBeGreaterThan(0);
  });

  it("lowers the row back to the importer's grade, WAF severity kept, when the rule is disabled again", async () => {
    const file = "0001_agw.jsonl";
    const rows = asStored(parseAppGateway(JOINED(), { sigma: snapOn }).events, file);
    const access = rows.find((e) => hits(e).includes(HAFNIUM))!;
    expect(access.severity).toBe("High");
    const p = await plan(await stored(file, Buffer.from(JOINED())), rows, snapOff);
    expect(p.counts.unmatched).toBe(0);
    expect(p.rows.find((r) => r.id === access.id)).toMatchObject({ before: "High", after: "Medium" });
  });

  it("does not split a group whose omitted member matches: reported as not kept", async () => {
    const file = "0002_agw.jsonl";
    // Same method, status, client, host and path: one group; only the second request's query matches.
    const text = jsonl([
      agwRequest(1, { HttpMethod: "POST", RequestUri: "/app", RequestQuery: "u=1" }),
      agwRequest(2, { HttpMethod: "POST", RequestUri: "/app", RequestQuery: `u=${HAFNIUM_PATH}` }),
    ]);
    const rows = asStored(parseAppGateway(text, { sigma: snapOff }).events, file);
    expect(rows).toHaveLength(1);
    expect(rows[0].count).toBe(2);
    const p = await plan(await stored(file, Buffer.from(text)), rows, snapOn);
    expect(p.counts).toMatchObject({ notKept: 1, unmatched: 0, raised: 0 });
  });
});

// protects=rows located by record number are never paired with a neighbouring record when the
// stream reader (which numbered a streamed import) and the whole-file re-parse enumerate the file
// differently; fails_when=a row is paired with, and graded by, another record; no_claim=re-grading
// such a file (it is reported, not re-graded).
describe("record numbering of a streamed App Gateway import (#3719 R1)", () => {
  afterEach(() => vi.unstubAllEnvs());

  // Two POSTs whose shown text is the same (the target is shown to 300 characters) and whose Sigma
  // outcome differs past that point.
  const head = `/p?q=${"a".repeat(320)}`;
  const benign = agwRequest(1, { HttpMethod: "POST", RequestUri: `${head}&u=/zzz` });
  const flagged = agwRequest(2, { HttpMethod: "POST", RequestUri: `${head}&u=${HAFNIUM_PATH}` });

  async function streamedImport(text: string, file: string) {
    const dir = await stored(file, gzipSync(Buffer.from(text)));
    const stream = await openCloudRecordStream(join(dir, file));
    const records: Record<string, unknown>[] = [];
    for await (const r of stream.records) records.push(r);
    const rows = asStored(parseAppGateway("", { records, aggregate: false, sigma: snapOff }).events, file);
    return { dir, rows };
  }

  it("re-grades a gzip import whose two readers agree, raising only the flagged request", async () => {
    const file = "0003_agw.jsonl.gz";
    const { dir, rows } = await streamedImport(jsonl([benign, flagged]), file);
    expect(rows[0].description).toBe(rows[1].description);
    const p = await plan(dir, rows, snapOn);
    expect(p.counts.unmatched).toBe(0);
    const raised = p.rows.filter((r) => r.after === "High");
    expect(raised.map((r) => r.id)).toEqual([rows.find((e) => e.sourceRecordId === "record:1")!.id]);
  });

  it("skips a file the stream numbered differently (an empty record first), pairing nothing", async () => {
    const file = "0004_agw.jsonl.gz";
    const { dir, rows } = await streamedImport(`{}\n${jsonl([benign, flagged])}`, file);
    expect(rows.map((e) => e.sourceRecordId).sort()).toEqual(["record:1", "record:2"]);
    const p = await plan(dir, rows, snapOn);
    expect(p.rows).toEqual([]);
    expect(p.files[0]).toMatchObject({ status: "skipped", reason: "file-unreadable" });
    expect(p.counts.unmatched).toBe(2);
  });

  // #3719 review F2: a whole-file import numbered its records with the whole-file reader, which the
  // re-parse uses too, so the stream's different numbering does not matter there.
  it("re-grades the same file imported whole-file (plain), raising only the flagged request", async () => {
    const file = "0006_agw.jsonl";
    const text = `{}\n${jsonl([benign, flagged])}`;
    const rows = asStored(parseAppGateway(text, { aggregate: false, sigma: snapOff }).events, file);
    // #4228: a whole-file import names its file too, so a hash no longer means "streamed".
    expect(rows.every((e) => e.canonical?.evidence.sourceArtifactHash === sourceArtifactHash(text))).toBe(
      true,
    );
    expect(rows.map((e) => e.sourceRecordId).sort()).toEqual(["record:0", "record:1"]);
    const p = await plan(await stored(file, Buffer.from(text)), rows, snapOn);
    expect(p.counts.unmatched).toBe(0);
    const raised = p.rows.filter((r) => r.after === "High");
    expect(raised.map((r) => r.id)).toEqual([rows.find((e) => e.sourceRecordId === "record:1")!.id]);
  });

  it("re-grades a whole-file import of pretty-printed records, which the stream reads differently", async () => {
    const file = "0008_agw.json";
    const text = [benign, flagged].map((r) => `${JSON.stringify(r, null, 2)}\n`).join("");
    const rows = asStored(parseAppGateway(text, { aggregate: false, sigma: snapOff }).events, file);
    expect(rows).toHaveLength(2);
    expect(rows.every((e) => e.canonical?.evidence.sourceArtifactHash === sourceArtifactHash(text))).toBe(
      true,
    );
    const dir = await stored(file, Buffer.from(text));
    expect(await sameRecordNumbering(join(dir, file), text)).toBe(false);
    const p = await plan(dir, rows, snapOn);
    expect(p.counts.unmatched).toBe(0);
    expect(p.rows.filter((r) => r.after === "High")).toHaveLength(1);
  });

  it("keeps the comparison for a plain file the drop folder streamed (over its size cap)", async () => {
    const file = "0007_agw.jsonl";
    const text = `{}\n${jsonl([benign, flagged])}`;
    vi.stubEnv("DFIR_DROP_MAX_BYTES", String(Buffer.byteLength(text) - 1));
    const dir = await stored(file, Buffer.from(text));
    const stream = await openCloudRecordStream(join(dir, file));
    const records: Record<string, unknown>[] = [];
    for await (const r of stream.records) records.push(r);
    const hash = stream.stats().textHash;
    const rows = asStored(
      parseAppGateway("", { records, aggregate: false, sigma: snapOff }).events,
      file,
    ).map((e) => ({
      ...e,
      canonical: { ...e.canonical!, evidence: { ...e.canonical!.evidence, sourceArtifactHash: hash } },
    }));
    const p = await plan(dir, rows, snapOn);
    expect(p.files[0]).toMatchObject({ status: "skipped", reason: "file-unreadable" });
  });
});

// protects=rows are never graded against a file edited after the import (#4228); fails_when=an edited
// web log or gateway file is re-graded; no_claim=rows imported before they carried the hash.
describe("a stored file changed after a whole-file import (#4228)", () => {
  const webLine = (path: string) =>
    `203.0.113.10 - - [01/Dec/2026:10:00:00 +0000] "POST ${path} HTTP/1.1" 302 512 "-" "curl/8.0.1"\n`;
  const cases = [
    { name: "gateway", file: "0009_agw.jsonl", text: JOINED(), parse: parseAppGateway },
    { name: "web access log", file: "0010_access.log", text: webLine(HAFNIUM_PATH), parse: parseCombinedLog },
  ];
  it.each(cases)("$name: re-graded as stored, reported once it was edited", async ({ file, text, parse }) => {
    const rows = asStored(parse(text, { sigma: snapOff }).events, file);
    const same = await plan(await stored(file, Buffer.from(text)), rows, snapOn);
    expect(same.counts).toMatchObject({ unmatched: 0, raised: 1 });
    const edited = await plan(await stored(file, Buffer.from(`${text}\n`)), rows, snapOn);
    expect(edited.files[0]).toMatchObject({ status: "skipped", reason: "file-changed" });
    expect(edited.rows).toEqual([]);
  });
});

// protects=a description at its 600-character cap still pairs once a Sigma head is put in front of
// it; fails_when=the head pushes the row's base text out of pairing; no_claim=the description's
// digest tail, which the 600 cut under a Sigma head does not keep (combined-log parity).
describe("a description at the cap (#3719 S5)", () => {
  it("pairs and raises a near-cap row, and an unchanged re-grade leaves it unchanged", async () => {
    const file = "0005_agw.jsonl";
    const query = "a=1' UNION SELECT password FROM users--&c=../../../../etc/passwd&d=" + "b".repeat(300);
    const text = jsonl([
      agwRequest(1, {
        HttpMethod: "POST",
        RequestUri: HAFNIUM_PATH,
        RequestQuery: query,
        HttpStatus: 302,
        UserAgent: `Mozilla/5.0 ${"c".repeat(200)}`,
        Host: `${"h".repeat(30)}.${"i".repeat(30)}.example.test`,
      }),
      agwWaf(1),
    ]);
    const offRows = asStored(parseAppGateway(text, { sigma: snapOff }).events, file);
    const near = offRows.find((e) => e.sources?.includes("Azure Application Gateway"))!;
    expect(near.description.length).toBe(600);
    const dir = await stored(file, Buffer.from(text));
    const raised = await plan(dir, offRows, snapOn);
    expect(raised.counts.unmatched).toBe(0);
    expect(raised.rows.find((r) => r.id === near.id)).toMatchObject({ before: "Medium", after: "High" });
    expect(after(raised.rows.find((r) => r.id === near.id)!).description).toMatch(/^Sigma: Exchange/);
    const onRows = asStored(parseAppGateway(text, { sigma: snapOn }).events, file);
    const same = await plan(dir, onRows, snapOn);
    expect(same.counts).toMatchObject({ unmatched: 0, changed: 0 });
  });
});

// protects=the numbering guard never disables re-grade for a shape Azure writes; fails_when=the two
// readers disagree on JSON lines, a JSON array or the diagnostic-settings `{"records": [...]}`
// export, plain or gzipped; no_claim=CSV exports (App Gateway documents JSON shapes only).
describe("the record-numbering guard on the documented App Gateway shapes (#3719 R1)", () => {
  const rows = [agwRequest(1), agwWaf(1), agwRequest(2, { HttpMethod: "POST", RequestUri: HAFNIUM_PATH })];
  const shapes: Record<string, string> = {
    "JSON lines": jsonl(rows),
    "JSON array": JSON.stringify(rows),
    "diagnostic-settings export": JSON.stringify({
      records: [blobRecord("access", 1), blobRecord("waf", 1)],
    }),
  };
  for (const [name, text] of Object.entries(shapes))
    it(`agrees on ${name}, plain and gzipped`, async () => {
      const plainDir = await stored("a.json", Buffer.from(text));
      const gzDir = await stored("a.json.gz", gzipSync(Buffer.from(text)));
      expect(await sameRecordNumbering(join(plainDir, "a.json"), text)).toBe(true);
      expect(await sameRecordNumbering(join(gzDir, "a.json.gz"), text)).toBe(true);
    });

  it("disagrees when the stream keeps an empty record the whole-file reader drops", async () => {
    const text = `{}\n${jsonl(rows)}`;
    const dir = await stored("b.json", Buffer.from(text));
    expect(await sameRecordNumbering(join(dir, "b.json"), text)).toBe(false);
  });
});
