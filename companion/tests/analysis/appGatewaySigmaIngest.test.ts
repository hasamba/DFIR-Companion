import { describe, expect, it } from "vitest";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { parseAppGateway } from "../../src/analysis/appGatewayImport.js";
import { loadBundledSigmaRuleSet } from "../../src/analysis/sigmaBundledRules.js";
import { createSigmaImportGrader, type SigmaImportGrader } from "../../src/analysis/sigmaImportGrade.js";
import { sigmaRuleMitreIndex } from "../../src/analysis/sigmaRegradeSources.js";
import { loadRegradePlan } from "../../src/routes/sigmaRegradePlan.js";
import { sigmaMatchRecordOf } from "../../src/analysis/sigmaMatchRecord.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { jsonl } from "../helpers/appGatewayFixtures.js";
import { HAFNIUM, HAFNIUM_PATH, WEBSHELL, agwRequest } from "../helpers/appGatewaySigmaFixtures.js";

// #3719 — App Gateway access rows graded by the web-server Sigma pack through the real pipeline:
// the whole-file path, the streamed (gzipped) path, the import note and the forensic gate.
// Synthetic values only.

const { set } = loadBundledSigmaRuleSet({ statuses: ["stable", "test"] });
const grader = createSigmaImportGrader(set);

async function sigmaCase(sigmaGrader: SigmaImportGrader = grader) {
  const root = await mkdtemp(join(tmpdir(), "dfir-agw-sigma-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const superTimelineStore = new SuperTimelineStore(cases);
  const stateStore = new StateStore(cases);
  const pipeline = new AnalysisPipeline({
    stateStore,
    superTimelineStore,
    cloudRecordStore: new CloudRecordStore(cases),
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    sigmaGrader,
  });
  return { root, pipeline, superTimelineStore, stateStore };
}

const opts = (n: number) => ({
  label: `agw-${n}.jsonl`,
  idPrefix: `agw${n}`,
  importedAt: "2026-12-02T00:00:00Z",
});
const noteOf = (s: { timeline: { description: string }[] }) =>
  s.timeline.map((t) => t.description).find((d) => /Azure Application Gateway import/.test(d)) ?? "";
const ids = (e: Pick<ForensicEvent, "canonical"> | undefined) =>
  e ? (sigmaMatchRecordOf(e) ?? []).map((m) => m.id) : [];
const ROWS = () => [
  agwRequest(1),
  agwRequest(2, { HttpMethod: "POST", RequestUri: HAFNIUM_PATH }),
  agwRequest(3, { RequestUri: "/upload/shell.aspx", RequestQuery: "cmd=whoami", HttpStatus: 404 }),
];

// protects=the whole-file import grades with the import's snapshot, discloses it, and an eligible
// match crosses the forensic gate; fails_when=no Sigma line in the note, or the matched request stays
// in the super-timeline; no_claim=the wording of sigmaImportNote itself (sigmaImportGrade tests).
describe("whole-file App Gateway import with Sigma (#3719 AC 9, S4, S7)", () => {
  it("lands an answered matched request in the forensic timeline and names Sigma in the note", async () => {
    const t = await sigmaCase();
    const state = await t.pipeline.importAppGateway("c1", jsonl(ROWS()), opts(1));
    const hit = state.forensicTimeline.find((e) => e.description.includes(HAFNIUM_PATH));
    expect(hit?.severity).toBe("High");
    expect(ids(hit)).toContain(HAFNIUM);
    expect(noteOf(state)).toMatch(/; Sigma: SigmaHQ .*, 2 row\(s\) matched/);
  });

  it("names Sigma in the note with zero matches, and on an empty import", async () => {
    const t = await sigmaCase();
    expect(noteOf(await t.pipeline.importAppGateway("c1", jsonl([agwRequest(1)]), opts(1)))).toMatch(
      /; Sigma: SigmaHQ .*, 0 row\(s\) matched/,
    );
    // The same record again: a duplicate, so the import adds nothing and takes the empty path.
    const empty = await t.pipeline.importAppGateway("c1", jsonl([agwRequest(1)]), opts(2));
    const emptyNote = empty.timeline.map((x) => x.description).filter((d) => /no events from/.test(d));
    expect(emptyNote).toHaveLength(1);
    expect(emptyNote[0]).toMatch(
      /^Azure Application Gateway import: no events from 1 record\(s\).*; Sigma: SigmaHQ .*, 0 row\(s\) matched$/,
    );
  });
});

// protects=a streamed (gzipped) import grades exactly the rows the whole-file path grades;
// fails_when=the stream provider drops the snapshot or numbers records differently; no_claim=the
// stream's output budget (cloudStreamImport tests).
describe("streamed App Gateway import with Sigma (#3719 AC 7)", () => {
  it("gives the same Sigma matches as the whole-file parse of the same records", async () => {
    const t = await sigmaCase();
    const path = join(t.root, "agw.jsonl.gz");
    await writeFile(path, gzipSync(Buffer.from(jsonl(ROWS()))));
    const { state } = await t.pipeline.importCloudFile("c1", "azureappgateway", path, {
      ...opts(1),
      batchRecords: 1,
    });
    const sup = await t.superTimelineStore.query("c1", { limit: 50 });
    const streamed = [...state.forensicTimeline, ...sup.events];
    const whole = parseAppGateway(jsonl(ROWS()), { aggregate: false, sigma: grader.snapshot() }).events;
    for (const target of [HAFNIUM_PATH, "/upload/shell.aspx"]) {
      const s = streamed.find((e) => e.description.includes(target));
      const w = whole.find((e) => e.description.includes(target));
      expect(ids(s)).toEqual(ids(w));
      expect(s?.severity).toBe(w?.severity);
    }
    expect(ids(streamed.find((e) => e.description.includes(HAFNIUM_PATH)))).toContain(HAFNIUM);
    expect(ids(streamed.find((e) => e.description.includes("/upload/shell.aspx")))).toContain(WEBSHELL);
    expect(noteOf(state)).toMatch(/Sigma: SigmaHQ .*, 2 row\(s\) matched/);
  });
});

// protects=rows a streamed (gzipped) import PERSISTED — forensic and super-timeline copies, after the
// merge — pair with the re-parsed stored file and are raised; fails_when=a persisted row is
// unmatched (record numbering or stored text) or not raised; no_claim=budget-aggregated rows of a
// large export (this upload is far below every output budget).
describe("re-grade of a persisted streamed App Gateway import (#3719 AC 8, R1, S5)", () => {
  it("pairs every persisted access row and raises the request the enabled rule matches", async () => {
    const off = loadBundledSigmaRuleSet({
      statuses: ["stable", "test"],
      disabled: new Map([[HAFNIUM, "test: disabled"]]),
    }).set;
    const t = await sigmaCase(createSigmaImportGrader(off));
    const label = "0001_agw.jsonl.gz";
    const importsDir = join(t.root, "imports");
    await mkdir(importsDir);
    await writeFile(join(importsDir, label), gzipSync(Buffer.from(jsonl(ROWS()))));
    await t.pipeline.importCloudFile("c1", "azureappgateway", join(importsDir, label), {
      ...opts(1),
      label,
      batchRecords: 1,
    });
    const p = await loadRegradePlan(
      {
        stateStore: t.stateStore,
        superTimelineStore: t.superTimelineStore,
        importsDir,
        snapshot: grader.snapshot()!,
        gate: "Low",
        ruleMitre: sigmaRuleMitreIndex(set),
      },
      "c1",
    );
    expect(p.unmatched).toEqual([]);
    expect(p.files[0]).toMatchObject({ file: label, importer: "azure-app-gateway" });
    const raised = p.rows.filter((r) => r.after === "High" && r.before !== "High");
    expect(raised).toHaveLength(1);
    expect(ids((raised[0].forensic ?? raised[0].super)!.after)).toContain(HAFNIUM);
    expect(p.rows.length).toBe(3);
  });
});

// #3719 review F1. protects=two same-time requests whose descriptions differ only past the 600 cap
// stay two forensic rows once a Sigma head is put in front, and re-grade each on its own;
// fails_when=the head cuts off the digest that kept the descriptions apart and the merge's
// timestamp + description + host dedup folds them into one row; no_claim=combined-log rows (the
// shared Sigma overlay is unchanged).
describe("row identity under a Sigma head (#3719 review F1)", () => {
  const query = `a=1' UNION SELECT password FROM users--&c=../../../../etc/passwd&d=${"b".repeat(300)}`;
  const near = (n: number, client: string) =>
    agwRequest(n, {
      HttpMethod: "POST",
      RequestUri: HAFNIUM_PATH,
      RequestQuery: query,
      ClientIp: client,
      UserAgent: `Mozilla/5.0 ${"c".repeat(200)}`,
      Host: `${"h".repeat(30)}.${"i".repeat(30)}.${"j".repeat(30)}.example.test`,
    });
  // The same second (n and n + 60), two clients: the client is past the cap, in the digest only.
  const TEXT = () => jsonl([near(1, "203.0.113.10"), near(61, "203.0.113.11")]);
  const matched = (rows: ForensicEvent[]) => rows.filter((e) => ids(e).includes(HAFNIUM));

  it("keeps both matched requests as two forensic rows through the merge", async () => {
    const t = await sigmaCase();
    const state = await t.pipeline.importAppGateway("c1", TEXT(), opts(1));
    const rows = matched(state.forensicTimeline);
    expect(rows).toHaveLength(2);
    expect(new Set(rows.map((e) => e.description)).size).toBe(2);
    expect(rows.every((e) => e.description.length <= 600)).toBe(true);
    expect(rows.every((e) => e.description.startsWith("Sigma: Exchange Exploitation Used by HAFNIUM"))).toBe(
      true,
    );
  });

  it("re-grades both rows independently, raising each and leaving an unchanged set unchanged", async () => {
    const offSet = loadBundledSigmaRuleSet({
      statuses: ["stable", "test"],
      disabled: new Map([[HAFNIUM, "test: disabled"]]),
    }).set;
    const label = "0002_agw.jsonl";
    const regrade = async (importGrader: SigmaImportGrader) => {
      const t = await sigmaCase(importGrader);
      const importsDir = join(t.root, "imports");
      await mkdir(importsDir);
      await writeFile(join(importsDir, label), TEXT());
      await t.pipeline.importAppGateway("c1", TEXT(), { ...opts(1), label });
      return loadRegradePlan(
        {
          stateStore: t.stateStore,
          superTimelineStore: t.superTimelineStore,
          importsDir,
          snapshot: grader.snapshot()!,
          gate: "Low",
          ruleMitre: sigmaRuleMitreIndex(set),
        },
        "c1",
      );
    };
    const up = await regrade(createSigmaImportGrader(offSet));
    expect(up.unmatched).toEqual([]);
    const raised = up.rows.filter((r) => r.after === "High" && r.before !== "High");
    expect(raised).toHaveLength(2);
    expect(new Set(raised.map((r) => (r.forensic ?? r.super)!.after.description)).size).toBe(2);
    const same = await regrade(grader);
    expect(same.unmatched).toEqual([]);
    expect(same.counts).toMatchObject({ changed: 0, tokenOnly: 0 });
  });
});
