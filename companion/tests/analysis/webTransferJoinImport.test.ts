// #4172 end to end: an App Gateway access log and the IIS log of the server behind it, through the real
// importers, merge and stores. One request in both logs is one row. Synthetic values only.
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { gzipSync } from "node:zlib";
import { rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { parseAppGateway } from "../../src/analysis/appGatewayImport.js";
import { parseCombinedLog } from "../../src/analysis/combinedLogImport.js";
import { mergeIntoCase } from "../../src/analysis/caseMerge.js";
import { mergeDelta } from "../../src/analysis/stateMerge.js";
import { deltaSchema, type AnalysisDelta } from "../../src/analysis/responseSchema.js";
import { captureImportBaseline, releaseImportBaseline } from "../../src/analysis/importBaseline.js";
import { baselineCheckpoint } from "../../src/analysis/importUndoRows.js";
import { applyRedo, applyUndo, emptyUndoStack, pushCheckpoint } from "../../src/analysis/importUndo.js";
import { stateEventResolver, withResolvedTargets } from "../../src/analysis/eventAliasLookup.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { MockProvider } from "../../src/providers/provider.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { jsonl } from "../helpers/appGatewayFixtures.js";
import { tempCase, type TempCase } from "../helpers/cloudCollectFakes.js";
import {
  burst,
  CLIENT,
  dashed,
  fileOf,
  GATEWAY_A,
  GATEWAY_B,
  gatewayRecords,
  idOf,
  iisLog,
  T0,
  type Req,
} from "../helpers/webTransferFixtures.js";

let t: TempCase;
let n = 0;

beforeEach(async () => {
  t = await tempCase();
  n = 0;
});
afterEach(async () => {
  await rm(t.root, { recursive: true, force: true });
});

const next = (label: string) => {
  n += 1;
  return { label, idPrefix: `i${n}`, importedAt: `2026-12-02T00:0${n}:00Z` };
};
const importGateway = (reqs: readonly Req[], label = "gateway.jsonl") =>
  t.pipeline.importAppGateway("c1", jsonl(gatewayRecords(reqs)), next(label));
const importIis = (text: string, label = "u_ex.log") => t.pipeline.importCombinedLog("c1", text, next(label));
async function streamGateway(records: readonly Record<string, unknown>[], batchRecords: number) {
  const o = next("gateway.jsonl.gz");
  const path = join(t.root, o.label);
  await writeFile(path, gzipSync(Buffer.from(jsonl([...records]))));
  await t.pipeline.importCloudFile("c1", "azureappgateway", path, { ...o, batchRecords });
}

const isTransfer = (e: { description: string }): boolean =>
  /^(?:Web file transfer: |Request for a server file)/.test(e.description);
const rows = async (): Promise<ForensicEvent[]> =>
  (await t.stateStore.load("c1")).forensicTimeline.filter(isTransfer);
/** What an analyst reads of the rows, without the ids an import gives. */
const shown = (list: readonly ForensicEvent[]) =>
  list
    .map((e) => ({
      timestamp: e.timestamp,
      description: e.description,
      severity: e.severity,
      srcIp: e.srcIp,
      asset: e.asset,
      sources: [...(e.sources ?? [])].sort(),
      files: [...e.sourceScreenshots].sort(),
      join: e.canonical?.webTransferJoin,
    }))
    .sort((a, b) => (a.timestamp + a.description < b.timestamp + b.description ? -1 : 1));
/** The gateway sends requests through two of its own addresses: two rows in the IIS log. */
const through2 = burst(24).map((r) => ({ ...r, via: r.n! % 2 ? GATEWAY_A : GATEWAY_B }));
const SEEN = "[also in the web server log: 24 requests on WEB01]";

// protects=the reported case, in either order of import; fails_when=a second row stays, the client is the
// gateway's address, or the order shows; no_claim=the ARTEX logs themselves.
describe("a gateway log and the IIS log behind it (#4172)", () => {
  it("one row for the requests both hold, whatever comes first", async () => {
    await importGateway(through2);
    await importIis(iisLog(through2));
    const gatewayFirst = await rows();
    expect(gatewayFirst).toHaveLength(1);
    expect(gatewayFirst[0]).toMatchObject({ srcIp: CLIENT, asset: "WEB01" });
    expect(gatewayFirst[0].timestamp).toBe(new Date(T0).toISOString());
    expect(gatewayFirst[0].description).toContain(SEEN);

    await rm(t.root, { recursive: true, force: true });
    t = await tempCase();
    await importIis(iisLog(through2));
    expect(await rows()).toHaveLength(2);
    await importGateway(through2);
    expect(shown(await rows())).toEqual(shown(gatewayFirst));
  });

  it("reads dashed gateway IDs and a custom column, and a gzip log in batches", async () => {
    const records = gatewayRecords(through2).map((r) => ({
      ...r,
      TransactionId: dashed(String(r.TransactionId)),
    }));
    await streamGateway(records, 5);
    await importIis(iisLog(through2, { column: "X-Trace-Id" }));
    const [row, ...more] = await rows();
    expect(more).toEqual([]);
    expect(row.description).toContain(SEEN);
  });

  it("keeps direct requests, and rows whose log has no ID", async () => {
    await importGateway(burst(12));
    const direct = burst(12, 500, { via: "10.0.9.9" }).map((r) => ({ ...r, n: null, file: fileOf(r.n!) }));
    await importIis(iisLog([...burst(12), ...direct]));
    const list = await rows();
    expect(list.map((e) => e.srcIp).sort()).toEqual([CLIENT, "10.0.9.9"].sort());
    expect(list.find((e) => e.srcIp === "10.0.9.9")?.description).not.toContain("[also in");
  });

  it("without the ID column both rows stay as they were", async () => {
    await importGateway(burst(12));
    await importIis(iisLog(burst(12), { column: null }));
    const list = await rows();
    expect(list).toHaveLength(2);
    expect(list.some((e) => e.description.includes("[also in"))).toBe(false);
  });

  it("does not fold on an ID that comes twice, also in different batches of a stream", async () => {
    const twice = [...burst(12), { n: 1, at: 50, file: fileOf("other") }];
    await streamGateway(gatewayRecords(twice), 3);
    await importIis(iisLog(burst(12)));
    const list = await rows();
    expect(list).toHaveLength(2);
    expect(list.find((e) => e.asset)?.description).toContain(
      "[also in the gateway log: 11 of 12 requests, matched by request ID]",
    );
  });

  it("one request that names many files is one paired request", async () => {
    const reqs: Req[] = [{ n: 1, at: 0, file: Array.from({ length: 12 }, (_, i) => fileOf(i)) }];
    await importGateway(reqs);
    await importIis(iisLog(reqs));
    const list = await rows();
    expect(list).toHaveLength(1);
    expect(list[0].description).toContain("[also in the web server log: 1 request on WEB01]");
  });
});

// protects=the computer of a row two web servers fold into (#4300); fails_when=it follows the order in which
// their logs were imported; no_claim=which of the two computers is the better one to show.
describe("two web servers behind one gateway (#4300)", () => {
  const first = burst(30, 1, { server: "10.0.1.4" });
  const second = burst(30, 100, { server: "10.0.1.5" }).map((r, i) => ({ ...r, at: 30 + i }));
  const web01 = () => importIis(iisLog(first), "web01.log");
  const web02 = () => importIis(iisLog(second, { computer: "WEB02" }), "web02.log");
  const gateway = () => importGateway([...first, ...second]);

  it("the computer is the same whichever web server log comes first", async () => {
    for (const step of [gateway, web01, web02]) await step();
    const inNameOrder = await rows();
    expect(inNameOrder.map((e) => e.asset)).toEqual(["WEB01"]);

    await rm(t.root, { recursive: true, force: true });
    t = await tempCase();
    n = 0;
    for (const step of [gateway, web02, web01]) await step();
    expect((await rows()).map((e) => e.asset)).toEqual(["WEB01"]);
    expect(shown(await rows())).toEqual(shown(inNameOrder));
    await web02();
    expect(shown(await rows())).toEqual(shown(inNameOrder));
  });

  it("cites every web server record, also when both logs have the same line numbers (#4298)", async () => {
    for (const step of [web01, gateway, web02, web01, web02, gateway]) await step();
    const [row, ...more] = await rows();
    expect(more).toEqual([]);
    const cited = row.canonical!.evidence.rawRecords.filter((p) => p.source === "iis-w3c-log");
    expect(cited).toHaveLength(60);
  });
});

// protects=imports repeated or overlapping, with the record ledger and without it; fails_when=a row comes
// back, a count changes or a request of an earlier import makes a later row look whole; no_claim=a log
// whose rows a different version of the importer wrote.
describe("repeated and overlapping imports (#4172)", () => {
  it("either log again changes nothing", async () => {
    await importGateway(through2);
    await importIis(iisLog(through2));
    const before = shown(await rows());
    await importIis(iisLog(through2));
    await importGateway(through2);
    expect(shown(await rows())).toEqual(before);
  });

  it("the same without the record ledger", async () => {
    const pipeline = new AnalysisPipeline({
      stateStore: t.stateStore,
      superTimelineStore: t.superTimelineStore,
      imageLoader: async () => ({ base64: "A", mimeType: "image/webp" }),
    });
    const gateway = () =>
      pipeline.importAppGateway("c1", jsonl(gatewayRecords(through2)), next("gateway.jsonl"));
    const iis = () => pipeline.importCombinedLog("c1", iisLog(through2), next("u_ex.log"));
    await gateway();
    await iis();
    const before = shown(await rows());
    await gateway();
    await iis();
    await gateway();
    expect(shown(await rows())).toEqual(before);
  });

  it.each(["whole", "streamed"])("nor a gateway ID whose other record the ledger holds (%s)", async (how) => {
    const home: Req = { n: 1, at: 900, page: "/home.html", file: "x" };
    await importGateway([home]);
    const longer = [home, ...burst(12)];
    if (how === "whole") await importGateway(longer, "longer.jsonl");
    else await streamGateway(gatewayRecords(longer), 4);
    await importIis(iisLog(burst(12)));
    const list = await rows();
    expect(list).toHaveLength(2);
    expect(list.find((e) => e.asset)?.description).toContain("11 of 12 requests");
  });

  it("a record that stands twice in one gateway log is one request", async () => {
    await importGateway([...burst(12), burst(12)[3]]);
    await importIis(iisLog(burst(12)));
    expect(await rows()).toHaveLength(1);
  });

  it("an ID used twice is not used when the ledger holds one of the two", async () => {
    await importIis(iisLog([{ n: 1, at: 900, page: "/home.html", file: "x" }]));
    await importIis(iisLog([{ n: 1, at: 900, page: "/home.html", file: "x" }, ...burst(12)]), "longer.log");
    await importGateway(burst(12));
    const iis = (await rows()).find((e) => e.srcIp === GATEWAY_A);
    expect(iis?.canonical?.webTransferJoin).toMatchObject({ total: 12, complete: false });
  });
});

// protects=the incremental merge equals the full merge on every step; fails_when=a stored row is not
// loaded, or a row's place differs; no_claim=that the incremental path was taken for speed.
describe("full and incremental merge (#4172)", () => {
  const deltaOf = (events: readonly unknown[], prefix: string): AnalysisDelta =>
    deltaSchema.parse({
      findings: [],
      iocs: [],
      mitreTechniques: [],
      forensicEvents: events.map((e, i) => {
        const { aggKey: _key, ...rest } = e as Record<string, unknown>;
        return { ...rest, id: `${prefix}e${i + 1}` };
      }),
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: prefix,
      summary: "",
    });
  const partial = burst(24, 300, { page: "/other/get.aspx" }).map((r) => ({ ...r, at: r.at + 4000 }));
  const gatewayDelta = (reqs: readonly Req[], p: string) =>
    deltaOf(parseAppGateway(jsonl(gatewayRecords(reqs))).events, p);
  const iisDelta = (reqs: readonly Req[], p: string) => deltaOf(parseCombinedLog(iisLog(reqs)).events, p);
  const steps: Record<string, () => AnalysisDelta[]> = {
    "gateway first": () => [
      gatewayDelta([...through2, ...partial.slice(0, 12)], "a"),
      iisDelta([...through2, ...partial], "b"),
      gatewayDelta(partial.slice(12), "c"),
      iisDelta(through2, "d"),
    ],
    "web server first": () => [
      iisDelta([...through2, ...partial], "a"),
      gatewayDelta([...through2, ...partial.slice(0, 12)], "b"),
      gatewayDelta(partial.slice(12), "c"),
      gatewayDelta(through2, "d"),
    ],
  };

  const HALF = "[also in the gateway log: 12 of 24 requests, matched by request ID]";

  it.each(Object.keys(steps))("leave the same case: %s", async (name) => {
    for (const caseId of ["full", "inc"])
      await t.cases.createCase({ caseId, name: caseId, investigator: "i", aiProvider: null });
    let quick = 0;
    for (const [i, delta] of steps[name]().entries()) {
      const ctx = {
        windowSequence: -1,
        timestamp: `2026-12-02T10:0${i}:00.000Z`,
        sourceScreenshots: [`import-${i}`],
      };
      await t.stateStore.save(mergeDelta(await t.stateStore.load("full"), delta, ctx));
      const out = await mergeIntoCase(t.stateStore, "inc", delta, ctx, (s) => mergeDelta(s, delta, ctx));
      quick += out.complete ? 0 : 1;
      const full = await t.stateStore.load("full");
      expect({ ...(await t.stateStore.load("inc")), caseId: "x" }).toEqual({ ...full, caseId: "x" });
      if (i === 1) expect(full.forensicTimeline.filter((e) => e.description.includes(HALF)).length).toBe(1);
    }
    expect(quick).toBeGreaterThan(0);
    const last = (await t.stateStore.load("full")).forensicTimeline.filter(isTransfer);
    expect(last.some((e) => e.description.includes("in the gateway log"))).toBe(false);
    expect(last.every((e) => e.srcIp === CLIENT)).toBe(true);
  });
});

// protects=what cited a folded row reaches the gateway row, and an import can be taken back; fails_when=a
// finding or a tag names a row that is gone, or undo leaves half of a fold; no_claim=the undo route.
describe("citations, undo and redo (#4172)", () => {
  it("findings, tags, comments and stars on the web server row follow it", async () => {
    await importIis(iisLog(burst(12)));
    const [cited] = await rows();
    const state = await t.stateStore.load("c1");
    const finding = {
      id: "f1",
      severity: "High" as const,
      title: "t",
      description: "d",
      status: "open" as const,
      relatedIocs: [],
      mitreTechniques: [],
      sourceScreenshots: [],
      relatedEventIds: [cited.id],
      firstSeen: cited.timestamp,
      lastUpdated: cited.timestamp,
    };
    await t.stateStore.save({ ...state, findings: [finding] });
    await importGateway(burst(12));
    const after = await t.stateStore.load("c1");
    const [row] = await rows();
    expect(row.id).not.toBe(cited.id);
    expect(after.findings[0].relatedEventIds).toEqual([row.id]);
    const marks = ["tag", "comment", "star"].map((kind) => ({
      kind,
      targetType: "event",
      targetId: cited.id,
    }));
    for (const mark of withResolvedTargets(marks, stateEventResolver(after)))
      expect(mark.resolvedTargetId).toBe(row.id);
  });

  it.each(["gateway", "web server"])("undo and redo of the %s log", async (last) => {
    const steps = [() => importIis(iisLog(burst(12))), () => importGateway(burst(12))];
    const [first, second] = last === "gateway" ? steps : [...steps].reverse();
    await first();
    const before = shown(await rows());
    const baseline = await captureImportBaseline(t.stateStore, "c1");
    try {
      await second();
      const folded = shown(await rows());
      expect(folded).toHaveLength(1);
      const checkpoint = await baselineCheckpoint(t.stateStore, baseline, "l", "2026-12-02T01:00:00Z");
      const undo = applyUndo(pushCheckpoint(emptyUndoStack(), checkpoint!), await t.stateStore.load("c1"))!;
      await t.stateStore.save(undo.restore);
      expect(shown(await rows())).toEqual(before);
      const redo = applyRedo(undo.stack, await t.stateStore.load("c1"))!;
      await t.stateStore.save(redo.restore);
      expect(shown(await rows())).toEqual(folded);
    } finally {
      await releaseImportBaseline(t.stateStore, baseline);
    }
  });
});

// protects=a case stored before the fold is repaired by its next synthesis, and what the AI is sent;
// fails_when=the two rows stay, or a request ID from the block is in the prompt; no_claim=the AI's answer.
describe("synthesis (#4172)", () => {
  it("folds stored rows, and the prompt has the note and no request ID", async () => {
    await importGateway(burst(12));
    const stored = await rows();
    await importIis(iisLog(burst(12)));
    const [folded] = await rows();
    const iisRow = parseCombinedLog(iisLog(burst(12))).events.find(isTransfer)!;
    const state = await t.stateStore.load("c1");
    const { aggKey: _key, ...rest } = iisRow;
    const unfolded = {
      ...rest,
      id: "old1",
      relatedFindingIds: [],
      sourceScreenshots: ["u_ex.log"],
      mitreTechniques: rest.mitreTechniques ?? [],
    } as ForensicEvent;
    await t.stateStore.save({ ...state, forensicTimeline: [stored[0], unfolded] });

    const answer = JSON.stringify({
      findings: [],
      iocs: [],
      mitreTechniques: [],
      attackerPath: "",
      forensicEvents: [],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "",
      summary: "s",
    });
    const provider = new MockProvider("mock-provider", answer, "mock-model");
    const sent: string[] = [];
    const analyze = provider.analyze.bind(provider);
    provider.analyze = async (request) => {
      sent.push(JSON.stringify(request));
      return analyze(request);
    };
    const pipeline = new AnalysisPipeline({
      provider,
      stateStore: t.stateStore,
      imageLoader: async () => ({ base64: "A", mimeType: "image/webp" }),
    });
    await pipeline.synthesize("c1", { force: true });
    const [row, ...more] = await rows();
    expect(more).toEqual([]);
    expect(row.description).toBe(folded.description);
    expect((await t.stateStore.load("c1")).eventAliases).toMatchObject({ old1: row.id });
    const prompt = sent.join("\n");
    expect(prompt).toContain("also in the web server log: 12 requests on WEB01");
    expect(prompt).not.toContain("webTransferJoin");
    expect(prompt).not.toContain(idOf(5));
  });
});
