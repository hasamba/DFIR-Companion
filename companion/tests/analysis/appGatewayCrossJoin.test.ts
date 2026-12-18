// #3718 — App Gateway access and WAF logs imported as separate uploads join as one upload does, in
// either order. Real importer (whole-file and streamed), real settle (dual-write -> tagger -> demote),
// real stores. Synthetic values only: agw-test gateways, 203.0.113.x clients, example.test hosts.
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { ForensicGateControlStore } from "../../src/analysis/forensicGateControl.js";
import { StateLock } from "../../src/analysis/stateLock.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { settleForensicImport, type SettleDeps } from "../../src/routes/importSettle.js";
import { createImportDemote } from "../../src/composition/importDemote.js";
import { captureImportBaseline, releaseImportBaseline } from "../../src/analysis/importBaseline.js";
import { baselineCheckpoint } from "../../src/analysis/importUndoRows.js";
import { applyUndo, emptyUndoStack, pushCheckpoint } from "../../src/analysis/importUndo.js";
import type { AppOptions } from "../../src/composition/appOptions.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { jsonl } from "../helpers/appGatewayFixtures.js";
import { GW1, GW2, req, waf } from "../helpers/agwCrossJoinFixtures.js";

type Row = Record<string, unknown>;

let root: string;
let stateStore: StateStore;
let superStore: SuperTimelineStore;
let records: CloudRecordStore;
let lock: StateLock;
let p: AnalysisPipeline;
let gate: ForensicGateControlStore;
let n = 0;

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "dfir-agw-cross-join-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  superStore = new SuperTimelineStore(cases);
  records = new CloudRecordStore(cases);
  gate = new ForensicGateControlStore(cases);
  lock = new StateLock();
  p = new AnalysisPipeline({
    stateStore,
    superTimelineStore: superStore,
    cloudRecordStore: records,
    stateLock: lock,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  n = 0;
});

afterEach(async () => {
  await rm(root, { recursive: true, force: true });
});

const runExclusive = <T>(caseId: string, fn: () => Promise<T>): Promise<T> => lock.runExclusive(caseId, fn);

function deps(): SettleDeps {
  const options = {
    stateStore,
    superTimelineStore: superStore,
    forensicGateControlStore: gate,
  } as unknown as AppOptions;
  const demote = createImportDemote({ options, runStateExclusive: runExclusive });
  return {
    stateStore,
    runStateExclusive: runExclusive,
    superTimelineStore: superStore,
    autoTagImported: async () => {},
    demoteForensic: demote.demoteForensic,
  };
}

interface ImportOpts {
  minSeverity?: "Low" | "Medium";
  /** Through the streaming importer, one record per batch. */
  stream?: boolean;
  /** Undo it at once (the checkpoint Undo would pop), after it was settled. */
  undo?: boolean;
}

/** One export through the importer and the settle seam. */
async function importFile(rows: Row[], o: ImportOpts = {}) {
  n++;
  const label = `agw-${n}.jsonl`;
  const baseline = await captureImportBaseline(stateStore, "c1");
  try {
    const opts = {
      label,
      idPrefix: `g${n}`,
      importedAt: `2026-12-02T00:0${n}:00Z`,
      minSeverity: o.minSeverity,
    };
    if (o.stream) {
      const path = join(root, label);
      await writeFile(path, jsonl(rows));
      await p.importCloudFile("c1", "azureappgateway", path, { ...opts, batchRecords: 1 });
    } else await p.importAppGateway("c1", jsonl(rows), opts);
    await settleForensicImport(deps(), "c1", baseline, label);
    if (o.undo) {
      const checkpoint = await baselineCheckpoint(stateStore, baseline, label, "2026-12-02T01:00:00Z");
      expect(checkpoint).not.toBeNull();
      const step = applyUndo(pushCheckpoint(emptyUndoStack(), checkpoint!), await stateStore.load("c1"));
      await stateStore.save(step!.restore);
    }
  } finally {
    await releaseImportBaseline(stateStore, baseline);
  }
}

const forensic = async (): Promise<ForensicEvent[]> => (await stateStore.load("c1")).forensicTimeline;
const requests = async () =>
  (await forensic()).filter((e) => e.canonical?.producer?.importer === "azure-app-gateway");
const only = async (): Promise<ForensicEvent> => {
  const r = await requests();
  expect(r).toHaveLength(1);
  return r[0];
};
const notes = async () => (await stateStore.load("c1")).timeline.map((t) => t.description).join("\n");
const noteOf = (e: ForensicEvent) => /\[waf verdict: [^\]]*\]/.exec(e.description)?.[0] ?? "";

const ONE =
  "[waf verdict: matched, not blocked: SQLi — answered 2xx — 1 of 1 request; from a separate upload]";

// protects=AC 1, 2, 17 and R7: the two orders give the same High row and byte-identical notes, the
// seeded row's verdict words in a note, never in its description; fails_when=a row is not High, lacks
// T1190, carries the in-upload tag, or the two orders word it differently; no_claim=folded rows (AC 4).
describe("one request, two uploads, both orders (#3718 AC 1, 2, 17)", () => {
  it("access first: the WAF upload raises the stored request", async () => {
    await importFile([req(5)]);
    expect((await only()).severity).toBe("Medium");
    await importFile([waf(5)]);
    const e = await only();
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques).toContain("T1190");
    expect(noteOf(e)).toBe(ONE);
  });

  it("WAF first: the access upload is graded before the Medium floor, the verdict in a note only", async () => {
    await importFile([waf(5)]);
    await importFile([req(5)], { minSeverity: "Medium" });
    const e = await only();
    expect(e.severity).toBe("High");
    expect(noteOf(e)).toBe(ONE);
    expect(e.description).not.toMatch(/\[waf: /);
    expect(e.canonical?.agwAccess).toMatchObject({ scope: "case", matched: 1, letThrough: 1 });
    expect(await notes()).toMatch(/1 request\(s\) joined to a WAF verdict from a separate upload/);
  });

  it("AC 3: one upload is unchanged — the in-upload tag, no separate-upload words", async () => {
    await importFile([req(5), waf(5)]);
    const e = await only();
    expect(e.severity).toBe("High");
    expect(e.description).toContain("[waf: matched, not blocked: SQLi — answered 2xx]");
    expect(e.description).not.toContain("separate upload");
    expect(e.canonical?.agwAccess?.scope).toBe("upload");
  });

  it("streamed: a seeded streamed access upload, and a streamed WAF upload across batches", async () => {
    await importFile([waf(5)]);
    await importFile([req(5), req(6, { RequestQuery: "", HttpStatus: 403 })], { stream: true });
    expect(noteOf((await requests()).find((e) => e.severity === "High")!)).toBe(ONE);
    await importFile([req(7)]);
    await importFile([waf(8), waf(7)], { stream: true });
    const raised = (await requests()).filter((e) => noteOf(e) === ONE);
    expect(raised).toHaveLength(2);
  });
});

// protects=AC 4, 5 and the related overlapping-export case; fails_when=a folded row is not "3 of 40",
// a Blocked verdict grades High, or an overlapping combined export leaves the stored request
// ungraded; no_claim=rows past the 256-id list (agwJoinMerge unit tests).
describe("folded requests and overlapping exports (#3718 AC 4, 5)", () => {
  const forty = () => Array.from({ length: 40 }, (_, i) => req(100 + i));

  it("AC 4: forty identical requests, three matched by the WAF upload", async () => {
    await importFile(forty());
    expect((await only()).count).toBe(40);
    await importFile([waf(103), waf(110), waf(110, { RuleId: "942200" }), waf(120)]);
    const e = await only();
    expect(e.severity).toBe("High");
    expect(noteOf(e)).toContain("matched, not blocked: SQLi — answered 2xx — 3 of 40 requests");
  });

  it("AC 5: all three Blocked → Medium, 'blocked: SQLi'", async () => {
    await importFile(forty());
    await importFile([103, 110, 120].map((t) => waf(t, { Action: "Blocked" })));
    const e = await only();
    expect(e.severity).toBe("Medium");
    expect(noteOf(e)).toContain("blocked: SQLi — 3 of 40 requests");
  });

  it("an access-only export, then an overlapping export holding both tables", async () => {
    await importFile([req(5)]);
    await importFile([req(5), waf(5)]);
    const e = await only();
    expect(e.severity).toBe("High");
    expect(noteOf(e)).toBe(ONE);
  });
});

// protects=R6: a transaction's Blocked verdict counts even when its Low anomaly-score row is cut by
// the floor, in both orders; fails_when=the request is graded High; no_claim=the cap's drop order.
describe("a block the floor dropped still counts (#3718 R6)", () => {
  const verdict = () => [
    waf(5),
    waf(5, { RuleId: "949110", Action: "Blocked", Message: "Inbound Anomaly Score Exceeded" }),
  ];

  it("WAF first, floor Medium", async () => {
    await importFile(verdict(), { minSeverity: "Medium" });
    await importFile([req(5)], { minSeverity: "Medium" });
    const e = await only();
    expect(e.severity).toBe("Medium");
    expect(noteOf(e)).toContain("blocked: SQLi — 1 of 1 request");
  });

  it("access first, floor Medium", async () => {
    await importFile([req(5)], { minSeverity: "Medium" });
    await importFile(verdict(), { minSeverity: "Medium" });
    const e = await only();
    expect(e.severity).toBe("Medium");
    expect(noteOf(e)).toContain("blocked: SQLi — 1 of 1 request");
  });
});

// protects=AC 9 and AC 11: nothing is read from the super-timeline, the Info request is only counted,
// and a transaction never joins another gateway; fails_when=a row is promoted, the count is missing,
// or a G2 verdict raises a G1 request; no_claim=the count with an overflowing row ("may").
describe("Info requests and other gateways (#3718 AC 9, 11)", () => {
  it("AC 9: a WAF match on an Info request promotes nothing and is counted", async () => {
    await importFile([req(5, { RequestUri: "/index.aspx", RequestQuery: "" })]);
    expect(await requests()).toHaveLength(0);
    await importFile([waf(5)]);
    expect(await requests()).toHaveLength(0);
    expect(await notes()).toMatch(
      /1 WAF-matched transaction\(s\) have no request row in the forensic timeline/,
    );
  });

  it("AC 9 streamed: a streamed WAF upload counts the same way", async () => {
    await importFile([req(5, { RequestUri: "/index.aspx", RequestQuery: "" })]);
    await importFile([waf(5), waf(6)], { stream: true });
    expect(await requests()).toHaveLength(0);
    expect(await notes()).toMatch(
      /2 WAF-matched transaction\(s\) have no request row in the forensic timeline/,
    );
  });

  it("AC 11: a verdict on another gateway's same transaction id does not join", async () => {
    await importFile([req(5)]);
    await importFile([waf(5, { _ResourceId: GW2 })]);
    const e = await only();
    expect(e.severity).toBe("Medium");
    expect(noteOf(e)).toBe("");
  });
});

// protects=AC 12 and S3: undoing the WAF upload puts the request back exactly as it was (the #3724
// threat join's undo restores the pre-import row too, it never reruns the join), and importing the
// WAF file again joins again; fails_when=the grade, block, note or techniques survive the undo, or the
// re-import does not raise; no_claim=redo.
describe("undo of the WAF upload (#3718 AC 12)", () => {
  it("restores the request, and a re-import joins again", async () => {
    await importFile([req(5)]);
    const before = await only();
    await importFile([waf(5)], { undo: true });
    const after = await only();
    expect(after.severity).toBe(before.severity);
    expect(after.mitreTechniques).toEqual(before.mitreTechniques);
    expect(after.description).toBe(before.description);
    expect(after.canonical?.agwAccess).toEqual(before.canonical?.agwAccess);
    // The Undo route also forgets the upload's ledger batch; here the record is restated instead
    // (another gateway instance logged it), so the ledger does not drop it as a duplicate.
    await importFile([waf(5, { InstanceId: "appgw_1" })]);
    expect(noteOf(await only())).toBe(ONE);
  });
});

const blockedScore = () =>
  waf(5, { RuleId: "949110", Action: "Blocked", Message: "Inbound Anomaly Score Exceeded" });

// protects=review F1: a Blocked verdict the access import was graded with survives the floor cutting
// its WAF row, through the merge chain and a later unrelated WAF import; fails_when=the row is raised
// to High "matched, not blocked"; no_claim=the event cap (same keep-or-drop seam as the floor).
describe("a block seen at import survives its row being cut (#3718 review F1)", () => {
  it("WAF Matched alone, then a combined export with the Blocked score row, floor Medium", async () => {
    await importFile([waf(5)]);
    await importFile([req(5), blockedScore()], { minSeverity: "Medium" });
    const e = await only();
    expect(e.severity).toBe("Medium");
    expect(noteOf(e)).toContain("blocked: SQLi — 1 of 1 request");
    await importFile([waf(9)]);
    const again = await only();
    expect(again.severity).toBe("Medium");
    expect(noteOf(again)).toBe(noteOf(e));
  });
});

const wafRows = async () =>
  (await forensic()).filter((e) => e.canonical?.producer?.importer === "azure-app-gateway-waf");

// protects=review F2: two otherwise identical WAF rows of two gateways (same second, rule, URI, client,
// action, each the first record of its own upload) that correlation merges into one row still join
// each gateway's request, in both orders; fails_when=only the winning gateway's request is raised;
// no_claim=more than 16 gateways on one row. The requests are logged 20 s before their WAF rows: a
// WAF row and an access row that share a record number and a second are merged by the
// same-record step of correlation before #3774 (covered by the block below).
describe("WAF rows of two gateways merged into one (#3718 review F2)", () => {
  const at = { TimeGenerated: "2026-12-01T09:59:45Z" };
  const wafOn = (gw: string) => [waf(5, { _ResourceId: gw })];
  const requestsOfBoth = () => [req(5, at), req(5, { ...at, _ResourceId: GW2, Host: "app2.example.test" })];
  const mergedWaf = async () => {
    const rows = await wafRows();
    expect(rows).toHaveLength(1);
    const w = rows[0].canonical!.agwWaf!;
    expect([w.gateway, ...(w.others ?? []).map((o) => o.gateway)]).toHaveLength(2);
  };

  it("access first", async () => {
    await importFile(requestsOfBoth());
    expect(await requests()).toHaveLength(2);
    await importFile(wafOn(GW1));
    await importFile(wafOn(GW2));
    await mergedWaf();
    for (const e of await requests()) expect([e.severity, noteOf(e)]).toEqual(["High", ONE]);
  });

  it("WAF first", async () => {
    await importFile(wafOn(GW1));
    await importFile(wafOn(GW2));
    await mergedWaf();
    await importFile(requestsOfBoth(), { minSeverity: "Medium" });
    const rows = await requests();
    expect(rows).toHaveLength(2);
    for (const e of rows) expect([e.severity, noteOf(e)]).toEqual(["High", ONE]);
  });
});

// protects=#3774: a WAF row and an access row from two uploads, each the first record of its file and
// logged in the same second, stay two forensic rows in both orders, whole-file and streamed, and the
// #3718 join still raises the request when they share a gateway and transaction; fails_when=the WAF
// row is folded into the request row, or an unrelated WAF record raises the request; no_claim=two
// files of ONE category with identical rows (step 0 exact dedup, R3).
describe("one per-file record number in two uploads, two categories (#3774)", () => {
  const sameSecond = { TimeGenerated: "2026-12-01T10:00:05Z" };
  const unrelatedWaf = () => [waf(9, { ...sameSecond, ClientIp: "203.0.113.51", RequestUri: "/login.aspx" })];
  const standaloneWaf = async (uri: string) => {
    const rows = await wafRows();
    expect(rows).toHaveLength(1);
    expect(rows[0].description).toMatch(/942100/);
    expect(rows[0].description).toMatch(/Matched/);
    expect(rows[0].description).toContain(uri);
    expect(rows[0].sources).toEqual(["Azure WAF"]);
  };
  const untouchedRequest = async () => {
    const e = await only();
    expect(e.severity).toBe("Medium");
    expect(noteOf(e)).toBe("");
    expect(e.sources).toEqual(["Azure Application Gateway"]);
  };

  it("access first, unrelated transactions: both rows stand, the request is not raised", async () => {
    await importFile([req(5)]);
    await importFile(unrelatedWaf());
    await untouchedRequest();
    await standaloneWaf("/login.aspx");
  });

  it("WAF first, unrelated transactions: both rows stand", async () => {
    await importFile(unrelatedWaf());
    await importFile([req(5)]);
    await untouchedRequest();
    await standaloneWaf("/login.aspx");
  });

  it("a shared gateway and transaction: the request is raised and the WAF row survives", async () => {
    await importFile([req(5)]);
    await importFile([waf(5)]);
    expect([(await only()).severity, noteOf(await only())]).toEqual(["High", ONE]);
    await standaloneWaf("/item.aspx");
  });

  it("WAF first, a shared gateway and transaction: the request is raised and the WAF row survives", async () => {
    await importFile([waf(5)]);
    await importFile([req(5)]);
    expect([(await only()).severity, noteOf(await only())]).toEqual(["High", ONE]);
    await standaloneWaf("/item.aspx");
  });

  it("a WAF row stored before the fix (no join block) stays apart from a new access import", async () => {
    const state = await stateStore.load("c1");
    const legacy: ForensicEvent = {
      id: "legacy-waf",
      timestamp: "2026-12-01T10:00:05.000Z",
      description: "WAF Matched rule 942100 (SQLi): SQL Injection Attack — /login.aspx from 203.0.113.51",
      severity: "Medium",
      mitreTechniques: ["T1190"],
      relatedFindingIds: [],
      sourceScreenshots: ["agw-0.jsonl"],
      sources: ["Azure WAF"],
      sourceRecordId: "record:0",
    };
    await stateStore.save({ ...state, forensicTimeline: [...state.forensicTimeline, legacy] });
    await importFile([req(5)]);
    await untouchedRequest();
    const kept = (await forensic()).filter((e) => e.sources?.includes("Azure WAF"));
    expect(kept.map((e) => [e.id, e.sources, e.description])).toEqual([
      [legacy.id, ["Azure WAF"], legacy.description],
    ]);
  });

  it("streamed: a streamed WAF upload over a stored request keeps both rows", async () => {
    await importFile([req(5)], { stream: true });
    await importFile(unrelatedWaf(), { stream: true });
    await untouchedRequest();
    await standaloneWaf("/login.aspx");
  });
});
