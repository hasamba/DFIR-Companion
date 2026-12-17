// #3724 (user decision on the issue): an NTAIpDetails threat file imported on its own re-grades the
// traffic analytics flows already in the case, by the same rule as one upload — a flow to or from a
// threat address is High when allowed, Low when denied — and a flow file imported after the threat file
// is graded the same way. Real importer, real settle (dual-write -> tagger -> demote), real stores.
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
import { THREAT_ADDRESS_MARKER } from "../../src/analysis/azureThreatMerge.js";
import { THREAT_PROMOTE_MAX } from "../../src/analysis/ingest/azureThreatPromote.js";
import type { AppOptions } from "../../src/composition/appOptions.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { egressRow, ipRow, jsonl, netRow, pub } from "../helpers/azureTrafficFixtures.js";

const C2 = "203.0.113.90";
const NEAR = "203.0.113.9"; // a text search for C2's neighbour must not match C2 rows, and vice versa
const MIB = 1024 ** 2;

let root: string;
let stateStore: StateStore;
let superStore: SuperTimelineStore;
let lock: StateLock;
let p: AnalysisPipeline;
let gate: ForensicGateControlStore;
let n = 0;

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "dfir-nta-threat-join-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  superStore = new SuperTimelineStore(cases);
  gate = new ForensicGateControlStore(cases);
  lock = new StateLock();
  p = new AnalysisPipeline({
    stateStore,
    superTimelineStore: superStore,
    cloudRecordStore: new CloudRecordStore(cases),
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

/** One export through the importer (text, or the stored-file path) and the settle seam. */
async function importFile(
  rows: Record<string, unknown>[],
  extra: { minSeverity?: "Low" | "Medium" } = {},
  fromDisk = false,
) {
  n++;
  const label = `nta-${n}.jsonl`;
  const baseline = await captureImportBaseline(stateStore, "c1");
  try {
    const o = { label, idPrefix: `t${n}`, importedAt: `2026-03-02T00:0${n}:00Z`, ...extra };
    if (fromDisk) {
      const path = join(root, label);
      await writeFile(path, jsonl(rows));
      await p.importWindowsLogFile("c1", "azuretraffic", path, o);
    } else await p.importAzureTraffic("c1", jsonl(rows), o);
    await settleForensicImport(deps(), "c1", baseline, label);
  } finally {
    await releaseImportBaseline(stateStore, baseline);
  }
}

const forensic = async (): Promise<ForensicEvent[]> => (await stateStore.load("c1")).forensicTimeline;
const flowsTo = async (ip: string) =>
  (await forensic()).filter((e) => e.dstIp === ip && /flow:/.test(e.description));
const notes = async () => (await stateStore.load("c1")).timeline.map((t) => t.description).join("\n");
const superRows = async (ip: string) =>
  (await superStore.query("c1", { search: ip, limit: 500 })).events.filter(
    (e) => e.dstIp === ip && /flow:/.test(e.description),
  );

const allowedToC2 = () => egressRow([pub(C2, 2000, 3000)]);
const deniedToC2 = () =>
  egressRow([pub(C2, 0, 0)], {
    FlowStatus: "Denied",
    AclRule: "deny-web-out",
    MacAddress: "00-11-22-33-44-66",
  });
const toNear = () => egressRow([pub(NEAR, 10, 10)], { MacAddress: "00-11-22-33-44-88" });
const threat = () => ipRow({ Ip: C2, ThreatType: "C2", ThreatDescription: "controller" });

describe("threat file second: earlier flows are re-graded (#3724)", () => {
  it("promotes the demoted flows from the super-timeline: allowed High, denied Low", async () => {
    await importFile([allowedToC2(), deniedToC2(), toNear()]);
    expect(await flowsTo(C2)).toEqual([]); // Info: demoted to the super-timeline
    expect(await superRows(C2)).toHaveLength(2);

    await importFile([threat()]);
    const flows = await flowsTo(C2);
    const allowed = flows.find((e) => e.description.includes(", allowed"));
    const denied = flows.find((e) => e.description.includes(", denied"));
    expect(allowed?.severity).toBe("High");
    expect(denied?.severity).toBe("Low");
    expect(allowed?.description).toContain(THREAT_ADDRESS_MARKER);
    expect(allowed?.description).toMatch(
      /allowed traffic with an address marked C2 \(traffic analytics threat intelligence\)/,
    );
    expect(allowed?.description).toMatch(/promoted from the super-timeline/);
    expect(allowed?.canonical?.azureThreatFlow).toMatchObject({ allowed: true, scope: "promoted" });
    // The neighbouring address is not a threat, and its flow stays in the super-timeline.
    expect(await flowsTo(NEAR)).toEqual([]);
    // One super-timeline copy each, no second row.
    expect(await superRows(C2)).toHaveLength(2);
    expect(await notes()).toMatch(
      /2 earlier flow\(s\) to or from a threat address promoted from the super-timeline/,
    );
  });

  it("an ordinary flow the first import put over the event cap (#3725) is promoted too", async () => {
    const prev = process.env.DFIR_MAX_EVENTS;
    process.env.DFIR_MAX_EVENTS = "1";
    try {
      await importFile([egressRow([pub("198.51.100.7", 200 * MIB, 0)]), allowedToC2()]);
    } finally {
      if (prev === undefined) delete process.env.DFIR_MAX_EVENTS;
      else process.env.DFIR_MAX_EVENTS = prev;
    }
    expect(await superRows(C2)).toHaveLength(1); // over the cap, written to the super-timeline
    await importFile([threat()]);
    expect((await flowsTo(C2)).map((e) => e.severity)).toEqual(["High"]);
  });

  it("raises a flow the forensic timeline already holds, keeping its own reason", async () => {
    await importFile([egressRow([pub(C2, 200 * MIB, 0)])]); // Medium: 200 MiB to an external address
    const [before] = await flowsTo(C2);
    expect(before.severity).toBe("Medium");

    await importFile([threat()]);
    const [after] = await flowsTo(C2);
    expect(after.id).toBe(before.id);
    expect(after.severity).toBe("High");
    expect(after.description).toMatch(/left the workload to an external address/);
    expect(after.description).toMatch(/allowed traffic with an address marked C2.*separate upload/);
    expect(after.description).not.toMatch(/promoted from the super-timeline/);
  });

  it("the stored-file path promotes the same way, and re-importing the threat file adds nothing", async () => {
    await importFile([allowedToC2()], {}, true);
    await importFile([threat()], {}, true);
    const once = await flowsTo(C2);
    expect(once.map((e) => e.severity)).toEqual(["High"]);
    await importFile([threat()], {}, true);
    const twice = await flowsTo(C2);
    expect(twice.map((e) => e.id)).toEqual(once.map((e) => e.id));
    expect(twice[0].description.split(THREAT_ADDRESS_MARKER)).toHaveLength(2); // one note
  });

  it("a threat row the severity floor drops promotes nothing (both orders use held threat rows)", async () => {
    await importFile([allowedToC2()]);
    await importFile([ipRow({ Ip: C2, ThreatType: "Scanner" })], { minSeverity: "Medium" }); // Scanner is Low
    expect(await flowsTo(C2)).toEqual([]);
  });

  it(`promotes at most ${THREAT_PROMOTE_MAX} flows, allowed first, and says how many it left`, async () => {
    const many = Array.from({ length: THREAT_PROMOTE_MAX + 5 }, (_, i) =>
      egressRow([pub(C2, 10, 10)], {
        MacAddress: `00-11-22-33-${String(Math.floor(i / 100)).padStart(2, "0")}-${String(i % 100).padStart(2, "0")}`,
        ...(i % 2 ? { FlowStatus: "Denied", AclRule: "deny-web-out" } : {}),
      }),
    );
    await importFile(many);
    await importFile([threat()]);
    const flows = await flowsTo(C2);
    expect(flows).toHaveLength(THREAT_PROMOTE_MAX);
    expect(flows.filter((e) => e.severity === "High")).toHaveLength(Math.ceil((THREAT_PROMOTE_MAX + 5) / 2));
    expect(await notes()).toMatch(/5 more not promoted \(cap 200; search the address in the super-timeline/);
  });
});

describe("threat file first: later flows are graded as in one upload (#3724)", () => {
  it("an oversized threat type still imports, and its label joins later flows", async () => {
    await importFile([ipRow({ Ip: C2, ThreatType: "X".repeat(5000) })]);
    await importFile([allowedToC2()]);
    const [flow] = await flowsTo(C2);
    expect(flow.severity).toBe("High");
    expect((flow.canonical?.azureThreatFlow?.label ?? "").length).toBeLessThanOrEqual(200);
  });

  it("grades the flow High/Low with the import's own wording, before the event cap and the floor", async () => {
    await importFile([threat()]);
    const prev = process.env.DFIR_MAX_EVENTS;
    process.env.DFIR_MAX_EVENTS = "2";
    try {
      // Two ordinary flows and the threat flows: the cap keeps the most severe.
      await importFile([netRow(), toNear(), allowedToC2(), deniedToC2()], { minSeverity: "Low" });
    } finally {
      if (prev === undefined) delete process.env.DFIR_MAX_EVENTS;
      else process.env.DFIR_MAX_EVENTS = prev;
    }
    const flows = await flowsTo(C2);
    expect(flows.map((e) => e.severity).sort()).toEqual(["High", "Low"]);
    const allowed = flows.find((e) => e.severity === "High");
    expect(allowed?.description).toMatch(
      /Graded: allowed traffic with an address marked C2 \(traffic analytics threat intelligence\)/,
    );
    expect(allowed?.canonical?.azureThreatFlow).toMatchObject({ allowed: true, scope: "case" });
    expect(allowed?.description).not.toContain(THREAT_ADDRESS_MARKER);
  });

  it("one upload holding both files still says the verdict came from this upload", async () => {
    await importFile([allowedToC2(), threat()]);
    const [flow] = await flowsTo(C2);
    expect(flow.severity).toBe("High");
    expect(flow.canonical?.azureThreatFlow).toMatchObject({ scope: "upload" });
  });
});
