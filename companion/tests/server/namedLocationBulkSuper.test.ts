// #4054 — the batched Velociraptor path and the streamed cloud path write super-timeline rows with
// the named-location label, and the label is not part of a row's identity: a re-import under new ids
// never adds a second copy. Through the real stores, the real bulk sink and the real M365 import and
// settle. All values are synthetic.
import { describe, it, expect } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { CaseStore } from "../../src/storage/caseStore.js";
import { INVESTIGATION_DB_FILENAME, StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { AuthObservationStore } from "../../src/analysis/authObservationStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { importSuperOnlyArtifact } from "../../src/composition/veloSuperShare.js";
import {
  createVeloExternalIngest,
  type VeloExternalIngestDeps,
} from "../../src/composition/veloExternalIngest.js";
import { prepareOverflow } from "../../src/analysis/ingest/azureTrafficOverflow.js";
import type { ImportContext } from "../../src/analysis/ingest/importContext.js";
import { egressRow, jsonl, netRow, pub } from "../helpers/azureTrafficFixtures.js";
import { buildBulkImportSink } from "../../src/composition/bulkImportSink.js";
import { captureImportBaseline, releaseImportBaseline } from "../../src/analysis/importBaseline.js";
import { settleForensicImport } from "../../src/routes/importSettle.js";
import { relabelSuperCopies } from "../../src/routes/importSettleRelabelSuper.js";
import {
  applyUndo,
  deltaCheckpoint,
  ImportUndoStore,
  pushCheckpoint,
  runUndoStep,
} from "../../src/analysis/importUndo.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

const TENANT = "00000000-0000-4000-8000-00000000000a";
const LOC = "00000000-0000-4000-8000-0000000000c1";
const INSIDE = "203.0.113.20";
const NAME = 'named location "branch egress"';
const day = (hhmm: string) => `2026-06-01T${hhmm}:00Z`;

let seq = 0;
const signIn = (at: string) => ({
  id: `00000000-0000-4000-9000-${String(++seq).padStart(12, "0")}`,
  createdDateTime: at,
  userPrincipalName: "adm.user@example.com",
  appDisplayName: "Office 365",
  ipAddress: INSIDE,
  resourceTenantId: TENANT,
  homeTenantId: TENANT,
  status: { errorCode: 0 },
});

const addLocation = () => ({
  id: `Directory_${++seq}`,
  activityDisplayName: "Add named location",
  activityDateTime: day("17:21"),
  result: "success",
  category: "Policy",
  initiatedBy: { user: { id: "u-admin", userPrincipalName: "admin@example.com" } },
  targetResources: [
    {
      id: LOC,
      displayName: "branch egress",
      type: "Policy",
      modifiedProperties: [
        {
          displayName: "NamedLocation",
          oldValue: null,
          newValue: JSON.stringify({
            id: LOC,
            displayName: "branch egress",
            ipRanges: [{ cidrAddress: `${INSIDE}/32` }],
            isTrusted: true,
          }),
        },
      ],
    },
  ],
});

// Network logons (4624) from the address inside the location, dated after it exists.
const logon = (i: number) => ({
  EventTime: `2026-06-01T18:0${i}:00.000Z`,
  Computer: "WKS-001.lab.example",
  Channel: "Security",
  EventID: 4624,
  EventData: {
    TargetUserName: `user${i}`,
    TargetDomainName: "LAB",
    LogonType: 3,
    IpAddress: INSIDE,
  },
  Message: "An account was successfully logged on.",
});
const LOGONS = [1, 2, 3].map((i) => JSON.stringify(logon(i))).join("\n") + "\n";

async function harness() {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-locbulk-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const superTimelineStore = new SuperTimelineStore(cases);
  const undoStore = new ImportUndoStore(cases);
  const sink = buildBulkImportSink({ stateStore, superTimelineStore, log: () => {} })!;
  const pipeline = new AnalysisPipeline({
    stateStore,
    superTimelineStore,
    authObservationStore: new AuthObservationStore(cases, 168),
    bulkImportSink: { ...sink, minBytes: 0, batchRows: 2 },
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const demoteForensic = async (): Promise<ForensicEvent[]> => [];
  let n = 0;
  const settled = async (importing: (id: string) => Promise<unknown>): Promise<void> => {
    const before = await stateStore.load("c1");
    const baseline = await captureImportBaseline(stateStore, "c1");
    try {
      await importing(`u${++n}`);
      await settleForensicImport(
        { stateStore, superTimelineStore, autoTagImported: async () => {}, demoteForensic },
        "c1",
        baseline,
      );
    } finally {
      await releaseImportBaseline(stateStore, baseline);
    }
    const checkpoint = deltaCheckpoint(`import ${n}`, day("23:59"), before, await stateStore.load("c1"));
    await undoStore.mutate("c1", (stack) => ({
      stack: pushCheckpoint(stack, checkpoint),
      result: undefined,
    }));
  };
  const at = "2026-06-03T00:00:00Z";
  const m365 = (records: unknown[]) =>
    settled((id) =>
      pipeline.importM365("c1", JSON.stringify(records), {
        label: `${id}.json`,
        idPrefix: id,
        importedAt: at,
      }),
    );
  const velo = () =>
    settled((id) =>
      pipeline.importVelociraptor("c1", LOGONS, {
        label: `${id}.json`,
        idPrefix: id,
        importedAt: at,
      }),
    );
  const stream = (records: unknown[]) =>
    settled(async (id) => {
      const path = join(cases.casesRoot, `${id}.json`);
      await writeFile(path, JSON.stringify(records));
      await pipeline.importCloudFile("c1", "m365", path, {
        label: `${id}.json`,
        idPrefix: id,
        importedAt: at,
        batchRecords: 2,
      });
    });
  const undo = () =>
    runUndoStep(
      {
        undoStore,
        stateStore,
        superTimeline: superTimelineStore,
        relabelSuper: (id, ledger) => relabelSuperCopies(superTimelineStore, id, ledger),
        importLock: { runExclusive: <T>(_c: string, fn: () => Promise<T>) => fn() },
        runStateExclusive: <T>(_c: string, fn: () => Promise<T>) => fn(),
      },
      "c1",
      applyUndo,
    );
  const rows = async (needle: string) => {
    const out: ForensicEvent[] = [];
    for await (const batch of superTimelineStore.eventBatches("c1")) out.push(...batch);
    return out.filter((e) => e.description.includes(needle) && e.description.includes(INSIDE));
  };
  const logons = () => rows("Successful logon");
  const signIns = () => rows("Entra sign-in");
  // #4066: the writers that put rows straight into the super-timeline, with no settle.
  const external = createVeloExternalIngest({
    options: { pipeline, stateStore, superTimelineStore },
    store: cases,
    importLock: new ImportLock(),
    persistEvidence: async () => ({ storedName: `${++n}_m.json`, importedAt: at, seq: n }),
    autoTagImported: async () => ({}),
    resynthesizeInBackground: () => {},
  } as unknown as VeloExternalIngestDeps);
  const externalMap = (map: string) =>
    external.ingestVeloArtifactMap("c1", map, { label: "m.json", idBase: "ext", superOnly: true });
  const hunt = (map: string) =>
    importSuperOnlyArtifact(
      { stateStore, superTimelineStore, autoTagImported: async () => ({}) as never },
      {
        caseId: "c1",
        huntId: "H.1",
        name: "Windows.EventLogs.Evtx",
        json: map,
        rows: 1,
        storedName: "h.json",
        importedAt: at,
        limit: 100,
        cap: 100,
      },
    );
  const azure = async (file: string) => {
    const prev = process.env.DFIR_MAX_EVENTS;
    process.env.DFIR_MAX_EVENTS = "1";
    try {
      const id = `t${++n}`;
      await pipeline.importAzureTraffic("c1", file, { label: `${id}.jsonl`, idPrefix: id, importedAt: at });
    } finally {
      if (prev === undefined) delete process.env.DFIR_MAX_EVENTS;
      else process.env.DFIR_MAX_EVENTS = prev;
    }
  };
  return {
    m365,
    velo,
    stream,
    undo,
    logons,
    signIns,
    rows,
    externalMap,
    hunt,
    azure,
    superTimelineStore,
    cases,
  };
}

const texts = (rows: readonly ForensicEvent[]) => rows.map((e) => e.description);
const allLabelled = (rows: readonly ForensicEvent[]) => texts(rows).every((t) => t.includes(NAME));

describe("batched Velociraptor rows and the named location (#4054)", () => {
  it("adds no copy when rows relabelled by a later location are imported again", async () => {
    const h = await harness();
    await h.velo();
    expect(await h.logons()).toHaveLength(3);
    expect(texts(await h.logons()).some((t) => t.includes(NAME))).toBe(false);
    await h.m365([addLocation()]);
    expect(allLabelled(await h.logons())).toBe(true);

    await h.velo();
    expect(await h.logons()).toHaveLength(3);
    expect(allLabelled(await h.logons())).toBe(true);
  });

  it("labels rows imported after the location, once each", async () => {
    const h = await harness();
    await h.m365([addLocation()]);
    await h.velo();
    await h.velo();
    expect(await h.logons()).toHaveLength(3);
    expect(allLabelled(await h.logons())).toBe(true);
  });
});

describe("streamed cloud rows and the named location (#4054)", () => {
  it("labels super-only rows written after the location, once each", async () => {
    const h = await harness();
    await h.m365([addLocation()]);
    const records = [signIn(day("23:10"))];
    await h.stream(records);
    await h.stream(records);
    expect(await h.signIns()).toHaveLength(1);
    expect(allLabelled(await h.signIns())).toBe(true);
  });

  it("labels them when the location comes later, takes it off on Undo, and adds no copy", async () => {
    const h = await harness();
    const records = [signIn(day("23:10"))];
    await h.stream(records);
    const before = texts(await h.signIns());
    await h.m365([addLocation()]);
    expect(allLabelled(await h.signIns())).toBe(true);
    await h.stream(records);
    expect(await h.signIns()).toHaveLength(1);
    await h.undo(); // the second stream
    await h.undo(); // the location
    expect(texts(await h.signIns())).toEqual(before);
  });
});

describe("the location label is not part of a super-timeline row's identity (#4054)", () => {
  const row = (id: string, label: string, over: Partial<ForensicEvent> = {}): ForensicEvent => ({
    id,
    timestamp: day("18:00"),
    description: `Network logon from ${INSIDE}${label}`,
    severity: "Info",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: ["a.json"],
    ...over,
  });
  const LABEL = ` [named location: ${INSIDE} (trusted ${NAME})]`;
  const RENAMED = ` [named location: ${INSIDE} (named location "hq")]`;

  it("dedups labelled, unlabelled and renamed copies, and keeps distinct records apart", async () => {
    const h = await harness();
    const store = h.superTimelineStore;
    expect(await store.append("c1", [row("a", "")])).toBe(1);
    expect(await store.append("c1", [row("b", LABEL)])).toBe(0);
    expect(
      await store.append("c1", [row("c", LABEL, { sourceRecordId: "r1", timestamp: day("19:00") })]),
    ).toBe(1);
    expect(
      await store.append("c1", [row("d", RENAMED, { sourceRecordId: "r1", timestamp: day("19:00") })]),
    ).toBe(0);
    expect(await store.append("c1", [row("e", "", { sourceRecordId: "r2", timestamp: day("19:00") })])).toBe(
      1,
    );
  });

  it("re-keys a row an earlier version stored with the label in its key", async () => {
    const h = await harness();
    const store = h.superTimelineStore;
    await store.append("c1", [row("a", LABEL)]);
    const db = new DatabaseSync(join(h.cases.stateDir("c1"), INVESTIGATION_DB_FILENAME));
    db.prepare("UPDATE entities SET content_key=? WHERE kind='superTimeline' AND entity_id='a'").run(
      `${day("18:00")} Network logon from ${INSIDE}${LABEL} (no host)`,
    );
    db.prepare("DELETE FROM storage_meta WHERE key='super_location_keys'").run();
    db.close();
    expect(await store.append("c1", [row("b", "")])).toBe(0);
  });
});

// A Sysmon network connection: the address is only in the row's network fields, not in any text a
// later pass could parse it back from.
const CONNECTION = JSON.stringify([
  {
    EventTime: "2026-06-01T18:00:00.000Z",
    Computer: "WKS-001.lab.example",
    Channel: "Microsoft-Windows-Sysmon/Operational",
    EventID: 3,
    EventData: {
      Image: "C:\\temp\\tool.exe",
      Protocol: "tcp",
      SourceIp: "10.0.0.5",
      SourcePort: "50000",
      DestinationIp: INSIDE,
      DestinationPort: "443",
    },
    Message: "Network connection detected.",
  },
]);
const at18 = { FlowStartTime: day("18:00"), FlowEndTime: day("18:10"), TimeGenerated: day("18:30") };
const FLOWS = jsonl([
  egressRow([pub("198.51.100.7", 3 * 1024 ** 3, 0)], at18),
  netRow({ ...at18, DestIp: INSIDE }),
]);

// Without the location's own audit row, which names the address too.
const written = async (h: Awaited<ReturnType<typeof harness>>) =>
  (await h.rows("")).filter((e) => !e.id.startsWith("u"));

describe("rows written straight to the super-timeline and the named location (#4066)", () => {
  const writers: Array<[string, (h: Awaited<ReturnType<typeof harness>>) => Promise<unknown>]> = [
    ["a small super-only map (external ingest)", (h) => h.externalMap(CONNECTION)],
    ["a small super-only hunt artifact", (h) => h.hunt(CONNECTION)],
    ["Azure traffic groups over the event cap", (h) => h.azure(FLOWS)],
  ];
  describe.each(writers)("%s", (_name, write) => {
    it("carries the label when the location is known, once", async () => {
      const h = await harness();
      await h.m365([addLocation()]);
      await write(h);
      await write(h);
      const rows = await written(h);
      expect(rows).toHaveLength(1);
      expect(allLabelled(rows)).toBe(true);
    });

    it("is labelled when the location comes later, loses it on Undo, and adds no copy", async () => {
      const h = await harness();
      await write(h);
      const before = texts(await written(h));
      expect(before).toHaveLength(1);
      await h.m365([addLocation()]);
      expect(allLabelled(await written(h))).toBe(true);
      await write(h);
      expect(await written(h)).toHaveLength(1);
      await h.undo();
      expect(texts(await written(h))).toEqual(before);
    });
  });
});

describe("a cancel while the named locations are read (#4066)", () => {
  it("writes no Azure over-cap group", async () => {
    const cancel = new AbortController();
    let appends = 0;
    const ctx = {
      opts: {
        stateStore: {
          loadOverviewWithoutIocs: async () => {
            cancel.abort();
            return {};
          },
        },
        superTimelineStore: { appendReporting: async () => void appends++ },
      },
    } as unknown as ImportContext;
    const flow = {
      id: "",
      timestamp: day("18:00"),
      description: "flow",
      severity: "Info" as const,
      mitreTechniques: [],
    };
    const pending = prepareOverflow(ctx, [flow], 0, {
      idPrefix: "t1",
      label: "t1.jsonl",
      source: "Azure traffic analytics",
      importedAt: day("18:00"),
      signal: cancel.signal,
    });
    await expect(pending.write("c1", 0)).rejects.toThrow();
    expect(appends).toBe(0);
  });
});
