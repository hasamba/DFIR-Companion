import { describe, it, expect, beforeAll, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import {
  LOGON_FILTER_TRUSTED_SCHEMA_VERSION,
  readForensicLogonEvents,
} from "../../src/analysis/forensicLogonRead.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { AssetOverridesStore } from "../../src/analysis/assetOverrides.js";
import { HostDuplicateDismissalStore } from "../../src/analysis/hostDuplicateDismissals.js";
import { loadHostDuplicatePanelCandidates, loadHostAliasIndex } from "../../src/analysis/hostScopeLoad.js";
import { buildHostBindingIndex } from "../../src/analysis/hostBinding.js";
import { CANONICAL_EVENT_SCHEMA_VERSION, createCanonicalEvent } from "../../src/analysis/canonicalEvent.js";
import { loadDatabaseSync } from "../../src/analysis/sqliteRuntime.js";
import { caseSqliteWorker } from "../../src/analysis/caseSqliteWorker.js";
import { runReadOnly, readOnlyStateOverlay } from "../../src/storage/readOnlyScope.js";
import { caseOpenState } from "../../src/routes/caseOpenState.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3546: the Duplicate hosts panel's network-identity pairs used to wait on a whole-case load only to
// read the forensic timeline's successful logons. A targeted read now hands buildHostBindingIndex the
// rows it indexes. The merge bar: on the same case, the old whole-case path and the new read give the
// same pairs, in the same order. Every kind of row the targeted read keeps for the caller to judge (a
// legacy row with no envelope, a 1.0.0 envelope, an unknown version) is the only evidence for its own
// pair, so dropping any of them turns this red.

const CASE = "c1";

function row(id: string, asset: string, extra: Partial<ForensicEvent> = {}): ForensicEvent {
  return {
    id,
    timestamp: "2024-05-01T10:00:00Z",
    description: "Sysmon Process create (EID 1)",
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset,
    sources: ["Security"],
    ...extra,
  };
}

interface LogonSpec {
  ip: string;
  workstation: string;
  at: string;
  outcome?: "success" | "failed";
  stamped?: boolean;
}

/** A current-version 4624 envelope, as the Windows event importer writes it. */
function logon(id: string, spec: LogonSpec): ForensicEvent {
  const canonical = createCanonicalEvent({
    event: { category: "authentication", type: "logon", outcome: spec.outcome ?? "success" },
    target: { kind: "host", name: "dc01.corp.example.com" },
    account: { name: "jdoe", domain: "CORP" },
    authentication: { logonType: 3 },
    session: { terminal: spec.workstation },
    network: {
      source: {
        address: spec.ip,
        ...(spec.stamped === false ? {} : { provenance: "edge-observed" as const }),
      },
    },
    time: { observed: spec.at, normalized: spec.at },
    evidence: { rawRecords: [{ source: "evtx", locator: `event:${id}`, recordId: id }] },
    producer: { importer: "windows-event", parserVersion: "1", mappingVersion: "test" },
  });
  return row(id, "dc01.corp.example.com", {
    timestamp: spec.at,
    description: `Windows Security Successful logon (EID 4624) - CORP\\jdoe @ dc01.corp.example.com`,
    canonical,
  });
}

/** The rows stored with a payload `save` would have upgraded: written raw after the save. */
function rawRows(): ForensicEvent[] {
  const legacy = row("legacy-1", "dc01.corp.example.com", {
    timestamp: "2024-05-01T09:30:00Z",
    description:
      "Windows Security Successful logon (EID 4624) - CORP\\asmith - LogonType=3 - IpAddress=10.0.0.8 - WorkstationName=WS-FOXTROT @ dc01.corp.example.com",
  });
  const v100Base = logon("v100-1", {
    ip: "10.0.0.10",
    workstation: "WS-GOLF",
    at: "2024-05-01T09:40:00Z",
    stamped: false,
  });
  const v100: ForensicEvent = {
    ...v100Base,
    canonical: { ...v100Base.canonical!, schemaVersion: "1.0.0" as never },
  };
  const unknownBase = logon("v999-1", {
    ip: "10.0.0.11",
    workstation: "WS-INDIA",
    at: "2024-05-01T09:50:00Z",
  });
  const unknown: ForensicEvent = {
    ...unknownBase,
    canonical: { ...unknownBase.canonical!, schemaVersion: "9.9.9" as never },
  };
  return [legacy, v100, unknown];
}

function timeline(): ForensicEvent[] {
  return [
    // The IP-named hosts the network-identity check looks at.
    ...[
      "10.0.0.5",
      "10.0.0.6",
      "10.0.0.7",
      "10.0.0.8",
      "10.0.0.9",
      "10.0.0.10",
      "10.0.0.11",
      "10.0.0.12",
      "10.0.0.13",
    ].map((ip, i) => row(`ip-${i}`, ip)),
    // Two surviving bindings for one IP, out of order, plus a tie on the later instant.
    logon("l-5a", { ip: "10.0.0.5", workstation: "WS-ALPHA", at: "2024-05-01T12:00:00Z" }),
    logon("l-5b", { ip: "10.0.0.5", workstation: "WS-ALPHA", at: "2024-05-01T11:00:00Z" }),
    logon("l-5c", { ip: "10.0.0.5", workstation: "WS-ALPHA", at: "2024-05-01T12:00:00Z" }),
    // Ambiguous: one IP, two machines.
    logon("l-6a", { ip: "10.0.0.6", workstation: "WS-BRAVO", at: "2024-05-01T11:00:00Z" }),
    logon("l-6b", { ip: "10.0.0.6", workstation: "WS-CHARLIE", at: "2024-05-01T11:05:00Z" }),
    // A failed logon binds nothing.
    logon("l-7", { ip: "10.0.0.7", workstation: "WS-DELTA", at: "2024-05-01T11:00:00Z", outcome: "failed" }),
    // Resolved through an alias merge.
    logon("l-9", { ip: "10.0.0.9", workstation: "ws-echo", at: "2024-05-01T11:00:00Z" }),
    // Dismissed by the analyst.
    logon("l-12", { ip: "10.0.0.12", workstation: "WS-HOTEL", at: "2024-05-01T11:00:00Z" }),
    // Current version, unstamped address from an audited importer: re-stamped on read, binds.
    logon("l-13", { ip: "10.0.0.13", workstation: "WS-JULIET", at: "2024-05-01T11:00:00Z", stamped: false }),
    ...rawRows().map((e) => ({ ...e, canonical: undefined, description: "placeholder" })),
    row("proc-1", "ws-alpha.corp.example.com"),
  ];
}

let cases: CaseStore;
let stateStore: StateStore;
let superStore: SuperTimelineStore;
let assetOverrides: AssetOverridesStore;
let dismissals: HostDuplicateDismissalStore;

function writeRawPayloads(): void {
  const db = new (loadDatabaseSync())(stateStore.databasePath(CASE));
  try {
    const rewrite = db.prepare(
      "UPDATE entities SET payload = ? WHERE kind = 'forensicTimeline' AND entity_id = ?",
    );
    for (const e of rawRows()) expect(Number(rewrite.run(JSON.stringify(e), e.id).changes)).toBe(1);
  } finally {
    db.close();
  }
}

beforeAll(async () => {
  const root = await mkdtemp(join(tmpdir(), "dfir-3546-"));
  cases = new CaseStore(root);
  await cases.createCase({ caseId: CASE, name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  superStore = new SuperTimelineStore(cases);
  assetOverrides = new AssetOverridesStore(cases);
  dismissals = new HostDuplicateDismissalStore(cases);
  await stateStore.save({ ...emptyState(CASE), forensicTimeline: timeline() });
  writeRawPayloads();
  await assetOverrides.mergeAsset(CASE, "host:ws-echo", "host:ws-echo.corp.example.com");
  await dismissals.append(CASE, {
    canonical: "ws-hotel",
    other: "10.0.0.12",
    dismissedAt: "t",
    dismissedBy: "a",
  });
}, 60_000);

/** The pre-#3546 reader: the same host-name read, but the binding input from the whole-case load. */
function wholeCaseReader() {
  return {
    load: stateStore.load.bind(stateStore),
    forensicHostsInOrder: stateStore.forensicHostsInOrder.bind(stateStore),
  };
}

function sources(state: Parameters<typeof loadHostDuplicatePanelCandidates>[0]["state"]) {
  return { state, superTimeline: superStore, assetOverrides, dismissals };
}

/** The #3546 reader: the same, plus the targeted logon read. */
function targetedReader() {
  return {
    ...wholeCaseReader(),
    forensicLogonEvents: (id: string) => readForensicLogonEvents(stateStore, id),
  };
}

describe("network-identity pairs from the targeted logon read (#3546)", () => {
  it("the raw rows really are stored un-upgraded, so their read-time branches run", async () => {
    const db = new (loadDatabaseSync())(stateStore.databasePath(CASE));
    try {
      const versions = db
        .prepare(
          "SELECT entity_id AS id, json_extract(payload, '$.canonical.schemaVersion') AS v FROM entities " +
            "WHERE kind = 'forensicTimeline' AND entity_id IN ('legacy-1', 'v100-1', 'v999-1') ORDER BY entity_id",
        )
        .all() as { id: string; v: string | null }[];
      expect(versions.map((r) => [r.id, r.v])).toEqual([
        ["legacy-1", null],
        ["v100-1", "1.0.0"],
        ["v999-1", "9.9.9"],
      ]);
    } finally {
      db.close();
    }
  });

  it("gives the same pairs, in the same order, as the whole-case path", async () => {
    const old = await loadHostDuplicatePanelCandidates(sources(wholeCaseReader()), CASE);
    const targeted = await loadHostDuplicatePanelCandidates(sources(targetedReader()), CASE);
    expect(targeted).toEqual(old);
    const network = targeted.filter((p) => p.reason === "network-identity");
    expect(network.map((p) => [p.other, p.canonical, p.sampleTime])).toEqual([
      ["10.0.0.5", "ws-alpha", "2024-05-01T12:00:00Z"],
      ["10.0.0.8", "ws-foxtrot", "2024-05-01T09:30:00Z"], // legacy prose 4624
      ["10.0.0.9", "ws-echo.corp.example.com", "2024-05-01T11:00:00Z"], // alias merge
      ["10.0.0.10", "ws-golf", "2024-05-01T09:40:00Z"], // 1.0.0 envelope, re-stamped
      ["10.0.0.11", "ws-india", "2024-05-01T09:50:00Z"], // unknown version, verbatim
      ["10.0.0.13", "ws-juliet", "2024-05-01T11:00:00Z"], // current version, re-stamped
    ]);
  });

  it("builds the same binding index, tie order and evidence ids included", async () => {
    const index = await loadHostAliasIndex({ assetOverrides }, CASE);
    const whole = buildHostBindingIndex((await stateStore.load(CASE)).forensicTimeline, index);
    const targeted = buildHostBindingIndex(await readForensicLogonEvents(stateStore, CASE), index);
    expect(targeted).toEqual(whole);
    expect(targeted.byIp.get("10.0.0.5")?.map((b) => b.evidenceEventId)).toEqual(["l-5b", "l-5a", "l-5c"]);
  });

  it("reads fewer rows than the whole case and never the whole-case load", async () => {
    const loadState = vi.spyOn(stateStore as unknown as { loadState: () => Promise<unknown> }, "loadState");
    try {
      const rows = await readForensicLogonEvents(stateStore, CASE);
      await loadHostDuplicatePanelCandidates(sources(targetedReader()), CASE);
      expect(loadState).not.toHaveBeenCalled();
      // The IP-named host rows and the process row are current-version non-logons: left out.
      expect(rows.map((e) => e.id).sort()).toEqual(
        [
          "l-12",
          "l-13",
          "l-5a",
          "l-5b",
          "l-5c",
          "l-6a",
          "l-6b",
          "l-9",
          "legacy-1",
          "v100-1",
          "v999-1",
        ].sort(),
      );
    } finally {
      loadState.mockRestore();
    }
  });

  it("the case-open shared reader passes the targeted read through, with the same pairs", async () => {
    const shared = caseOpenState(cases, stateStore);
    expect(shared.forensicLogonEvents).toBeTypeOf("function");
    const viaShared = await loadHostDuplicatePanelCandidates(sources(shared), CASE);
    const old = await loadHostDuplicatePanelCandidates(sources(wholeCaseReader()), CASE);
    expect(viaShared).toEqual(old);
  });

  it("answers an AI preview's staged state verbatim, as load does", async () => {
    const staged = { ...emptyState(CASE), forensicTimeline: [timeline()[9]] };
    const [viaLoad, viaLogons] = await runReadOnly(async () => {
      readOnlyStateOverlay()!.set(CASE, staged);
      return [
        (await stateStore.load(CASE)).forensicTimeline,
        await readForensicLogonEvents(stateStore, CASE),
      ];
    });
    expect(viaLogons).toEqual(viaLoad);
  });

  it("a case with no stored state yet takes the whole-case load (it migrates), then reads its rows", async () => {
    await cases.createCase({ caseId: "empty", name: "n", investigator: "i", aiProvider: null });
    const load = vi.spyOn(stateStore, "load");
    try {
      expect(await readForensicLogonEvents(stateStore, "empty")).toEqual([]);
      expect(load).toHaveBeenCalledTimes(1);
      await stateStore.save(emptyState("empty"));
      load.mockClear();
      expect(await readForensicLogonEvents(stateStore, "empty")).toEqual([]);
      expect(load).not.toHaveBeenCalled();
    } finally {
      load.mockRestore();
    }
  });

  it("overlapping reads of one revision share one worker query; a new revision reads afresh", async () => {
    const request = vi.spyOn(caseSqliteWorker, "request");
    const logonQueries = () => request.mock.calls.filter(([m]) => m.op === "forensicLogonRows").length;
    let revision = "r1";
    const source = {
      databasePath: (id: string) => stateStore.databasePath(id),
      load: (id: string) => stateStore.load(id),
      readRevision: async () => revision,
    };
    try {
      const [a, b] = await Promise.all([
        readForensicLogonEvents(source, CASE),
        readForensicLogonEvents(source, CASE),
      ]);
      expect(logonQueries()).toBe(1);
      expect(b).toEqual(a);
      revision = "r2";
      await readForensicLogonEvents(source, CASE);
      expect(logonQueries()).toBe(2);
    } finally {
      request.mockRestore();
    }
  });

  it("filters in SQL only at the envelope version whose upgrade was checked", () => {
    // A version bump must re-check that the read-time upgrade leaves event.type/outcome alone, then
    // move LOGON_FILTER_TRUSTED_SCHEMA_VERSION. Until then the pairs stay right; only speed is lost.
    expect(LOGON_FILTER_TRUSTED_SCHEMA_VERSION).toBe(CANONICAL_EVENT_SCHEMA_VERSION);
  });
});
