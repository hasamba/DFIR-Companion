import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AssetOverridesStore } from "../../src/analysis/assetOverrides.js";
import { HostDuplicateDismissalStore } from "../../src/analysis/hostDuplicateDismissals.js";
import { createApp } from "../../src/server.js";
import { emptyState, type ForensicEvent, type InvestigationState } from "../../src/analysis/stateTypes.js";
import { createCanonicalEvent } from "../../src/analysis/canonicalEvent.js";
import { hostDuplicateHoldEvent } from "../../src/composition/hostDuplicateNotify.js";

// #3531: the panel's blocking (name-spelling) pairs come from the same cheap host-name read the
// "Analysis on hold" notification uses, so the chip never waits on a whole-case load during an
// import, and the panel and the notification never disagree about which pairs hold the case.

function ev(id: string, asset: string): ForensicEvent {
  return {
    id,
    timestamp: "2026-04-22T11:41:00Z",
    description: "d",
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset,
    sources: ["Sysmon"],
  };
}

function logonEvent(id: string, sessionHost: string, clientName: string, ip: string): ForensicEvent {
  return {
    ...ev(id, sessionHost),
    timestamp: "2026-06-10T12:00:00Z",
    severity: "Low",
    canonical: createCanonicalEvent({
      event: { category: "authentication", type: "logon", outcome: "success" },
      target: { kind: "host", name: sessionHost },
      authentication: { logonType: 3 },
      session: { terminal: clientName },
      network: { source: { address: ip, provenance: "edge-observed" } },
      time: { observed: "2026-06-10T12:00:00Z", normalized: "2026-06-10T12:00:00Z" },
      evidence: { rawRecords: [{ source: "test", locator: `row:${id}` }] },
      producer: { importer: "test", parserVersion: "1", mappingVersion: "1" },
    }),
  };
}

/** A state store whose whole-case load always fails: the blocking read must never call it. */
class NoWholeCaseLoad extends StateStore {
  wholeCaseLoads = 0;
  override async load(): Promise<InvestigationState> {
    this.wholeCaseLoads++;
    throw new Error("whole-case load not allowed here");
  }
}

let cases: CaseStore;
let stores: {
  stateStore: StateStore;
  assetOverridesStore: AssetOverridesStore;
  hostDuplicateDismissalStore: HostDuplicateDismissalStore;
};

beforeEach(async () => {
  const root = await mkdtemp(join(tmpdir(), "dfir-hostdup-blocking-"));
  cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const s = emptyState("c1");
  s.forensicTimeline.push(
    ev("a", "WIN11"),
    ev("b", "WIN11.corp.test"),
    ev("c", "WS7"),
    ev("d", "ws7.corp.test"),
    ev("e", "10.0.0.5"),
    logonEvent("f", "fs-01", "ws-042", "10.0.0.5"),
  );
  await stateStore.save(s);
  stores = {
    stateStore,
    assetOverridesStore: new AssetOverridesStore(cases),
    hostDuplicateDismissalStore: new HostDuplicateDismissalStore(cases),
  };
});

describe("GET /cases/:id/host-duplicates/blocking (#3531)", () => {
  it("lists only the name-spelling pairs, never the network-identity ones", async () => {
    const app = createApp(cases, stores);
    const blocking = await request(app).get("/cases/c1/host-duplicates/blocking");
    expect(blocking.status).toBe(200);
    expect(blocking.body.pending.map((p: { reason: string }) => p.reason)).toEqual([
      "shortname-fqdn",
      "shortname-fqdn",
    ]);
    const full = await request(app).get("/cases/c1/host-duplicates");
    expect(full.body.pending.map((p: { reason: string }) => p.reason).sort()).toEqual([
      "network-identity",
      "shortname-fqdn",
      "shortname-fqdn",
    ]);
  });

  it("is the same set the full list's blocking half and the hold notification report", async () => {
    await stores.hostDuplicateDismissalStore.append("c1", {
      canonical: "ws7.corp.test",
      other: "ws7",
      dismissedAt: "2026-06-10T12:00:00Z",
      dismissedBy: "analyst",
    });
    const app = createApp(cases, stores);
    const blocking = (await request(app).get("/cases/c1/host-duplicates/blocking")).body.pending;
    const full = (await request(app).get("/cases/c1/host-duplicates")).body.pending;
    expect(full.filter((p: { reason: string }) => p.reason !== "network-identity")).toEqual(blocking);
    const hold = await hostDuplicateHoldEvent(stores, "c1");
    expect(blocking).toHaveLength(1);
    expect(hold?.lines).toEqual([
      ...blocking.map(
        (p: { other: string; canonical: string }) =>
          `• ${p.other} and ${p.canonical} may be the same machine`,
      ),
      "Case: c1",
    ]);
  });

  it("answers without a whole-case load, and since #3546 so does the full list", async () => {
    const noLoad = new NoWholeCaseLoad(cases);
    const app = createApp(cases, { ...stores, stateStore: noLoad });
    const blocking = await request(app).get("/cases/c1/host-duplicates/blocking");
    expect(blocking.status).toBe(200);
    expect(blocking.body.pending).toHaveLength(2);
    expect(noLoad.wholeCaseLoads).toBe(0);
    // #3546: the network-identity half reads only the forensic logon rows.
    const full = await request(app).get("/cases/c1/host-duplicates");
    expect(full.status).toBe(200);
    expect(full.body.pending.map((p: { reason: string }) => p.reason).sort()).toEqual([
      "network-identity",
      "shortname-fqdn",
      "shortname-fqdn",
    ]);
    expect(noLoad.wholeCaseLoads).toBe(0);
  });

  it("refuses a case that does not exist without creating it", async () => {
    const app = createApp(cases, stores);
    const res = await request(app).get("/cases/nope/host-duplicates/blocking");
    expect(res.status).toBe(404);
  });
});
