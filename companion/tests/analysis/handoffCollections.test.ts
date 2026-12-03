// #3239: open collection requests in the handoff brief, and the ones that arrived since a handoff.
import { describe, it, expect } from "vitest";
import {
  arrivedCollections,
  inMemoryRowReader,
  unsatisfiedCollections,
  type CollectRowReader,
} from "../../src/analysis/handoffCollections.js";
import { emptyState, type ForensicEvent, type InvestigationState } from "../../src/analysis/stateTypes.js";

const ev = (id: string, asset: string, sources: string[]): ForensicEvent =>
  ({
    id,
    timestamp: "2026-01-01T00:00:00.000Z",
    description: "logon",
    severity: "Medium",
    asset,
    sources,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  }) as unknown as ForensicEvent;

const stateWith = (issuedAfterImportSeq?: number): InvestigationState =>
  ({
    ...emptyState("c1"),
    nextSteps: [
      {
        id: "n1",
        priority: "high",
        action: "Collect DC01 Security log",
        pointer: "",
        collect: {
          host: "DC01",
          logSource: "Security.evtx",
          ...(issuedAfterImportSeq !== undefined ? { issuedAfterImportSeq } : {}),
        },
      },
    ],
  }) as unknown as InvestigationState;

describe("unsatisfiedCollections", () => {
  it("lists a request no later row satisfies, with the host sequence it saw", async () => {
    const rows = [ev("1e1", "DC01", ["Security.evtx"]), ev("2e1", "DC01", ["System.evtx"])];
    const open = await unsatisfiedCollections(stateWith(1), inMemoryRowReader(rows));
    expect(open).toEqual([
      expect.objectContaining({ host: "DC01", source: "Security.evtx", seenSeq: 2, issuedAfterImportSeq: 1 }),
    ]);
  });

  it("drops a request a row imported after it satisfies — on any spelling of the same machine", async () => {
    const rows = [ev("1e1", "DC01", ["System.evtx"]), ev("2e1", "dc01.corp.example", ["Security.evtx"])];
    expect(await unsatisfiedCollections(stateWith(1), inMemoryRowReader(rows))).toEqual([]);
  });

  it("reads only the target host's rows, and never a host that is another machine", async () => {
    const read: string[] = [];
    const reader: CollectRowReader = {
      hosts: async () => ["DC01", "WS-01", "WS-02"],
      rows: async function* (host) {
        read.push(host);
        yield [];
      },
    };
    await unsatisfiedCollections(stateWith(1), reader);
    expect(read).toEqual(["DC01"]);
  });

  it("keeps an unstamped request open — its age is unknown", async () => {
    const rows = [ev("5e1", "DC01", ["Security.evtx"])];
    expect(await unsatisfiedCollections(stateWith(undefined), inMemoryRowReader(rows))).toHaveLength(1);
  });
});

describe("arrivedCollections", () => {
  it("is a row imported after the handoff, never one the host already held then", async () => {
    const baseline = await unsatisfiedCollections(
      stateWith(undefined),
      inMemoryRowReader([ev("3e1", "DC01", ["Security.evtx"])]),
    );
    expect(baseline[0].seenSeq).toBe(3);
    // The same old row is not an arrival...
    expect(
      await arrivedCollections(baseline, inMemoryRowReader([ev("3e1", "DC01", ["Security.evtx"])])),
    ).toEqual([]);
    // ...a later import of the asked-for log is, even after a re-synthesis dropped the request.
    const later = [ev("3e1", "DC01", ["Security.evtx"]), ev("4e1", "DC01", ["Security.evtx"])];
    expect(await arrivedCollections(baseline, inMemoryRowReader(later))).toEqual([baseline[0]]);
  });
});

describe("rows still waiting for the tagger (#3239 review)", () => {
  it("a gradePending row neither satisfies a request nor raises the arrival bar", async () => {
    const pending = { ...ev("2e1", "DC01", ["Security.evtx"]), gradePending: true as const };
    const open = await unsatisfiedCollections(stateWith(1), inMemoryRowReader([pending]));
    expect(open).toEqual([expect.objectContaining({ seenSeq: 0 })]);
  });
});
