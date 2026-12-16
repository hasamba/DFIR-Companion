import { describe, it, expect } from "vitest";
import { foldExportCopies } from "../../src/analysis/synthExportCopies.js";
import type { ForensicEvent, Severity } from "../../src/analysis/stateTypes.js";

// #3708: the same Activity Log operation exported twice (the AzureActivity table and an upper-case
// export copy) took two prompt seats. The prompt keeps one row; the copy is folded onto it.

const HASH_A = `sha256:${"a".repeat(64)}`;
const HASH_B = `sha256:${"b".repeat(64)}`;
const OP = "Microsoft.Compute/virtualMachines/runCommand/action";
const RES =
  "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-lab/providers/Microsoft.Compute/virtualMachines/vm-app-01";

interface RowOpts {
  ts?: string;
  severity?: Severity;
  op?: string;
  resource?: string;
  caller?: string;
  outcome?: "success" | "failure";
  hash?: string | null;
  recordId?: string;
  source?: string;
  count?: number;
  endTimestamp?: string;
  ip?: string;
}

function row(id: string, o: RowOpts = {}): ForensicEvent {
  const op = o.op ?? OP;
  return {
    id,
    timestamp: o.ts ?? "2026-03-10T14:05:07.120Z",
    description: `Azure ${op} by ${o.caller ?? "operator@example.test"}`,
    severity: o.severity ?? "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...(o.count ? { count: o.count } : {}),
    ...(o.endTimestamp ? { endTimestamp: o.endTimestamp } : {}),
    canonical: {
      schemaVersion: 1,
      event: { category: "cloud", type: "activity-operation", action: op, outcome: o.outcome ?? "success" },
      actor: { kind: "account", name: o.caller ?? "operator@example.test" },
      cloud: { provider: "azure", resource: o.resource ?? RES },
      ...(o.ip ? { network: { source: { address: o.ip, provenance: "edge-observed" } } } : {}),
      evidence: {
        rawRecords: [
          {
            source: o.source ?? "azure-activity",
            locator: "record:1",
            ...(o.recordId ? { recordId: o.recordId } : {}),
          },
        ],
        ...(o.hash === null ? {} : { sourceArtifactHash: o.hash ?? HASH_A }),
      },
      producer: { importer: "azure-activity", parserVersion: "1", mappingVersion: "azure-activity-v1" },
    } as unknown as ForensicEvent["canonical"],
  };
}

const upper = (s: string): string => s.toUpperCase();

describe("foldExportCopies (#3708)", () => {
  it("folds the upper-case export copy of one operation onto one kept row", () => {
    const a = row("e1");
    const b = row("e2", {
      op: upper(OP),
      resource: upper(RES),
      hash: HASH_B,
      ts: "2026-03-10T14:05:07.900Z",
    });
    const out = foldExportCopies([a, b]);
    expect(out.events.map((e) => e.id)).toEqual(["e1"]);
    expect(out.copiesOf.get("e1")).toEqual(["e2"]);
  });

  it("keeps the severer copy when the two exports were graded differently", () => {
    const low = row("e1", { severity: "Low", op: upper(OP), hash: HASH_B });
    const high = row("e2", { severity: "High" });
    const out = foldExportCopies([low, high]);
    expect(out.events.map((e) => e.id)).toEqual(["e2"]);
    expect(out.copiesOf.get("e2")).toEqual(["e1"]);
  });

  it("does not fold rows from the same export", () => {
    const out = foldExportCopies([row("e1"), row("e2")]);
    expect(out.events).toHaveLength(2);
    expect(out.copiesOf.size).toBe(0);
  });

  it("does not fold when either row has no export hash", () => {
    const out = foldExportCopies([row("e1"), row("e2", { hash: null })]);
    expect(out.events).toHaveLength(2);
  });

  it("does not fold different seconds, callers, targets or outcomes", () => {
    const base = row("e1");
    for (const other of [
      row("x1", { hash: HASH_B, ts: "2026-03-10T14:05:08.000Z" }),
      row("x2", { hash: HASH_B, caller: "someone@example.test" }),
      row("x3", { hash: HASH_B, resource: RES.replace("vm-app-01", "vm-app-02") }),
      row("x4", { hash: HASH_B, outcome: "failure" }),
    ]) {
      expect(foldExportCopies([base, other]).events).toHaveLength(2);
    }
  });

  it("does not fold rows with no caller or no target", () => {
    const noCaller = (id: string, hash: string): ForensicEvent => {
      const e = row(id, { hash });
      const c = { ...(e.canonical as object), actor: undefined } as unknown as ForensicEvent["canonical"];
      return { ...e, canonical: c };
    };
    expect(foldExportCopies([noCaller("e1", HASH_A), noCaller("e2", HASH_B)]).events).toHaveLength(2);
  });

  it("only folds Azure Activity rows", () => {
    const out = foldExportCopies([
      row("e1", { source: "m365-ual" }),
      row("e2", { source: "m365-ual", hash: HASH_B }),
    ]);
    expect(out.events).toHaveLength(2);
  });

  it("does not fold two records whose provider record ids differ", () => {
    const a = row("e1", { recordId: "sub-1|evt-1" });
    const b = row("e2", { recordId: "sub-1|evt-2", hash: HASH_B });
    expect(foldExportCopies([a, b]).events).toHaveLength(2);
  });

  it("folds when the record ids are in different shapes (one export lacks eventDataId)", () => {
    const a = row("e1", { recordId: "sub-1|evt-1" });
    const b = row("e2", { recordId: "sub-1|corr-1|op-1|2026-03-10T14:05:07Z", hash: HASH_B });
    expect(foldExportCopies([a, b]).events).toHaveLength(1);
  });

  it("leaves an ambiguous key alone: one export holds two matching rows", () => {
    const out = foldExportCopies([row("e1"), row("e2"), row("e3", { hash: HASH_B })]);
    expect(out.events).toHaveLength(3);
  });

  it("folds aggregates only when their count and span match", () => {
    const end = "2026-03-10T14:30:00.000Z";
    const a = row("e1", { count: 5, endTimestamp: end });
    expect(
      foldExportCopies([a, row("e2", { hash: HASH_B, count: 5, endTimestamp: end })]).events,
    ).toHaveLength(1);
    expect(
      foldExportCopies([a, row("e3", { hash: HASH_B, count: 3, endTimestamp: end })]).events,
    ).toHaveLength(2);
  });

  it("keeps input order and never mutates the input", () => {
    const a = row("e1");
    const other = row("e9", { op: "Microsoft.Authorization/roleAssignments/write" });
    const b = row("e2", { op: upper(OP), hash: HASH_B });
    const input = [other, b, a];
    const snapshot = JSON.stringify(input);
    const out = foldExportCopies(input);
    expect(out.events.map((e) => e.id)).toEqual(["e9", "e1"]);
    expect(JSON.stringify(input)).toBe(snapshot);
  });

  it("does not fold two operations from different source IPs", () => {
    const a = row("e1", { ip: "203.0.113.10" });
    const b = row("e2", { ip: "203.0.113.20", hash: HASH_B });
    expect(foldExportCopies([a, b]).events).toHaveLength(2);
    const c = row("e3", { ip: "203.0.113.10", hash: HASH_B });
    expect(foldExportCopies([a, c]).events).toHaveLength(1);
  });

  it("does not fold when the target is only a resource-group name", () => {
    const a = row("e1", { resource: "rg-lab" });
    const b = row("e2", { resource: "RG-LAB", hash: HASH_B });
    expect(foldExportCopies([a, b]).events).toHaveLength(2);
  });
});
