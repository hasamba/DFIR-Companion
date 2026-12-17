import { describe, it, expect, afterEach, vi } from "vitest";
import { selectSynthesisEventsAnnotated } from "../../src/analysis/synthSelect.js";
import { createTimelineSelection } from "../../src/analysis/ai/synthesisPromptEvents.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { cloudOperationKey } from "../../src/analysis/synthSelectOperation.js";
import type { ForensicEvent, Severity } from "../../src/analysis/stateTypes.js";

// #3732: the Azure Activity log joins the one-seat-per-cloud-operation reserve (#2585). Synthetic
// subscription, resource names and RFC 5737 addresses only.

const BASE = Date.parse("2026-04-02T00:00:00Z");
const at = (seconds: number): string => new Date(BASE + seconds * 1000).toISOString();
const SUB = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-lab/providers";

const RUN_COMMAND = "Microsoft.Compute/virtualMachines/runCommand/action";
const NSG_RULE = "Microsoft.Network/networkSecurityGroups/securityRules/write";

interface AzureOpts {
  type?: string;
  resource?: string;
  caller?: string;
  ip?: string;
  hash?: string;
  locator?: string;
}

function azure(
  id: string,
  seconds: number,
  severity: Severity,
  op: string,
  o: AzureOpts = {},
): ForensicEvent {
  return {
    id,
    timestamp: at(seconds),
    description: `Azure Activity: ${op} by ${o.caller ?? `ops${id}@example.test`} from ${o.ip ?? "198.51.100.7"}`,
    severity,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    canonical: {
      schemaVersion: 1,
      event: { category: "cloud", type: o.type ?? "activity-operation", action: op, outcome: "success" },
      actor: { kind: "account", name: o.caller ?? `ops${id}@example.test` },
      network: { source: { address: o.ip ?? "198.51.100.7", provenance: "edge-observed" } },
      cloud: {
        provider: "azure",
        resource: o.resource ?? `${SUB}/Microsoft.Network/networkSecurityGroups/nsg-${id}`,
      },
      evidence: {
        rawRecords: [{ source: "azure-activity", locator: o.locator ?? `record:${id}` }],
        ...(o.hash ? { sourceArtifactHash: o.hash } : {}),
      },
      producer: { importer: "azure-activity", parserVersion: "1", mappingVersion: "azure-activity-v1" },
    } as unknown as ForensicEvent["canonical"],
  };
}

/** `n` High rows of one routine network-rule operation (distinct callers, spread over time). */
function nsgFlood(n: number): ForensicEvent[] {
  return Array.from({ length: n }, (_, i) => azure(`nsg${i}`, i * 30, "High", NSG_RULE));
}

describe("cloudOperationKey — Azure Activity (#3732)", () => {
  it("keys an Azure Activity row on its operation name, case-normalised", () => {
    expect(cloudOperationKey(azure("a", 0, "High", RUN_COMMAND))).toBe(`azure|${RUN_COMMAND.toLowerCase()}`);
    expect(cloudOperationKey(azure("b", 0, "High", RUN_COMMAND.toUpperCase()))).toBe(
      cloudOperationKey(azure("c", 0, "High", RUN_COMMAND)),
    );
  });

  it("keys the logging-change and listKeys envelopes too", () => {
    const op = "Microsoft.Insights/diagnosticSettings/delete";
    expect(cloudOperationKey(azure("a", 0, "High", op, { type: "logging-change" }))).toBe(
      `azure|${op.toLowerCase()}`,
    );
    const keys = "Microsoft.Storage/storageAccounts/listKeys/action";
    expect(cloudOperationKey(azure("b", 0, "High", keys, { type: "storage-key-list" }))).toBe(
      `azure|${keys.toLowerCase()}`,
    );
  });

  it("does not key the derived compute-lifecycle summary rows or their cap notes", () => {
    expect(cloudOperationKey(azure("a", 0, "High", "lifecycle", { type: "compute-lifecycle" }))).toBeNull();
    expect(cloudOperationKey(azure("b", 0, "Low", "omitted", { type: "compute-lifecycle" }))).toBeNull();
  });
});

describe("Azure Activity operations get a reserve seat over the budget (#3732)", () => {
  it("one Run Command row among 2,000 High rows of one other operation gets a seat", () => {
    const max = 100;
    const events = [
      ...nsgFlood(2000),
      azure("runcmd", 45_000, "Medium", RUN_COMMAND, {
        resource: `${SUB}/Microsoft.Compute/virtualMachines/vm-lab-01`,
      }),
    ];
    const sel = selectSynthesisEventsAnnotated(events, max);
    expect(sel.events).toHaveLength(max);
    expect(sel.classOf.get("runcmd")).toBe("operation");
  });

  it("a flood of one routine operation takes at most one reserve seat", () => {
    const max = 100;
    const sel = selectSynthesisEventsAnnotated(nsgFlood(2000), max);
    expect(sel.events).toHaveLength(max);
    expect(sel.counts.operation ?? 0).toBeLessThanOrEqual(1);
  });

  it("several rare operations each get one seat, inside the 12% share", () => {
    const max = 100;
    const rare = [
      RUN_COMMAND,
      "Microsoft.Compute/virtualMachines/extensions/write",
      "Microsoft.KeyVault/vaults/secrets/read",
      "Microsoft.Authorization/roleAssignments/write",
    ];
    const events = [
      ...nsgFlood(2000),
      ...rare.map((op, i) => azure(`rare${i}`, 50_000 + i * 60, "Medium", op)),
    ];
    const sel = selectSynthesisEventsAnnotated(events, max);
    expect(sel.events).toHaveLength(max);
    for (let i = 0; i < rare.length; i++) expect(sel.classOf.get(`rare${i}`)).toBe("operation");
    expect(sel.counts.operation).toBe(rare.length);
  });
});

describe("createTimelineSelection — Azure Activity end to end (#3732)", () => {
  afterEach(() => vi.unstubAllEnvs());

  it("two exports of one operation take one seat", () => {
    vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", "100");
    const vm = `${SUB}/Microsoft.Compute/virtualMachines/vm-lab-01`;
    const copy = (id: string, op: string, hash: string): ForensicEvent =>
      azure(id, 45_000, "Medium", op, {
        resource: vm,
        caller: "operator@example.test",
        ip: "203.0.113.9",
        hash,
      });
    const events = [
      ...nsgFlood(400),
      copy("runcmd-a", RUN_COMMAND, "hash-export-a"),
      copy("runcmd-b", RUN_COMMAND.toUpperCase(), "hash-export-b"),
    ];
    const t = createTimelineSelection({ ...emptyState("c3732"), forensicTimeline: events }, events);
    expect(t.promptEvents.length).toBe(100);
    const seated = t.promptEvents.filter((e) => e.id.startsWith("runcmd"));
    expect(seated).toHaveLength(1);
    expect(t.selection.classOf.get(seated[0].id)).toBe("operation");
  });

  it("an Info Azure row takes no seat (only forensic-timeline rows above Info are candidates)", () => {
    vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", "100");
    const events = [
      ...nsgFlood(400),
      azure("info-op", 45_000, "Info", "Microsoft.Resources/deployments/read"),
    ];
    const t = createTimelineSelection({ ...emptyState("c3732"), forensicTimeline: events }, events);
    expect(t.promptEvents.some((e) => e.id === "info-op")).toBe(false);
  });
});
