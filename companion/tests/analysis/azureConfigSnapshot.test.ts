import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  azureConfigSnapshotLabel,
  azureConfigSnapshotSkipReason,
} from "../../src/analysis/azureConfigSnapshot.js";
import { detectImportKind } from "../../src/analysis/importDetect.js";
import { unknownImportResponse } from "../../src/analysis/importKindHints.js";

// #3731 — Azure configuration snapshots are skipped with a clear message, never imported. Synthetic
// ids only (zeroed GUIDs, example names); the Activity Log fixture is the repo's synthetic cloudCompat one.

const j = (o: unknown): string => JSON.stringify(o, null, 2);
const SUB = "/subscriptions/00000000-0000-0000-0000-000000000000";
const nsgId = (name: string): string =>
  `${SUB}/resourceGroups/rg-example/providers/Microsoft.Network/networkSecurityGroups/${name}`;

const diagnosticSetting = (resource: string): Record<string, unknown> => ({
  eventHubAuthorizationRuleId: null,
  eventHubName: null,
  id: `${resource}/providers/microsoft.insights/diagnosticSettings/to-workspace`,
  logs: [{ category: "NetworkSecurityGroupEvent", enabled: true }],
  metrics: [],
  name: "to-workspace",
  resourceGroup: "rg-example",
  type: "Microsoft.Insights/diagnosticSettings",
});

const vmExtension = (vm: string, ext: string): Record<string, unknown> => ({
  autoUpgradeMinorVersion: true,
  id: `${SUB}/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/${vm}/extensions/${ext}`,
  location: "westeurope",
  name: ext,
  provisioningState: "Succeeded",
  publisher: "Microsoft.Compute",
  resourceGroup: "rg-example",
  type: "Microsoft.Compute/virtualMachines/extensions",
  typeHandlerVersion: "1.10",
});

// ARM REST shape: settings under `properties`.
const restNsg = (name: string): Record<string, unknown> => ({
  id: nsgId(name),
  name,
  type: "Microsoft.Network/networkSecurityGroups",
  location: "westeurope",
  properties: { securityRules: [], provisioningState: "Succeeded" },
});

const DIAG_SKIP = "Skipped: Azure configuration snapshot (diagnostic settings), not an activity log.";
const VMEXT_SKIP = "Skipped: Azure configuration snapshot (VM extensions), not an activity log.";

const activityLog = readFileSync(
  join(__dirname, "../fixtures/cloudCompat/mes-4.1.0/ActivityLog.json"),
  "utf8",
);

describe("Azure configuration snapshots are recognised (#3731)", () => {
  it("a diagnostic-settings list is skipped with the message, in every wrapper az and ARM use", () => {
    const rows = [diagnosticSetting(nsgId("nsg-web")), diagnosticSetting(nsgId("nsg-db"))];
    expect(azureConfigSnapshotSkipReason(j(rows))).toBe(DIAG_SKIP);
    expect(azureConfigSnapshotSkipReason(j({ value: rows }))).toBe(DIAG_SKIP);
    expect(azureConfigSnapshotSkipReason(j({ value: rows, nextLink: null }))).toBe(DIAG_SKIP);
    // The #3695 shape: an az CLI map keyed by resource ID, an empty bucket included.
    const keyed = { [nsgId("nsg-web")]: [rows[0]], [nsgId("nsg-db")]: [rows[1]], [nsgId("nsg-x")]: [] };
    expect(azureConfigSnapshotSkipReason(j(keyed))).toBe(DIAG_SKIP);
  });

  it("a VM-extensions list keyed by VM name is skipped with the message", () => {
    const text = j({ dc01: [vmExtension("dc01", "bootstrap")], web01: [vmExtension("web01", "agent")] });
    expect(azureConfigSnapshotSkipReason(text)).toBe(VMEXT_SKIP);
  });

  it("an ARM REST list with properties, and a single resource, are snapshots too", () => {
    expect(azureConfigSnapshotLabel(j({ value: [restNsg("nsg-a"), restNsg("nsg-b")] }))).toBe(
      "network security groups",
    );
    expect(azureConfigSnapshotLabel(j(restNsg("nsg-a")))).toBe("network security groups");
  });

  it("an unknown resource type is named from its last segment; mixed types use the most frequent", () => {
    const vault = (n: string): Record<string, unknown> => ({
      id: `${SUB}/resourceGroups/rg-example/providers/Microsoft.Web/serverFarms/${n}`,
      name: n,
      type: "Microsoft.Web/serverFarms",
    });
    expect(azureConfigSnapshotLabel(j([vault("p1")]))).toBe("server farms");
    expect(azureConfigSnapshotLabel(j([vault("p1"), restNsg("a"), restNsg("b")]))).toBe(
      "network security groups",
    );
  });

  it("an Activity Log export is not a snapshot and keeps its importer", () => {
    expect(azureConfigSnapshotLabel(activityLog)).toBeNull();
    const before = detectImportKind("ActivityLog.json", activityLog);
    expect(before).not.toBe("unknown");
    expect(before).not.toBe("siem");
  });

  it("a resource-log record (time + operationName) is not a snapshot", () => {
    const rec = {
      time: "2026-11-01T12:00:00Z",
      resourceId: nsgId("nsg-web").toUpperCase(),
      id: nsgId("nsg-web"),
      name: "nsg-web",
      type: "Microsoft.Network/networkSecurityGroups",
      operationName: "NetworkSecurityGroupEvents",
      category: "NetworkSecurityGroupEvent",
    };
    expect(azureConfigSnapshotLabel(j({ records: [rec] }))).toBeNull();
    expect(azureConfigSnapshotLabel(j([rec]))).toBeNull();
  });

  it("one row that is not a resource — anywhere in the file — means not a snapshot", () => {
    const rows: unknown[] = Array.from({ length: 250 }, (_, i) => restNsg(`nsg-${i}`));
    rows.push({ ...restNsg("late"), eventTimestamp: "2026-11-01T12:00:00Z" });
    expect(azureConfigSnapshotLabel(j(rows))).toBeNull();
    expect(azureConfigSnapshotLabel(j([restNsg("a"), { note: "x" }]))).toBeNull();
    // id's last segment must be the name
    expect(azureConfigSnapshotLabel(j([{ ...restNsg("a"), name: "other" }]))).toBeNull();
    expect(azureConfigSnapshotLabel(j([]))).toBeNull();
    expect(azureConfigSnapshotLabel(j({ a: [] }))).toBeNull();
  });

  it("NDJSON or a truncated document is never skipped on a partial read", () => {
    const ndjson = [restNsg("a"), restNsg("b")].map((r) => JSON.stringify(r)).join("\n");
    expect(azureConfigSnapshotLabel(ndjson)).toBeNull();
    const full = j([restNsg("a"), restNsg("b")]);
    expect(azureConfigSnapshotLabel(full.slice(0, full.length - 20))).toBeNull();
  });
});

describe("routing: a snapshot is not imported (#3731)", () => {
  it("detection returns unknown instead of the guessed SIEM import", () => {
    const text = j({ dc01: [vmExtension("dc01", "bootstrap")] });
    expect(detectImportKind("vm-extensions.json", text)).toBe("unknown");
    expect(detectImportKind("diagnostic-settings.json", j([diagnosticSetting(nsgId("n"))]))).toBe("unknown");
  });

  it("the upload refusal names the skip, shown verbatim on the dashboard", () => {
    const text = j([diagnosticSetting(nsgId("n"))]);
    expect(unknownImportResponse("diagnostic-settings.json", text, "generic")).toEqual({
      error: DIAG_SKIP,
      refused: true,
    });
  });
});

describe("the whole-document check has no head limit (#3731)", () => {
  it("a resource whose id comes after a large properties block is still a snapshot", () => {
    const big = {
      properties: { note: "x".repeat(10_000) },
      id: `${SUB}/resourceGroups/rg-example/providers/Microsoft.Network/networkSecurityGroups/nsg-a`,
      name: "nsg-a",
      type: "Microsoft.Network/networkSecurityGroups",
    };
    expect(detectImportKind("nsgs.json", JSON.stringify([big]))).toBe("unknown");
  });

  it("JSON Lines of resources is judged by no partial record: it is not skipped", () => {
    const ndjson = [restNsg("a"), restNsg("b")].map((r) => JSON.stringify(r)).join("\n");
    expect(detectImportKind("nsgs.jsonl", ndjson)).not.toBe("unknown");
  });
});
