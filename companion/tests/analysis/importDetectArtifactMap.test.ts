import { describe, it, expect } from "vitest";
import { detectImportKind, detectImportKindEx } from "../../src/analysis/importDetect.js";

// #3695 — an object of arrays is a Velociraptor artifact map only on real Velociraptor evidence: keys
// that look like artifact names, or rows that carry Velociraptor fields. Azure CLI snapshots keyed by
// resource ID or VM name are not. Synthetic ids only (zeroed GUIDs, example names).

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

const vmExtension = (vm: string, ext: string, type: string): Record<string, unknown> => ({
  autoUpgradeMinorVersion: true,
  enableAutomaticUpgrade: null,
  id: `${SUB}/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/${vm}/extensions/${ext}`,
  location: "westeurope",
  name: ext,
  provisioningState: "Succeeded",
  publisher: "Microsoft.Compute",
  resourceGroup: "rg-example",
  type: "Microsoft.Compute/virtualMachines/extensions",
  typeHandlerVersion: "1.10",
  typePropertiesType: type,
});

const diagnosticSettings = j({
  [nsgId("nsg-web")]: [diagnosticSetting(nsgId("nsg-web"))],
  [nsgId("nsg-db")]: [diagnosticSetting(nsgId("nsg-db")), diagnosticSetting(nsgId("nsg-db"))],
});
const vmExtensions = j({
  dc01: [vmExtension("dc01", "bootstrap", "CustomScriptExtension")],
  web01: [vmExtension("web01", "AzureMonitorWindowsAgent", "AzureMonitorWindowsAgent")],
});

describe("Velociraptor artifact-map detection needs Velociraptor evidence (#3695)", () => {
  it("an object keyed by Azure resource IDs is not Velociraptor", () => {
    expect(detectImportKind("diagnostic-settings.json", diagnosticSettings)).not.toBe("velociraptor");
    expect(detectImportKindEx("0010_diagnostic-settings.json", diagnosticSettings)).toEqual({
      kind: "unknown", // an Azure configuration snapshot is skipped, never imported (#3731)
      confident: false,
    });
  });

  it("an object keyed by host names is not Velociraptor", () => {
    expect(detectImportKind("vm-extensions.json", vmExtensions)).not.toBe("velociraptor");
    expect(detectImportKindEx("0023_vm-extensions.json", vmExtensions)).toEqual({
      kind: "unknown", // an Azure configuration snapshot is skipped, never imported (#3731)
      confident: false,
    });
  });

  it("dotted, mixed-case host names over Azure resource rows are not Velociraptor", () => {
    const text = j({
      "DC01.Corp.Example": [vmExtension("DC01", "bootstrap", "CustomScriptExtension")],
      "Web01.Corp.Example": [vmExtension("Web01", "agent", "AzureMonitorWindowsAgent")],
    });
    expect(detectImportKind("vm-extensions.json", text)).not.toBe("velociraptor");
  });

  it("lowercase dotted host names and all-caps FQDNs are not artifact names", () => {
    expect(detectImportKind("hosts.json", j({ "mail.example": [{ port: 25 }] }))).not.toBe("velociraptor");
    expect(detectImportKind("hosts.json", j({ "WEB01.CORP.EXAMPLE": [{ port: 443 }] }))).not.toBe(
      "velociraptor",
    );
  });

  it("artifact-name keys still make an artifact map", () => {
    expect(detectImportKind("vr.json", j({ "Windows.System.Pslist": [{ Name: "x.exe" }] }))).toBe(
      "velociraptor",
    );
    expect(detectImportKind("vr.json", j({ "Custom.Thing": [{ foo: "bar" }] }))).toBe("velociraptor");
    expect(
      detectImportKind("vr.json", j({ "Generic.Client.Info/BasicInformation": [{ Hostname: "h" }] })),
    ).toBe("velociraptor");
    expect(
      detectImportKind(
        "vr.json",
        j({ "Windows.System.Pslist": [{ Name: "a" }], "Windows.Network.Netstat": [{ Pid: 1 }] }),
      ),
    ).toBe("velociraptor");
  });

  it("an unconventional key still makes an artifact map when its rows carry Velociraptor fields", () => {
    const text = j({
      Inventory: [{ _Source: "Custom.Inventory", Name: "x" }],
      "Windows.System.Pslist": [],
    });
    expect(detectImportKind("export.json", text)).toBe("velociraptor");
    expect(detectImportKind("export.json", j({ host1: [{ CallChain: "a -> b", Pid: 4, Ppid: 1 }] }))).toBe(
      "velociraptor",
    );
  });

  it("one non-artifact key among artifact keys, with no Velociraptor rows, is not an artifact map", () => {
    expect(
      detectImportKind("mixed.json", j({ "Windows.System.Pslist": [{ Name: "a" }], dc01: [{ Name: "b" }] })),
    ).not.toBe("velociraptor");
  });
});

describe("artifact-map routing does not depend on bucket order (#3695 review)", () => {
  it("a stamped bucket after an unstamped one routes the same as the reverse order", () => {
    const unstamped: [string, unknown[]] = ["Inventory", [{ Name: "a" }]];
    const stamped: [string, unknown[]] = ["Extra", [{ _Source: "Custom.Extra", Name: "b" }]];
    const forward = JSON.stringify(Object.fromEntries([unstamped, stamped]));
    const reverse = JSON.stringify(Object.fromEntries([stamped, unstamped]));
    expect(detectImportKind("export.json", forward)).toBe("velociraptor");
    expect(detectImportKind("export.json", reverse)).toBe("velociraptor");
  });

  it("an Azure resource bucket anywhere keeps the map out, whatever the order", () => {
    const azure: [string, unknown[]] = [
      "Web01.Corp.Example",
      [vmExtension("Web01", "agent", "AzureMonitorWindowsAgent")],
    ];
    const plain: [string, unknown[]] = ["Windows.System.Pslist", [{ Name: "a" }]];
    for (const order of [
      [azure, plain],
      [plain, azure],
    ]) {
      expect(detectImportKind("export.json", JSON.stringify(Object.fromEntries(order)))).not.toBe(
        "velociraptor",
      );
    }
  });
});
