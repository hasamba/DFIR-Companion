import { beforeEach, describe, expect, it } from "vitest";
import type { VeloCollectApi } from "./dashboardApi.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// public/js/dashboard-velo-os.js — one bundle = one OS (#3336). The card names the bundle's OS; a
// guessed OS says so; a bundle with no OS says "OS not set". The run form drops its free OS select for
// a bundle with an OS, and the editor unticks the other OS's artifacts when the OS changes.

interface VeloOsApi {
  veloArtifactOs(name: string): string;
  veloArtifactFitsOs(name: string, os: string): boolean;
  veloBundleOsLabel(b: { os?: string; osConfirmed?: boolean }): string;
  veloBundleOsBlockedReason(b: { os?: string }): string;
  veloHuntOsText(b: { os?: string }): string;
  veloSplitForOs(selected: string[], os: string): { keep: string[]; removed: string[] };
  veloOsRemovedText(removed: string[], oldOs: string): string;
}

const os = loadDashboardModule<VeloOsApi>("dashboard-velo-os.js", [], {});

describe("dashboard-velo-os.js", () => {
  it("reads the OS from the artifact name like the server does", () => {
    expect(os.veloArtifactOs("DetectRaptor.Windows.Detection.Amcache")).toBe("windows");
    expect(os.veloArtifactOs("MacOS.Network.Netstat")).toBe("macos");
    expect(os.veloArtifactOs("Generic.System.Pstree")).toBe("");
    expect(os.veloArtifactFitsOs("Generic.System.Pstree", "linux")).toBe(true);
    expect(os.veloArtifactFitsOs("Windows.X", "linux")).toBe(false);
  });

  it("labels a confirmed, a guessed and an unset OS", () => {
    expect(os.veloBundleOsLabel({ os: "windows", osConfirmed: true })).toBe("Windows");
    expect(os.veloBundleOsLabel({ os: "linux", osConfirmed: false })).toBe(
      "Linux (guessed — confirm in Settings)",
    );
    expect(os.veloBundleOsLabel({})).toBe("OS not set");
  });

  it("an OS-bound action is blocked only for a bundle with no OS", () => {
    expect(os.veloBundleOsBlockedReason({})).toBe("Set this bundle's OS in Settings → Velociraptor");
    expect(os.veloBundleOsBlockedReason({ os: "macos" })).toBe("");
  });

  it("changing the OS unticks the other OS's artifacts and counts them", () => {
    const split = os.veloSplitForOs(["Windows.A", "Linux.B", "Generic.C"], "linux");
    expect([...split.keep]).toEqual(["Linux.B", "Generic.C"]);
    expect([...split.removed]).toEqual(["Windows.A"]);
    expect(os.veloOsRemovedText(split.removed, "windows")).toBe("1 artifact(s) for Windows were removed");
    expect(os.veloOsRemovedText([], "windows")).toBe("");
  });
});

describe("the run list shows the bundle OS (#3336)", () => {
  const runList = { innerHTML: "", querySelectorAll: () => [] as unknown[] };
  const document = {
    getElementById: (id: string) => (id === "veloRunList" ? runList : null),
    querySelectorAll: () => [] as unknown[],
  };
  const collect = loadDashboardModule<VeloCollectApi & { veloRunOsControl(b: unknown): string }>(
    "dashboard-velo-collect.js",
    ["dashboard-escape.js", "dashboard-velo-case.js", "dashboard-velo-os.js"],
    { document, activeCaseId: "c1", veloEnabled: true },
  );
  beforeEach(() => {
    runList.innerHTML = "";
  });

  it("names each bundle's OS on its card", () => {
    collect.renderVeloRunList([
      { id: "a", name: "A", artifacts: ["Windows.X"], os: "windows", osConfirmed: true },
      { id: "b", name: "B", artifacts: ["Linux.X"], os: "linux", osConfirmed: false },
      { id: "c", name: "C", artifacts: ["Windows.X", "Linux.X"] },
    ] as never);
    expect(runList.innerHTML).toContain(">Windows</span>");
    expect(runList.innerHTML).toContain("Linux (guessed — confirm in Settings)");
    expect(runList.innerHTML).toContain("OS not set");
  });

  it("the run form shows a fixed label for an OS-set bundle and keeps the select otherwise", () => {
    const fixed = collect.veloRunOsControl({ os: "windows" });
    expect(fixed).toContain("Hunts Windows endpoints");
    expect(fixed).not.toContain('velo-os"');
    const free = collect.veloRunOsControl({});
    expect(free).toContain('class="velo-os"');
    expect(free).toContain("any OS");
  });
});
