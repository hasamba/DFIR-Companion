import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// public/js/dashboard-velo-collector.js — a bundle card's "Create collector" (#3336).

interface VeloCollectorApi {
  veloCollectorStatusText(b: Record<string, unknown> | null): string;
  veloCollectorNotesText(o: Record<string, unknown>): string[];
  veloCollectorFormHtml(o: Record<string, unknown>): string;
  veloCollectorBuildHtml(buildId: string, hasPassword: boolean, encryption: string): string;
  veloCollectorHistoryFor(builds: unknown, bundleId: string): Array<{ buildId: string }>;
  veloCollectorCopiedText(ok: boolean): string;
  veloShowCollectorBuild(box: unknown, b: Record<string, unknown>, url: string): void;
}

const col = loadDashboardModule<VeloCollectorApi>(
  "dashboard-velo-collector.js",
  ["dashboard-escape.js", "dashboard-values.js", "dashboard-velo-case.js", "dashboard-velo-os.js"],
  { document: { querySelector: () => null } },
);

describe("dashboard-velo-collector.js", () => {
  it("says each build state in the analyst's words", () => {
    expect(col.veloCollectorStatusText({ state: "building" })).toBe("Building on the Velociraptor server…");
    expect(
      col.veloCollectorStatusText({ state: "ready", fileName: "C.exe", size: 2 * 1048576, sha256: "ab" }),
    ).toBe("Ready: C.exe (2.0 MB) · SHA-256 ab");
    expect(col.veloCollectorStatusText({ state: "failed", error: "Case closed" })).toBe(
      "Failed: Case closed",
    );
    expect(col.veloCollectorStatusText({ state: "cancelled" })).toBe("Cancelled");
  });

  it("warns that hunt filters do not apply offline, and counts other-OS artifacts", () => {
    const notes = col.veloCollectorNotesText({ filtersNotApplied: ["Windows.A"], osExcludedCount: 2 });
    expect(notes[0]).toMatch(/Hunt filters are not applied by an offline collector .*Windows\.A/);
    expect(notes[1]).toBe("2 artifact(s) for another OS are left out of this collector.");
    expect(col.veloCollectorNotesText({ filtersNotApplied: [], osExcludedCount: 0 })).toEqual([]);
  });

  it("a bundle with no OS is blocked with the reason, no Build button", () => {
    const html = col.veloCollectorFormHtml({
      blocked: "Set this bundle's OS in Settings → Velociraptor",
      arches: [],
    });
    expect(html).toContain("Set this bundle");
    expect(html).not.toContain("velo-col-go");
  });

  it("offers the server's CPU types (first = default), and a typed-twice password in analyst mode", () => {
    const html = col.veloCollectorFormHtml({
      os: "windows",
      osLabel: "Windows",
      encryption: "analyst",
      arches: [
        { arch: "amd64", label: "64-bit (x64)" },
        { arch: "arm64", label: "ARM64" },
      ],
      filtersNotApplied: [],
      osExcludedCount: 0,
    });
    expect(html).toContain(`<option value="amd64" selected>Windows 64-bit (x64)</option>`);
    expect(html).toContain("Windows ARM64");
    expect(html).toContain("velo-col-pw2");
    expect(html).toContain("velo-col-go");
    const auto = col.veloCollectorFormHtml({
      osLabel: "Linux",
      encryption: "auto",
      arches: [{ arch: "amd64", label: "64-bit" }],
    });
    expect(auto).not.toContain("velo-col-pw");
  });

  it("the auto password slot is shown once, never put in the markup itself", () => {
    const html = col.veloCollectorBuildHtml("b1", true, "auto");
    expect(html).toContain("Password (shown once)");
    expect(html).toContain("Kept in this case for import");
    expect(html).not.toMatch(/value="[^"]+"/);
    expect(col.veloCollectorBuildHtml("b1", false, "none")).not.toContain("Kept in this case");
  });

  it("Copy says the password can stay in clipboard history and how to clear it (#3359)", () => {
    expect(col.veloCollectorBuildHtml("b1", true, "auto")).toContain(`class="velo-col-copied"`);
    expect(col.veloCollectorBuildHtml("b1", false, "auto")).not.toContain("velo-col-copied");
    const ok = col.veloCollectorCopiedText(true);
    expect(ok).toMatch(/^Copied\./);
    expect(ok).toMatch(/clipboard history \(Win\+V\)/);
    expect(ok).toMatch(/cloud sync/);
    expect(ok).toMatch(/Clear all/);
    expect(col.veloCollectorCopiedText(false)).toMatch(/Could not copy/);
  });

  // After a reload the form lists this bundle's earlier builds, so a ready build keeps its Download
  // and a running one its Cancel.
  it("lists only this bundle's recent builds, newest first, at most three", () => {
    const all = [
      { buildId: "1", bundleId: "bp" },
      { buildId: "2", bundleId: "other" },
      { buildId: "3", bundleId: "bp" },
      { buildId: "4", bundleId: "bp" },
      { buildId: "5", bundleId: "bp" },
    ];
    expect(col.veloCollectorHistoryFor(all, "bp").map((b) => b.buildId)).toEqual(["1", "3", "4"]);
    expect(col.veloCollectorHistoryFor(null, "bp")).toEqual([]);
  });

  it("a listed ready build gets its Download, a running one its Cancel", () => {
    const el = (): FakeEl => ({ textContent: "", href: "", style: { display: "none" } });
    const parts: Record<string, FakeEl> = {
      ".velo-col-status": el(),
      ".velo-col-cancel": el(),
      ".velo-col-dl": el(),
    };
    const box = { querySelector: (s: string) => parts[s] };
    col.veloShowCollectorBuild(box, { state: "ready", fileName: "C.exe", sha256: "ab" }, "/u");
    expect(parts[".velo-col-dl"]).toMatchObject({ href: "/u/download", textContent: "Download C.exe" });
    expect(parts[".velo-col-dl"].style.display).toBe("");
    expect(parts[".velo-col-cancel"].style.display).toBe("none");
    col.veloShowCollectorBuild(box, { state: "building" }, "/u");
    expect(parts[".velo-col-cancel"].style.display).toBe("");
  });

  // #3357: once the server has the program, the companion checks it; Cancel can no longer stop it.
  it("a build being checked says so and hides Cancel", () => {
    expect(col.veloCollectorStatusText({ state: "building", finalizing: true })).toBe(
      "Checking the collector…",
    );
    const el = (): FakeEl => ({ textContent: "", href: "", style: { display: "" } });
    const parts: Record<string, FakeEl> = {
      ".velo-col-status": el(),
      ".velo-col-cancel": el(),
      ".velo-col-dl": el(),
    };
    const box = { querySelector: (s: string) => parts[s] };
    col.veloShowCollectorBuild(box, { state: "building", finalizing: true }, "/u");
    expect(parts[".velo-col-status"].textContent).toBe("Checking the collector…");
    expect(parts[".velo-col-cancel"].style.display).toBe("none");
  });
});

interface FakeEl {
  textContent: string;
  href: string;
  style: { display: string };
}
