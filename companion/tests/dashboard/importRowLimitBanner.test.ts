import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// Rows the import row limit cut are in neither timeline, so the "last import" line has to say so.

async function renderBanner(meta: Record<string, unknown>): Promise<string> {
  const banner = { innerHTML: "", style: { display: "" } };
  const mod = loadDashboardModule<{ loadImportMeta(caseId: string): void }>(
    "dashboard-import-changes.js",
    ["dashboard-escape.js", "dashboard-values.js"],
    {
      document: { getElementById: (id: string) => (id === "importMeta" ? banner : null) },
      DfirState: { lastFt: () => null, lastState: () => null },
      relTime: () => "just now",
      fetch: async () => ({ ok: true, json: async () => meta }),
    },
  );
  mod.loadImportMeta("c1");
  await new Promise((r) => setTimeout(r, 0));
  await new Promise((r) => setTimeout(r, 0));
  return banner.innerHTML;
}

const BASE = {
  lastImportedAt: "2026-11-09T10:00:00Z",
  lastImportKind: "siem",
  lastImportFile: "0001_events<b>.json",
  addedCount: 2000,
  removedCount: 0,
  lastDiff: { added: [], removed: [] },
  linesIn: 81187,
  path: "deterministic",
};

describe("import banner: rows cut by the row limit", () => {
  it("says how many were cut, that neither timeline has them, and what to do", async () => {
    const html = await renderBanner({ ...BASE, cutAtLimit: 79157 });
    expect(html).toContain("79,157 rows were cut by the import row limit");
    expect(html).toContain("in neither timeline");
    expect(html).toContain("DFIR_MAX_EVENTS");
    expect(html).toContain("0001_events&lt;b&gt;.json");
  });

  it("says nothing when nothing was cut, or for an older record", async () => {
    expect(await renderBanner({ ...BASE, cutAtLimit: 0 })).not.toContain("row limit");
    expect(await renderBanner(BASE)).not.toContain("row limit");
  });
});
