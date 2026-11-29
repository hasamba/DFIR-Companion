import { readFile } from "node:fs/promises";
import { runInNewContext } from "node:vm";
import { describe, expect, it } from "vitest";
import { pollFor } from "../helpers/poll.js";
// @ts-expect-error -- plain JS module with no .d.ts (same as tests/reports/diagnosticsPanel.test.ts).
import * as panel from "../../../public/js/diagnostics-panel.js";

// #3115: the Diagnostics AI card says whether case data can leave this machine across every AI role,
// in its own "Case data" row. The Provider row's badge describes the screenshot model only.

const SCRIPT = new URL("../../../public/js/dashboard-diagnostics.js", import.meta.url);

function report(ai: Record<string, unknown>) {
  return {
    generatedAt: "2026-01-01T00:00:00.000Z",
    uptimeMs: 1000,
    disk: { freeBytes: 1, totalBytes: 2, usedPct: 50, level: "none" },
    cases: { total: 0, open: 0, closed: 0, totalBytes: 0, largest: [] },
    queue: {
      bufferedCaptures: 0,
      casesBuffering: 0,
      oldestBufferedAgeMs: null,
      synthInFlight: 0,
      pendingAnalysisCases: 0,
    },
    operational: { enabled: false },
    ai: {
      configured: true,
      provider: "ollama",
      model: "llava",
      synthModel: "llava",
      smallTaskModels: { "vql-hunt": "q", "language-hunt": "l", "query-translation": "t" },
      timeoutMs: 1,
      maxTokens: 1,
      contextTokens: 1,
      anonymizeDefault: true,
      watson: null,
      errorCounts: {},
      ...ai,
    },
    importers: {
      attempts: { total: 0, last24h: 0, last7d: 0 },
      recentFailures: [],
      customImporters: 0,
      perImporter: [],
      loadErrors: [],
    },
    backups: { enabled: false, totalCount: 0, totalBytes: 0, retain: 0, maxBytes: 0, overBudgetCases: 0 },
  };
}

async function render(ai: Record<string, unknown>): Promise<string> {
  const body = { textContent: "", innerHTML: "" };
  const els: Record<string, unknown> = { diagBody: body };
  const window: Record<string, unknown> = { DfirDiagnostics: panel };
  const ctx = {
    window,
    // The dashboard's global escape (tests/reports/diagnosticsPanel.test.ts pins the real one).
    esc: (s: unknown) =>
      String(s ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;"),
    document: { getElementById: (id: string) => els[id] ?? null },
    fetch: async () => ({ ok: true, json: async () => ({ report: report(ai), text: "" }) }),
    console,
  };
  runInNewContext(await readFile(SCRIPT, "utf8"), ctx);
  (window.loadDiagnostics as () => void)();
  return pollFor(
    () => `diagnostics render (last text: ${body.textContent})`,
    async () => body.innerHTML || undefined,
  );
}

describe("Diagnostics AI card — Case data row (#3115)", () => {
  it("names the roles that can send case data, while the local screenshot model keeps its own badge", async () => {
    const html = await render({ local: false, visionLocal: true, externalRoles: ["synthesis", "Watson"] });
    expect(html).toMatch(/ollama <span[^>]*>\(local\)<\/span>/);
    expect(html).toContain("Case data");
    expect(html).toContain("can leave this machine — synthesis, Watson");
  });

  it("says case data stays on this machine when every role is local", async () => {
    const html = await render({ local: true, visionLocal: true, externalRoles: [] });
    expect(html).toContain("stays on this machine");
  });

  it("still warns when the screenshot model is not configured but another role is", async () => {
    const html = await render({
      configured: false,
      local: false,
      visionLocal: false,
      externalRoles: ["synthesis"],
    });
    expect(html).toContain("not configured");
    expect(html).toContain("can leave this machine — synthesis");
  });

  it("names MCP investigations and Presidio when no AI model is configured (#3122)", async () => {
    const html = await render({
      configured: false,
      local: false,
      visionLocal: false,
      externalRoles: ["MCP investigations", "Presidio"],
    });
    expect(html).toContain("can leave this machine — MCP investigations, Presidio");
  });

  it("shows no assurance for a server that predates the all-roles check (no externalRoles)", async () => {
    const html = await render({ local: true, visionLocal: true, externalRoles: undefined });
    expect(html).not.toContain("Case data");
  });

  it("escapes the role names and shows no row when no role is configured", async () => {
    expect(await render({ local: false, visionLocal: false, externalRoles: ["<b>x</b>"] })).toContain(
      "&lt;b&gt;x",
    );
    expect(
      await render({ configured: false, local: false, visionLocal: false, externalRoles: [] }),
    ).not.toContain("Case data");
  });
});

describe("Diagnostics AI card — restart pending (#3121)", () => {
  it("never shows the local assurance while a saved AI change waits for a restart", async () => {
    const html = await render({ local: false, restartPending: true, visionLocal: true, externalRoles: [] });
    expect(html).toContain("restart pending");
    expect(html).not.toContain("stays on this machine");
  });

  it("names the roles the running pipeline still sends off-box", async () => {
    const html = await render({
      local: false,
      restartPending: true,
      visionLocal: true,
      externalRoles: ["synthesis", "<i>x</i>"],
    });
    expect(html).toContain("restart pending");
    expect(html).toContain("can leave this machine now — synthesis, &lt;i&gt;x");
  });
});
