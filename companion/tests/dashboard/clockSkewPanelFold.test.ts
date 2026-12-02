import { readFile } from "node:fs/promises";
import { runInNewContext } from "node:vm";
import { describe, expect, it } from "vitest";
import { pollFor } from "../helpers/poll.js";

// #3274: since #3247 clock skew is keyed by the full host. A bare-name entry saved before the case
// learned the machine's FQDN is folded into that FQDN's row, and the row shows the offset alignment
// actually applies (the server's `effective`), not a per-row guess that ignored the bare fallback.

const SCRIPT = new URL("../../../public/js/dashboard-diagnostics.js", import.meta.url);
const TIME = new URL("../../../public/js/dashboard-time.js", import.meta.url);

function result(hostKey: string, offsetMs: number, extra: Record<string, unknown> = {}) {
  return {
    host: hostKey,
    hostKey,
    offsetMs,
    anchorCount: 5,
    dispersionMs: 0,
    confidence: "high",
    qualified: true,
    alignable: true,
    skewed: false,
    sources: [],
    ...extra,
  };
}

async function render(body: Record<string, unknown>): Promise<string> {
  const panel = { innerHTML: "" };
  const els: Record<string, unknown> = { clockSkewPanel: panel };
  const window: Record<string, unknown> = {};
  const ctx: Record<string, unknown> = {
    window,
    esc: (s: unknown) =>
      String(s ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;"),
    document: { getElementById: (id: string) => els[id] ?? null },
    fetch: async () => ({ ok: true, json: async () => ({ results: [], overrides: {}, ...body }) }),
    console,
  };
  runInNewContext(await readFile(TIME, "utf8"), ctx);
  runInNewContext(await readFile(SCRIPT, "utf8"), ctx);
  (window.loadClockSkew as (id: string) => void)("c1");
  return pollFor(
    () => "clock skew render",
    async () => panel.innerHTML || undefined,
  );
}

describe("clock-skew panel folds bare-name entries into their machine (#3274)", () => {
  it("shows no row for the folded bare name and the FQDN row carries the bare measurement", async () => {
    const html = await render({
      results: [result("ws01", 120_000)],
      foldedInto: { ws01: "ws01.corp.example" },
      effective: { "ws01.corp.example": 120_000 },
      appliedFrom: { "ws01.corp.example": "ws01" },
    });
    expect(html).not.toContain('data-host="ws01"');
    expect(html).toContain('data-host="ws01.corp.example"');
    expect(html).toContain("saved under ws01");
    // 120s is past the 60s alert threshold: the row is flagged from the server's effective offset.
    expect(html).toContain("⚠ ws01.corp.example");
    expect(html).toContain("1 host would shift");
  });

  it("an inherited bare-name override is shown, edited and cleared on the FQDN row", async () => {
    const html = await render({
      results: [result("ws01.corp.example", 0, { alignable: false })],
      overrides: { ws01: 45_000 },
      foldedInto: { ws01: "ws01.corp.example" },
      effective: { "ws01.corp.example": 45_000 },
      appliedFrom: { "ws01.corp.example": "ws01" },
    });
    // One row: the FQDN's name, its input writes to the stored bare key so emptying it clears it.
    expect(html.match(/class="clock-skew-override"/g)).toHaveLength(1);
    expect(html).toContain("ws01.corp.example");
    expect(html).toContain('data-host="ws01"');
    expect(html).toContain('value="45"');
    expect(html).toContain("manual offset saved under ws01");
    expect(html).toContain("1 host would shift");
  });

  it("a bare override the FQDN's own measurement outranks is not credited", async () => {
    const html = await render({
      results: [result("ws01.corp.example", 20_000)],
      overrides: { ws01: 45_000 },
      foldedInto: { ws01: "ws01.corp.example" },
      effective: { "ws01.corp.example": 20_000 },
      appliedFrom: { "ws01.corp.example": "ws01.corp.example" },
    });
    expect(html).not.toContain("saved under ws01");
    expect(html).toContain('data-host="ws01.corp.example"');
    expect(html).toContain("20s");
  });

  it("a weak FQDN measurement does not say 'not aligned' while the bare one is applied", async () => {
    const html = await render({
      results: [
        result("ws01", 30_000),
        result("ws01.corp.example", 5_000, { qualified: false, alignable: false, anchorCount: 1 }),
      ],
      foldedInto: { ws01: "ws01.corp.example" },
      effective: { "ws01.corp.example": 30_000 },
      appliedFrom: { "ws01.corp.example": "ws01" },
    });
    expect(html).not.toContain("not aligned");
    expect(html).toContain("30s");
    expect(html).toContain("saved under ws01");
    expect(html).toContain("1 host would shift");
  });

  it("without the server view (an older server) keeps the per-row rule", async () => {
    const html = await render({ results: [result("ws01", 30_000)] });
    expect(html).toContain('data-host="ws01"');
    expect(html).toContain("1 host would shift");
  });
});
