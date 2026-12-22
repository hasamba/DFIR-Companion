import { describe, expect, it } from "vitest";
import { drainAll, fakePage } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #4019 — the enrichment window's ● dot. A source whose health check sends no request (NetAPI) must
// not read "reachable": up is the muted "no reachability check" dot, paused stays red with its reason.

type Fn = (...a: unknown[]) => unknown;

async function dotFor(health: { probed: boolean; ok: boolean; detail?: string }) {
  const p = fakePage("CASE-A");
  const dot = { style: { color: "" }, title: "" };
  const api = loadDashboardModule<{ loadEnrichToggle: Fn; openEnrichModal: Fn }>(
    "dashboard-enrichment.js",
    ["dashboard-escape.js"],
    {
      ...p.globals,
      document: { ...(p.globals.document as object), querySelector: () => dot },
      CSS: { escape: (s: string) => s },
    },
  );
  const answer = (path: string, body: unknown) => p.requests.find((r) => r.url.endsWith(path))!.answer(body);
  api.loadEnrichToggle("CASE-A");
  answer("/enrich-control", {
    anyConfigured: true,
    providers: [{ name: "NetAPI", scope: "external", enabled: false, configured: true }],
  });
  await drainAll();
  api.openEnrichModal();
  answer("/enrich-health", { providers: [{ name: "NetAPI", scope: "external", ...health }] });
  await drainAll();
  return { color: dot.style.color, title: dot.title };
}

describe("enrichment window: the reachability dot", () => {
  const reason = "NetAPI daily limit reached: not checked, NetAPI resumes at 2026-12-22 00:00 UTC";

  it("not contacted and up: muted, not 'reachable'", async () => {
    expect(await dotFor({ probed: false, ok: true })).toEqual({
      color: "#5b6472",
      title: "no reachability check for this source",
    });
  });

  it("not contacted and paused: red with the reason, not 'unreachable'", async () => {
    expect(await dotFor({ probed: false, ok: false, detail: reason })).toEqual({
      color: "#ff6b6b",
      title: reason,
    });
  });

  it("probed and up: green 'reachable'", async () => {
    expect(await dotFor({ probed: true, ok: true })).toEqual({ color: "#6bcB77", title: "reachable" });
  });

  it("probed and down: red 'unreachable' with the error", async () => {
    expect(await dotFor({ probed: true, ok: false, detail: "YETI auth HTTP 405" })).toEqual({
      color: "#ff6b6b",
      title: "unreachable — IOCs are skipped until it's back: YETI auth HTTP 405",
    });
  });
});
