// #3905: the Hunting Profile shows a hunt that ended before any collect (cancelled here, or deleted in
// Velociraptor) as "cancelled", not "pending", and offers no Collect button the server would refuse.
import { describe, expect, it } from "vitest";
import { drainAll, fakePage } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

const ESC = [
  "dashboard-escape.js",
  "dashboard-time.js",
  "dashboard-text.js",
  "dashboard-glyphs.js",
  "dashboard-values.js",
  "dashboard-fragments.js",
  "dashboard-filters.js",
  "dashboard-ioc.js",
];

async function render(profile: unknown): Promise<string> {
  const p = fakePage();
  const api = loadDashboardModule<Record<string, (id: string) => void>>(
    "dashboard-hunt-profile.js",
    ESC,
    p.globals,
  );
  api.loadHuntProfile("CASE-A");
  const req = p.requests.find((r) => r.url.includes("/hunt-outcomes"));
  if (!req) throw new Error(`no hunt-outcomes request: ${p.urls().join(", ")}`);
  req.answer(profile);
  await drainAll();
  return p.el("huntProfile").innerHTML;
}

const hunt = (over: Record<string, unknown>) => ({
  id: "H.1",
  huntId: "H.1",
  source: "bundle",
  title: "Triage bundle",
  status: "cancelled",
  mitreTechniques: [],
  ...over,
});
const profile = (h: unknown) => ({ total: 1, hit: 0, missed: 0, pending: 0, cancelled: 1, hunts: [h] });

describe("hunting profile: a cancelled hunt (#3905)", () => {
  it("is labelled cancelled, counted apart, and has no Collect button", async () => {
    const html = await render(profile(hunt({ endedReason: "cancelled" })));
    expect(html).toContain(">cancelled</span>");
    expect(html).toContain("<b>1</b> cancelled");
    expect(html).toContain("you cancelled it before collection");
    expect(html).not.toContain(">pending</span>");
    expect(html).not.toContain("not collected yet");
    expect(html).not.toContain('class="hp-collect"');
  });

  it("says when the hunt was deleted in Velociraptor", async () => {
    const html = await render(profile(hunt({ endedReason: "deleted" })));
    expect(html).toContain("deleted in Velociraptor before collection");
  });
});
