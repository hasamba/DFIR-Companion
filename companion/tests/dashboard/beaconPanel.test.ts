// #3391: the Beacon Candidates panel names the owning process, the number of hosts that contact the
// destination and why a row is High or Medium; attacker-chosen process names are escaped, and the
// interval/jitter tooltips describe the median / median-absolute-deviation statistic in use.
import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

interface Api {
  loadBeacons(caseId: string): void;
}

const HOSTILE = '"><img src=x onerror=alert(1)><script>alert(1)</script>';

async function render(beacons: unknown): Promise<string> {
  const el = { innerHTML: "" };
  const api = loadDashboardModule<Api>("dashboard-derived-panels.js", ["dashboard-escape.js"], {
    document: { getElementById: (id: string) => (id === "beacons" ? el : { value: "c1" }) },
    KC_SEV_COLOR: { High: "red", Medium: "orange" },
    fetch: () => Promise.resolve({ ok: true, json: () => Promise.resolve(beacons) }),
  });
  api.loadBeacons("c1");
  await new Promise((r) => setTimeout(r, 0));
  await new Promise((r) => setTimeout(r, 0));
  return el.innerHTML;
}

const row = (p: Record<string, unknown>) => ({
  id: "beacon-1",
  source: "WS04",
  destIp: "198.51.100.7",
  destPort: 8443,
  eventCount: 6,
  intervalSeconds: 60,
  jitterSeconds: 0,
  jitterPct: 0,
  firstSeen: "2026-05-20T00:00:00Z",
  lastSeen: "2026-05-20T00:05:00Z",
  severity: "High",
  severityReason: "public-rare",
  external: true,
  hostCount: 1,
  eventIds: ["e1"],
  ...p,
});

describe("Beacon Candidates panel (#3391)", () => {
  it("shows Process and Hosts columns and the grade reason", async () => {
    const html = await render([row({ processName: "beacon.exe" })]);
    expect(html).toContain("<th>Process</th>");
    expect(html).toContain("<th>Hosts</th>");
    expect(html).toContain("beacon.exe");
    expect(html).toContain("public, rare");
    expect(html).toContain(">1</td>");
    expect(html).toContain(">ext<");
  });

  it("says 'not recorded' when the rows carry no process", async () => {
    const html = await render([row({ severity: "Medium", severityReason: "public-common", hostCount: 4 })]);
    expect(html).toContain("not recorded");
    expect(html).toContain("public, common");
  });

  it("says 'public, source not recorded' for an unproven-rarity row (#3411)", async () => {
    const html = await render([
      row({ source: "(unknown)", severity: "Medium", severityReason: "public-unproven" }),
    ]);
    expect(html).toContain("public, source not recorded");
  });

  it("escapes an attacker-chosen process name", async () => {
    const html = await render([row({ processName: HOSTILE })]);
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img");
    expect(html).toContain("&lt;script&gt;");
  });

  it("describes the median / MAD statistic in its tooltips", async () => {
    const html = await render([row({})]);
    expect(html).toContain("median interval between connections");
    expect(html).toContain("median absolute deviation");
    expect(html).not.toContain("stddev");
    expect(html).not.toContain("mean inter-arrival");
  });

  it("renders an older payload without the new fields", async () => {
    const old = row({});
    delete (old as Record<string, unknown>).hostCount;
    delete (old as Record<string, unknown>).severityReason;
    const html = await render([old]);
    expect(html).toContain("198.51.100.7");
    expect(html).toContain(">—</td>");
  });
});
