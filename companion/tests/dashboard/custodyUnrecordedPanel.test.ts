// #3182: Verify lists evidence files stored with no custody record. They have no record, so the
// per-artifact rows cannot show them — the panel lists them separately, with the name escaped.
import { describe, expect, it } from "vitest";
import { drainAll, fakePage } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

type Api = Record<string, (...args: unknown[]) => unknown>;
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

async function verified(answer: unknown) {
  const p = fakePage();
  const api = loadDashboardModule<Api>(
    "dashboard-custody.js",
    [...ESC, "dashboard-load-error.js"],
    p.globals,
  );
  api.initCustodyButtons();
  api.loadCustody("CASE-A");
  p.requests[0].answer({
    records: [
      {
        artifactPath: "/c/imports/0001_a.csv",
        event: "collected",
        collectedAt: "2026-01-01T00:00:00Z",
        sha256: "x",
      },
    ],
  });
  await drainAll();
  p.el("custodyVerifyBtn").fire("click");
  p.requests[p.requests.length - 1].answer(answer);
  await drainAll();
  return p;
}

describe("custody panel — files with no custody record (#3182)", () => {
  it("lists them by name, escaped, and counts them apart from failed artifacts", async () => {
    const p = await verified({
      ok: false,
      chainBreaks: [],
      mismatches: [
        {
          artifactPath: "/c/imports/0002_<img src=x>.csv",
          recordedSha256: "",
          actualSha256: "b".repeat(64),
          reason: "unrecorded",
        },
      ],
    });
    const html = p.el("custodyPanel").innerHTML;
    expect(html).toContain("no custody record");
    expect(html).toContain("0002_&lt;img src=x&gt;.csv");
    expect(html).not.toContain("<img src=x>");
    expect(p.el("custodyVerifyMsg").textContent).toBe(
      "0 artifact(s) failed, 1 file(s) stored with no custody record.",
    );
  });

  it("shows no such list when every stored file is recorded", async () => {
    const p = await verified({ ok: true, chainBreaks: [], mismatches: [] });
    expect(p.el("custodyPanel").innerHTML).not.toContain("no custody record");
  });
});
