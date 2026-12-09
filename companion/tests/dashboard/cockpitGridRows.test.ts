// The "Now" cockpit's boxes must fill every row of its 12-column grid edge to edge.
//
// Half-row boxes and third-row boxes were mixed so that "Evidence gaps" (6) + "Running / failed
// work" (4) left a 2-column hole on the right, and "Report-readiness blockers" (6) sat alone on the
// next row. On a wide screen the panel read as misaligned. This test lays the rendered boxes out the
// way the grid does and checks every row sums to 12.
import { describe, expect, it } from "vitest";
import { dashboardStylesheet, loadDashboardModule } from "../helpers/dashboardModule.js";

interface Api {
  loadCockpit: (caseId?: string) => Promise<void>;
}

async function renderedBody(extra: Record<string, unknown> = {}): Promise<string> {
  const body = { innerHTML: "" };
  const caseInput = { value: "c1" };
  const api = loadDashboardModule<Api>(
    "dashboard-cockpit.js",
    ["dashboard-escape.js", "dashboard-time.js", "dashboard-fragments.js", "dashboard-cockpit-story.js"],
    {
      lastCockpit: null,
      lastCockpitRenderSignature: "",
      document: {
        getElementById: (id: string) => (id === "cockpitBody" ? body : id === "caseId" ? caseInput : null),
      },
      investigatorName: () => "",
      fetch: async () => ({
        ok: true,
        json: async () => ({
          caseId: "c1",
          phase: "triage",
          sections: {},
          parked: [],
          story: null,
          ...extra,
        }),
      }),
    },
  );
  await api.loadCockpit("c1");
  return body.innerHTML;
}

// Desktop widths, as the stylesheet sets them above 1100px.
const SPAN: Record<string, number> = { "": 4, "now-wide": 6, "now-row": 12, "now-full": 12 };

function groupSpans(html: string): number[] {
  return [...html.matchAll(/class="now-group((?: now-[a-z]+)*)"/g)].map((m) => {
    const cls = (m[1] ?? "").split(" ").find((c) => c in SPAN && c !== "") ?? "";
    return SPAN[cls] ?? 4;
  });
}

function rows(spans: number[]): number[] {
  const out: number[] = [];
  let cur = 0;
  for (const s of spans) {
    if (cur + s > 12) {
      out.push(cur);
      cur = 0;
    }
    cur += s;
  }
  out.push(cur);
  return out;
}

describe("Now cockpit grid rows fill edge to edge", () => {
  it("every row of the eight groups sums to 12 columns", async () => {
    const spans = groupSpans(await renderedBody());
    expect(spans).toHaveLength(8);
    expect(rows(spans)).toEqual([12, 12, 12, 12]);
  });

  it("the handoff baseline and the dismissed list take whole rows and do not shift the others", async () => {
    const html = await renderedBody({
      sinceHandoff: {
        id: "h1",
        publishedBy: "analyst",
        publishedAt: new Date().toISOString(),
        count: 0,
        items: [],
      },
      parked: [{ id: "p1", title: "Parked card", kind: "step" }],
    });
    const r = rows(groupSpans(html));
    expect(r.every((n) => n === 12)).toBe(true);
  });

  it("the stylesheet gives each width class the span the layout assumes", () => {
    const css = dashboardStylesheet();
    expect(css).toMatch(/\.now-group\{grid-column:span 4;/);
    expect(css).toMatch(/\.now-group\.now-wide\{grid-column:span 6\}/);
    expect(css).toMatch(/\.now-group\.now-row,\.now-group\.now-full\{grid-column:1 \/ -1\}/);
  });
});
