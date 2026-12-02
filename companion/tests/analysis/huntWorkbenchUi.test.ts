import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import {
  autocompleteFor,
  buildPivotQuery,
  csvFromRows,
  pivotButtonHost,
} from "../../../public/js/hunt-workbench.js";
import { notebookTextForRun, snapshotRun } from "../../../public/js/hunt-results.js";

describe("hunt workbench UI helpers", () => {
  it("builds escaped, typed pivots for core entities", () => {
    expect(buildPivotQuery("event", 'e"1')).toBe('id="e\\"1"');
    expect(buildPivotQuery("ioc", "192.0.2.1")).toBe('ioc="192.0.2.1"');
    expect(buildPivotQuery("finding", "f1")).toBe('related.finding_id="f1"');
    expect(buildPivotQuery("asset", "DC01")).toBe('host.name="DC01"');
  });

  it("offers fields, operators and pipeline stages at the cursor", () => {
    const fields = autocompleteFor("event.cat", 9);
    expect(fields.some((item) => item.value === "event.category")).toBe(true);
    const pipelines = autocompleteFor("severity=High | gr", 18);
    expect(pipelines.some((item) => item.value === "group by")).toBe(true);
  });

  it("escapes formulas and quotes in CSV exports", () => {
    expect(
      csvFromRows(
        ["host", "count"],
        [
          { host: "=cmd|'/C calc'!A0", count: 1 },
          { host: 'a,"b"', count: 2 },
        ],
      ),
    ).toBe('host,count\r\n"\'=cmd|\'/C calc\'!A0",1\r\n"a,""b""",2\r\n');
  });

  it("is wired into the dashboard as a view-managed section", async () => {
    const dashboard = await readFile(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
    expect(dashboard).toContain('<script type="module" src="/js/hunt-workbench.js"></script>');
    expect(dashboard).toContain('id="sec-hunt-workbench"');
    expect(dashboard).toContain('{ id: "sec-hunt-workbench", label: "Hunt Workbench" }');
  });

  // "Add to notebook" built its note from the live form fields, so an edited query box was recorded
  // next to the previous run's match count (#3221). The note now comes from the run that is shown.
  describe("notebook note for the run on screen (#3221)", () => {
    const runA = snapshotRun(null, {
      query: "host.name=$host",
      dataset: "forensic",
      parameters: { host: "WS-A" },
    });

    it("records the query and parameters that ran, never an edited box", () => {
      const editedBox = "severity=Critical";
      const text = notebookTextForRun(runA, { matched: 7, nextCursor: null });
      expect(text).toBe('Hunt query (forensic): 7 match(es): host.name=$host Parameters: {"host":"WS-A"}');
      expect(text).not.toContain(editedBox);
    });

    it("counts pages: 1 on a fresh run, +1 for each Next page", () => {
      expect(runA.page).toBe(1);
      const page2 = snapshotRun(runA, { query: "x", dataset: "super", parameters: {} }, "cursor-1");
      expect(page2).toEqual({ ...runA, page: 2 });
      expect(snapshotRun(page2, { query: "y", dataset: "forensic", parameters: {} })).toEqual({
        query: "y",
        dataset: "forensic",
        parameters: {},
        page: 1,
      });
    });

    it("says which page and whether more pages exist for a paged result", () => {
      const page2 = snapshotRun(runA, runA, "cursor-1");
      expect(notebookTextForRun(page2, { matched: 100, nextCursor: "cursor-2" })).toContain(
        "page 2: 100 match(es) on this page, more pages exist",
      );
      expect(notebookTextForRun(page2, { matched: 12, nextCursor: null })).toContain(
        "page 2: 12 match(es) on this page, last page",
      );
      expect(notebookTextForRun(runA, { matched: 100, nextCursor: "cursor-1" })).toContain(
        "page 1: 100 match(es) on this page, more pages exist",
      );
    });

    it("gives no page wording for a sorted or grouped result, whose count is the total", () => {
      const grouped = snapshotRun(null, {
        query: "severity>=Low | group by host.name",
        dataset: "forensic",
        parameters: {},
      });
      expect(notebookTextForRun(grouped, { matched: 4200, nextCursor: null })).toBe(
        "Hunt query (forensic): 4200 match(es): severity>=Low | group by host.name",
      );
    });

    it("omits the parameters suffix when the run had none", () => {
      const run = snapshotRun(null, { query: 'id="e1"', dataset: "forensic", parameters: {} });
      expect(notebookTextForRun(run, { matched: 1, nextCursor: null })).not.toContain("Parameters:");
    });
  });

  // The pivot button was appended to the IOC row itself. That row is a four-column grid, so the
  // button became a fifth child and sat alone on a second line under the indicator.
  describe("pivot button placement", () => {
    const fakeRow = (rowClass: string, actionsCell: object | null) => ({
      classList: { contains: (name: string) => name === rowClass },
      querySelector: (sel: string) => (sel === ".ioc-actions-cell" ? actionsCell : null),
    });

    it("puts an IOC row's button in its actions cell, with the other row buttons", () => {
      const cell = { id: "actions" };
      const row = fakeRow("ioc-row", cell);
      expect(pivotButtonHost(row as unknown as Element)).toBe(cell);
    });

    it("falls back to the row when an IOC row has no actions cell", () => {
      const row = fakeRow("ioc-row", null);
      expect(pivotButtonHost(row as unknown as Element)).toBe(row);
    });

    it("leaves event, finding and asset rows as they were", () => {
      const row = fakeRow("ev-row", { id: "actions" });
      expect(pivotButtonHost(row as unknown as Element)).toBe(row);
    });
  });
});
