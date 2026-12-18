import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import {
  autocompleteFor,
  buildPivotQuery,
  completionEdit,
  csvFromRows,
  pivotButtonHost,
} from "../../../public/js/hunt-workbench.js";
import { exportScope, notebookTextForRun, snapshotRun } from "../../../public/js/hunt-results.js";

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

  // #3810: a suggestion chip picked with the caret at 0 (the default query, nothing clicked yet)
  // glued the field onto the query, giving "user.nameseverity>=High" and "Unknown field".
  it.each([
    {
      name: "caret at 0 on the default query",
      text: 'severity>=High AND timestamp during "last 24h"',
      cursor: 0,
      value: "user.name",
      expected: 'user.name severity>=High AND timestamp during "last 24h"',
    },
    {
      name: "caret mid-word replaces the whole word",
      text: "severity>=High",
      cursor: 3,
      value: "severity",
      expected: "severity>=High",
    },
    {
      name: "caret right after a closing quote",
      text: 'timestamp during "last 24h"',
      cursor: 27,
      value: "user.name",
      expected: 'timestamp during "last 24h" user.name',
    },
    { name: "completing a typed prefix", text: "user", cursor: 4, value: "user.name", expected: "user.name" },
    { name: "inside an opening bracket", text: "(", cursor: 1, value: "host.name", expected: "(host.name" },
    {
      name: "after a space",
      text: "severity>=High AND ",
      cursor: 19,
      value: "user.name",
      expected: "severity>=High AND user.name",
    },
  ])("a completion never glues onto its neighbours: $name", ({ text, cursor, value, expected }) => {
    const edit = completionEdit(text, cursor, value);
    expect(text.slice(0, edit.start) + edit.insert + text.slice(edit.end)).toBe(expected);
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

  // Export CSV wrote only the page on screen, always as <case>-hunt-results.csv, and nothing said a
  // file was partial (#3220). The file name and the status line now carry the scope.
  describe("export scope (#3220)", () => {
    const fresh = snapshotRun(null, { query: "severity=Low", dataset: "forensic", parameters: {} });
    const page = (n: number) => ({ ...fresh, page: n });

    it("keeps the plain name for a complete single-page result", () => {
      const scope = exportScope(fresh, { nextCursor: null, truncated: false }, "case-1", 42);
      expect(scope.fileName).toBe("case-1-hunt-results.csv");
      expect(scope.label).toBe("Exported all 42 row(s).");
    });

    it("names page 1 of a multi-page result by page and says more pages exist", () => {
      const scope = exportScope(fresh, { nextCursor: "c1", truncated: true }, "case-1", 100);
      expect(scope.fileName).toBe("case-1-hunt-results-page1.csv");
      expect(scope.label).toContain("Exported page 1 (100 row(s)); more pages exist");
    });

    it("names a later last page by page", () => {
      const scope = exportScope(page(3), { nextCursor: null, truncated: false }, "case-1", 7);
      expect(scope.fileName).toBe("case-1-hunt-results-page3.csv");
      expect(scope.label).toBe("Exported page 3 (7 row(s)), the last page.");
    });

    it("names a cut sorted or grouped result by its first N rows", () => {
      const scope = exportScope(fresh, { nextCursor: null, truncated: true }, "case-1", 100);
      expect(scope.fileName).toBe("case-1-hunt-results-first100.csv");
      expect(scope.label).toContain("Exported the first 100 row(s) only");
    });

    it("makes a safe file name from a case id with spaces or slashes", () => {
      const scope = exportScope(fresh, { nextCursor: null, truncated: false }, "WS-A / incident 7", 1);
      expect(scope.fileName).toBe("WS-A_incident_7-hunt-results.csv");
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
