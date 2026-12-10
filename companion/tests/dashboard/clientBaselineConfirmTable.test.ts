import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";
import { FakeDocument, type FakeEl, flush, type Route, routedFetch } from "./serverSetsFakeDom.js";

// The Client Baseline confirm list on a large hunt (#3427): the Mark / Import bar shows before the
// list loads, a loading line and a real error replace the silent "Nothing is waiting", a ticked row
// saves one mark per underlying item, and the table filters, groups and pages every row.

interface PanelApi {
  loadClientBaseline(caseId: string): Promise<void>;
}

const CASE = "HUNT-9";
const PID = "client-b-1";

interface Row {
  key: string;
  program: string;
  extension: string;
  group: string;
  pathPattern: string;
  paths?: string[];
  evidence: string[];
  hostCount: number;
  hosts: string[];
  publishers: string[];
  reasons: string[];
  families: string[];
  parts: { family: string; program: string; pathPattern: string; sha256: string[]; sha1: string[] }[];
}

function row(program: string, over: Partial<Row> = {}): Row {
  const pathPattern = over.pathPattern ?? "\\tools";
  return {
    key: `k|${program}|${pathPattern}`,
    program,
    extension: /\.[a-z0-9]+$/i.exec(program)?.[0].toLowerCase() ?? "",
    group: program.toLowerCase().replace(/\.[a-z0-9]+$/, ""),
    pathPattern,
    evidence: ["execution"],
    hostCount: 1,
    hosts: ["WS-1"],
    publishers: [],
    reasons: ["not in the reviewed baseline"],
    families: ["program"],
    parts: [{ family: "program", program, pathPattern, sha256: [], sha1: [] }],
    ...over,
  };
}

function harness(candidates: Route | (() => Promise<Route>)) {
  const doc = new FakeDocument();
  doc.add("div", "clientBaselinePanel");
  const net = routedFetch({
    [`GET /cases/${CASE}/hunt/status`]: { body: { hunt: { id: CASE } } },
    [`GET /cases/${CASE}/hunt/client?lite=1`]: {
      body: { client: { id: PID, name: "Client B" }, currentVersion: 2, pinnedVersion: null, pending: null },
    },
    "GET /client-profiles": { body: [{ id: PID, name: "Client B" }] },
    [`GET /cases/${CASE}/hunt/candidates`]: typeof candidates === "function" ? candidates : candidates,
    [`GET /client-profiles/${PID}`]: { body: { id: PID, name: "Client B", baseline: {} } },
    [`POST /client-profiles/${PID}/marks`]: { body: { version: 3 } },
  });
  const api = loadDashboardModule<PanelApi>(
    "dashboard-client-baseline.js",
    ["dashboard-client-admin.js", "dashboard-client-baseline-table.js"],
    { document: doc, fetch: net.fetch, prompt: () => "client email 2026-12-09" },
  );
  const panel = () => doc.getElementById("clientBaselinePanel") as FakeEl;
  const render = async () => {
    void api.loadClientBaseline(CASE);
    await flush();
  };
  return { doc, net, panel, render };
}

const byText = (root: FakeEl, tag: string, text: string) =>
  root.querySelectorAll(tag).find((n) => n.textContent === text);
const tableRows = (p: FakeEl) =>
  (p.querySelector(".cb-candidates") as FakeEl).querySelectorAll("tr").slice(1);
const programs = (p: FakeEl) =>
  tableRows(p)
    .filter((r) => !r.classList.contains("cb-group"))
    .map((r) => r.querySelectorAll("td")[1].textContent);
const tick = (r: FakeEl) => {
  const box = r.querySelector("input") as FakeEl;
  box.checked = true;
  box.fire("change");
};

describe("Client Baseline confirm list on a large hunt (#3427)", () => {
  it("shows the Mark / Import bar and a loading line while the list is still loading", async () => {
    const h = harness(() => new Promise<Route>(() => {}));
    await h.render();
    const p = h.panel();
    expect(byText(p, "button", "Import the client's filled CSV…")).toBeDefined();
    expect(byText(p, "button", "Mark Approved")).toBeDefined();
    expect(p.textContent).toContain("Loading items waiting for the client…");
    expect(p.textContent).toContain("counting items waiting for the client…");
    expect(p.textContent).not.toContain("Nothing is waiting");
    byText(p, "button", "Mark Approved")!.click();
    await flush();
    expect(p.textContent).toContain("Tick at least one item first.");
  });

  it("says the list failed to load instead of 'Nothing is waiting', and keeps the import button", async () => {
    const h = harness({ status: 500, body: { error: "inventory unreadable" } });
    await h.render();
    const p = h.panel();
    expect(p.textContent).toContain("Could not load the items waiting for the client: inventory unreadable");
    expect(p.textContent).not.toContain("Nothing is waiting");
    expect(byText(p, "button", "Import the client's filled CSV…")).toBeDefined();
  });

  it("keeps the import button when nothing is waiting", async () => {
    const h = harness({ body: { rows: [], total: 0 } });
    await h.render();
    const p = h.panel();
    expect(p.textContent).toContain("Nothing is waiting for the client's confirmation yet.");
    expect(p.textContent).toContain("0 item(s) waiting for the client");
    expect(byText(p, "button", "Import the client's filled CSV…")).toBeDefined();
  });

  it("a ticked row saves one mark per underlying item, each with its own path and family", async () => {
    const folded = row("scanner.exe", {
      pathPattern: "\\users\\*\\appdata\\local\\temp\\setup dir",
      families: ["autorun", "program"],
      parts: [
        {
          family: "program",
          program: "scanner.exe",
          pathPattern: "\\users\\*\\appdata\\local\\temp\\24\\setup dir",
          sha256: ["a".repeat(64)],
          sha1: [],
        },
        {
          family: "autorun",
          program: "scanner.exe",
          pathPattern: "\\users\\*\\appdata\\local\\temp\\setup dir",
          sha256: [],
          sha1: [],
        },
      ],
    });
    const h = harness({ body: { rows: [folded], total: 1 } });
    await h.render();
    const p = h.panel();
    expect(p.textContent).toContain("1 item(s) waiting for the client");
    tick(tableRows(p)[0]);
    byText(p, "button", "Mark Not allowed")!.click();
    await flush();
    const post = h.net.calls.find((c) => c.method === "POST");
    expect(post?.body).toEqual({
      marks: [
        {
          verdict: "not-allowed",
          family: "program",
          program: "scanner.exe",
          pathPattern: "\\users\\*\\appdata\\local\\temp\\24\\setup dir",
          sha256: ["a".repeat(64)],
          sha1: [],
        },
        {
          verdict: "not-allowed",
          family: "autorun",
          program: "scanner.exe",
          pathPattern: "\\users\\*\\appdata\\local\\temp\\setup dir",
          sha256: [],
          sha1: [],
        },
      ],
      source: "client email 2026-12-09",
    });
  });

  it("shows an Extension column and filters by extension, evidence and text, keeping ticks", async () => {
    const rows = [
      row("a.exe"),
      row("b.dll", { evidence: ["presence"] }),
      row("c.ps1", { pathPattern: "\\windows\\temp", evidence: ["autorun"] }),
    ];
    const h = harness({ body: { rows, total: 3 } });
    await h.render();
    const p = h.panel();
    expect(
      (p.querySelector(".cb-candidates") as FakeEl).querySelectorAll("th").map((t) => t.textContent),
    ).toContain("Extension");
    tick(tableRows(p)[0]);
    const ext = h.doc.getElementById("cbFilterExt") as FakeEl;
    ext.value = ".dll";
    ext.fire("change");
    expect(programs(p)).toEqual(["b.dll"]);
    expect(p.textContent).toContain("1 program(s) ticked (1 hidden by the filter)");
    ext.value = "";
    ext.fire("change");
    const ev = h.doc.getElementById("cbFilterEvidence") as FakeEl;
    ev.value = "autorun";
    ev.fire("change");
    expect(programs(p)).toEqual(["c.ps1"]);
    ev.value = "";
    ev.fire("change");
    const text = h.doc.getElementById("cbFilterText") as FakeEl;
    text.value = "WINDOWS\\temp";
    text.fire("input");
    expect(programs(p)).toEqual(["c.ps1"]);
    text.value = "";
    text.fire("input");
    expect((tableRows(p)[0].querySelector("input") as FakeEl).checked).toBe(true);
  });

  it("Group by program puts copies under one heading whose tick box ticks every file in it", async () => {
    const rows = [
      row("scanner_2.5.exe", { group: "scanner" }),
      row("other.exe", { group: "other" }),
      row("scanner (2).exe", { group: "scanner", pathPattern: "\\it" }),
    ];
    const h = harness({ body: { rows, total: 3 } });
    await h.render();
    const p = h.panel();
    const group = h.doc.getElementById("cbGroupByProgram") as FakeEl;
    group.checked = true;
    group.fire("change");
    const headings = tableRows(p).filter((r) => r.classList.contains("cb-group"));
    expect(headings.map((r) => r.querySelectorAll("td")[1].textContent)).toEqual([
      "scanner — 2 program(s), 2 host sighting(s)",
    ]);
    // A one-file group gets no heading: grouping must never add a row for it.
    expect(tableRows(p)).toHaveLength(4);
    expect(programs(p)).toEqual(["scanner_2.5.exe", "scanner (2).exe", "other.exe"]);
    tick(headings[0]);
    expect(p.textContent).toContain("2 program(s) ticked");
    byText(p, "button", "Mark Not allowed")!.click();
    await flush();
    const post = h.net.calls.find((c) => c.method === "POST");
    expect((post?.body as { marks: { program: string }[] }).marks.map((m) => m.program)).toEqual([
      "scanner_2.5.exe",
      "scanner (2).exe",
    ]);
  });

  it("Sort orders by how many hosts saw the file, either way, and List order puts it back", async () => {
    const rows = [
      row("mid.exe", { hostCount: 5 }),
      row("rare.exe", { hostCount: 1 }),
      row("common.exe", { hostCount: 40 }),
      row("alpha.exe", { hostCount: 1 }),
    ];
    const h = harness({ body: { rows, total: 4 } });
    await h.render();
    const p = h.panel();
    const sort = h.doc.getElementById("cbSort") as FakeEl;
    sort.value = "hosts-asc";
    sort.fire("change");
    expect(programs(p)).toEqual(["alpha.exe", "rare.exe", "mid.exe", "common.exe"]);
    sort.value = "hosts-desc";
    sort.fire("change");
    expect(programs(p)).toEqual(["common.exe", "mid.exe", "alpha.exe", "rare.exe"]);
    sort.value = "name";
    sort.fire("change");
    expect(programs(p)).toEqual(["alpha.exe", "common.exe", "mid.exe", "rare.exe"]);
    sort.value = "";
    sort.fire("change");
    expect(programs(p)).toEqual(["mid.exe", "rare.exe", "common.exe", "alpha.exe"]);
  });

  it("grouped and sorted, groups order by their total host sightings and files within by their own", async () => {
    const rows = [
      row("tool_1.exe", { group: "tool", hostCount: 2 }),
      row("solo.exe", { group: "solo", hostCount: 3 }),
      row("tool_2.exe", { group: "tool", hostCount: 1 }),
    ];
    const h = harness({ body: { rows, total: 3 } });
    await h.render();
    const p = h.panel();
    const group = h.doc.getElementById("cbGroupByProgram") as FakeEl;
    group.checked = true;
    group.fire("change");
    const sort = h.doc.getElementById("cbSort") as FakeEl;
    sort.value = "hosts-asc";
    sort.fire("change");
    // solo totals 3, tool totals 3 — tie broken by name, so solo first; tool's files fewest first.
    expect(programs(p)).toEqual(["solo.exe", "tool_2.exe", "tool_1.exe"]);
    sort.value = "hosts-desc";
    sort.fire("change");
    expect(programs(p)).toEqual(["solo.exe", "tool_1.exe", "tool_2.exe"]);
  });

  it("sorts before paging, so the fewest-hosts files are on the first page", async () => {
    const rows = Array.from({ length: 501 }, (_, i) =>
      row(`t${String(i).padStart(3, "0")}.exe`, { hostCount: i === 500 ? 0 : 10 }),
    );
    const h = harness({ body: { rows, total: 501 } });
    await h.render();
    const p = h.panel();
    const sort = h.doc.getElementById("cbSort") as FakeEl;
    sort.value = "hosts-asc";
    sort.fire("change");
    expect(programs(p)[0]).toBe("t500.exe");
  });

  it("draws 500 rows at a time and Show more reaches the rest; Select all shown ticks only drawn rows", async () => {
    const rows = Array.from({ length: 501 }, (_, i) => row(`t${String(i).padStart(3, "0")}.exe`));
    const h = harness({ body: { rows, total: 501 } });
    await h.render();
    const p = h.panel();
    expect(programs(p)).toHaveLength(500);
    expect(p.textContent).toContain("Showing 500 of 501");
    byText(p, "button", "Select all shown")!.click();
    expect(p.textContent).toContain("500 program(s) ticked");
    byText(p, "button", "Show 500 more")!.click();
    expect(programs(p)).toHaveLength(501);
    expect(p.textContent).toContain("500 program(s) ticked");
  });

  it("sits in its own scroll box with set column widths, so it never runs off a small screen", async () => {
    const h = harness({ body: { rows: [row("a.exe")], total: 1 } });
    await h.render();
    const p = h.panel();
    const wrap = p.querySelector(".cb-table-wrap") as FakeEl;
    expect(wrap.querySelector(".cb-candidates")).toBeTruthy();
    const cols = (wrap.querySelector("colgroup") as FakeEl).querySelectorAll("col");
    expect(cols.map((c) => c.className)).toEqual([
      "cb-col-tick",
      "cb-col-program",
      "cb-col-ext",
      "cb-col-path",
      "cb-col-hosts",
      "cb-col-evidence",
      "cb-col-publisher",
      "cb-col-reason",
    ]);
  });

  it("the Hosts cell shows the count and two hosts, the rest in a list that opens", async () => {
    const many = ["HOST-A", "HOST-B", "HOST-C", "HOST-D", "HOST-E"];
    const rows = [
      row("wide.exe", { hostCount: 7, hosts: many }),
      row("narrow.exe", { hostCount: 2, hosts: ["HOST-A", "HOST-B"] }),
    ];
    const h = harness({ body: { rows, total: 2 } });
    await h.render();
    const [wide, narrow] = tableRows(h.panel()).map((r) => r.querySelectorAll("td")[4]);
    expect((wide.querySelector("summary") as FakeEl).textContent).toBe("7 hosts: HOST-A, HOST-B (+5 more)");
    expect(
      (wide.querySelector("details") as FakeEl).querySelectorAll("li").map((li) => li.textContent),
    ).toEqual(many);
    expect(narrow.textContent).toBe("2 hosts: HOST-A, HOST-B");
    expect(narrow.querySelector("details")).toBeFalsy();
  });

  it("writes nothing through innerHTML", async () => {
    const h = harness({ body: { rows: [row("<img src=x>.exe")], total: 1 } });
    await h.render();
    expect(h.doc.htmlWrites()).toEqual([]);
  });

  it("one row per program shows its first folder, how many more, and every folder in a list; search finds any of them (#3435)", async () => {
    const folders = ["\\a\\one", "\\b\\two", "\\c\\three"];
    const rows = [
      row("setup.exe", {
        pathPattern: folders[0],
        paths: folders,
        parts: [
          { family: "program", program: "setup.exe", pathPattern: folders[0], sha256: [], sha1: [] },
          { family: "program", program: "setup.exe", pathPattern: folders[1], sha256: [], sha1: [] },
          {
            family: "program",
            program: "setup.exe",
            pathPattern: "\\c\\temp\\7\\three",
            sha256: [],
            sha1: [],
          },
        ],
      }),
      row("other.exe"),
    ];
    const h = harness({ body: { rows, total: 2 } });
    await h.render();
    const p = h.panel();
    const cell = tableRows(p)[0].querySelectorAll("td")[3];
    expect(cell.textContent).toContain("\\a\\one (+2 more folders)");
    const listed = (cell.querySelector("details") as FakeEl)
      .querySelectorAll("li")
      .map((li) => li.textContent);
    expect(listed).toEqual(folders);
    const text = h.doc.getElementById("cbFilterText") as FakeEl;
    text.value = "b\\two";
    text.fire("input");
    expect(programs(p)).toEqual(["setup.exe"]);
    text.value = "temp\\7";
    text.fire("input");
    expect(programs(p)).toEqual(["setup.exe"]);
  });

  it("a row with one folder shows it plainly and a row with none says it cannot be approved (#3435)", async () => {
    const rows = [row("one.exe", { paths: ["\\tools"] }), row("none.exe", { pathPattern: "", paths: [] })];
    const h = harness({ body: { rows, total: 2 } });
    await h.render();
    const cells = tableRows(h.panel()).map((r) => r.querySelectorAll("td")[3]);
    expect(cells[0].textContent).toBe("\\tools");
    expect(cells[0].querySelector("details")).toBeFalsy();
    expect(cells[1].textContent).toBe("(no path — cannot be approved)");
  });
});
