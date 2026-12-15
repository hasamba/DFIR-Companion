// A refused export keeps the analyst on the dashboard (#3646).
//
// The Word report, the presentation deck, the incident-timeline CSV, the ATT&CK layer and the STIX
// bundle used to start by navigating the tab to the export URL. When the server refused — a 413
// "too large for a Word export", or a 503 "server busy" — the tab showed the raw JSON error and the
// dashboard was gone. Now the module fetches the file, puts a refusal on the status line, and saves
// a successful answer through a temporary download link. The two Timesketch JSONL downloads stay
// navigations (#957); timesketchJsonlDownload.test.ts pins them.
import { describe, it, expect } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

interface UnifiedExportApi {
  initUnifiedExport: () => void;
}

interface Reply {
  status: number;
  body?: unknown;
  headers?: Record<string, string>;
}

const TOO_LARGE =
  "This case's report is too large for a Word export (60000 lines; the limit is 50,000). Use the HTML or Markdown report instead.";

function harness(reply: Reply | Error) {
  const status = { textContent: "" };
  const exportSelect = { value: "", onchange: null as null | ((e: { target: { value: string } }) => void) };
  const reportLinks = { innerHTML: "" };
  const opened: Array<{ closed: boolean; close: () => void; location: { href: string } }> = [];
  const elements: Record<string, unknown> = {
    status,
    reportLinks,
    exportSelect,
    caseId: { value: "case-1" },
  };
  const calls: Array<{ url: string; init?: Record<string, unknown> }> = [];
  const anchors: Array<{ href: string; download: string; clicked: boolean; removed: boolean }> = [];
  const revoked: string[] = [];
  const location = { href: "" };
  const globals = {
    document: {
      getElementById: (id: string) => elements[id] ?? null,
      querySelector: () => null,
      addEventListener: () => {},
      createElement: () => {
        const a = {
          href: "",
          download: "",
          clicked: false,
          removed: false,
          click() {
            a.clicked = true;
          },
          remove() {
            a.removed = true;
          },
        };
        anchors.push(a);
        return a;
      },
      body: { appendChild: (c: unknown) => c },
    },
    location,
    open: () => {
      const w = {
        closed: false,
        location: { href: "about:blank" },
        close() {
          w.closed = true;
        },
      };
      opened.push(w);
      return w;
    },
    URL: {
      createObjectURL: () => "blob:synthetic-1",
      revokeObjectURL: (u: string) => revoked.push(u),
    },
    dfirServerBusy: (r: { status: number; headers: { get: (k: string) => string | null } }) =>
      r.status === 503 && r.headers.get("X-DFIR-Server-Busy") === "1",
    fetch: (url: string, init?: Record<string, unknown>) => {
      calls.push({ url, init });
      if (reply instanceof Error) return Promise.reject(reply);
      const headers = reply.headers ?? {};
      return Promise.resolve({
        ok: reply.status >= 200 && reply.status < 300,
        status: reply.status,
        headers: { get: (k: string) => headers[k] ?? null },
        json: () =>
          reply.body === undefined ? Promise.reject(new Error("not json")) : Promise.resolve(reply.body),
        blob: () => Promise.resolve({ size: 3 }),
      });
    },
  };
  const api = loadDashboardModule<UnifiedExportApi>(
    "dashboard-unified-export.js",
    ["dashboard-escape.js"],
    globals,
  );
  api.initUnifiedExport();
  return {
    status,
    reportLinks,
    opened,
    calls,
    anchors,
    revoked,
    location,
    choose: (v: string) => exportSelect.onchange!({ target: { value: v } }),
  };
}

const settle = () => new Promise((r) => setTimeout(r, 10));

describe("a refused export keeps the dashboard (#3646)", () => {
  it("shows the Word export's too-large refusal on the status line and does not navigate", async () => {
    const h = harness({ status: 413, body: { error: TOO_LARGE } });
    h.choose("report-docx");
    await settle();
    expect(h.location.href).toBe("");
    expect(h.calls.map((c) => c.url)).toEqual(["/cases/case-1/report.docx"]);
    expect(h.status.textContent).toBe("Word report failed: " + TOO_LARGE);
    expect(h.anchors).toHaveLength(0);
  });

  it("says the server is busy, without retrying through the panel retry note", async () => {
    const h = harness({
      status: 503,
      body: { error: "server busy — retry shortly", retryAfterMs: 2000 },
      headers: { "X-DFIR-Server-Busy": "1", "Retry-After": "2" },
    });
    h.choose("report-docx");
    await settle();
    expect(h.location.href).toBe("");
    expect(h.calls[0].init).toMatchObject({ busyRetry: false });
    expect(h.status.textContent).toBe("Word report not started: server busy — try again in a moment");
  });

  it("saves a successful Word report under the server's file name and stays on the dashboard", async () => {
    const h = harness({
      status: 200,
      headers: { "Content-Disposition": 'attachment; filename="report-case-1.docx"' },
    });
    h.choose("report-docx");
    expect(h.status.textContent).toBe("generating Word report…");
    await settle();
    expect(h.location.href).toBe("");
    expect(h.anchors).toHaveLength(1);
    expect(h.anchors[0]).toMatchObject({
      href: "blob:synthetic-1",
      download: "report-case-1.docx",
      clicked: true,
      removed: true,
    });
    expect(h.revoked).toEqual(["blob:synthetic-1"]);
    expect(h.status.textContent).toBe("Word report downloaded");
  });

  it("prefers the UTF-8 file name, and falls back when the server sends none", async () => {
    const utf = harness({
      status: 200,
      headers: {
        "Content-Disposition": "attachment; filename=\"report-_.docx\"; filename*=UTF-8''report-%C3%A9.docx",
      },
    });
    utf.choose("report-docx");
    await settle();
    expect(utf.anchors[0].download).toBe("report-é.docx");

    const none = harness({ status: 200 });
    none.choose("report-docx");
    await settle();
    expect(none.anchors[0].download).toBe("report-case-1.docx");
  });

  it.each([
    ["present-html", "/cases/case-1/present/export"],
    ["timeline-csv", "/cases/case-1/incident-timeline.csv"],
    ["attack-layer", "/cases/case-1/attack-layer.json"],
    ["stix", "/cases/case-1/export/stix"],
  ])("%s shows the server's error instead of navigating", async (action, url) => {
    const h = harness({ status: 500, body: { error: "synthetic failure" } });
    h.choose(action);
    await settle();
    expect(h.location.href).toBe("");
    expect(h.calls.map((c) => c.url)).toEqual([url]);
    expect(h.status.textContent).toMatch(/ failed: synthetic failure$/);
  });

  it("falls back to the HTTP status when the error body is not JSON", async () => {
    const h = harness({ status: 502 });
    h.choose("stix");
    await settle();
    expect(h.status.textContent).toBe("STIX bundle failed: HTTP 502");
  });

  it("reports a network failure and does not navigate", async () => {
    const h = harness(new Error("Failed to fetch"));
    h.choose("attack-layer");
    await settle();
    expect(h.location.href).toBe("");
    expect(h.status.textContent).toBe("ATT&CK layer failed: Failed to fetch");
  });
});

// The HTML/Markdown and PDF report entries POST /report and used to show only "HTTP <n>",
// dropping the server's own error text (#3649). They now read it the same way as the exports above.
describe("a refused report shows the server's message (#3649)", () => {
  const DAMAGED = "synthetic-state.json is damaged — restore it from a backup before generating a report";
  const VANISHED = "the case folder changed while it was read — try again";

  it.each([
    [500, "synthetic failure"],
    [409, DAMAGED],
    [503, VANISHED],
    [501, "report writer not configured"],
  ])("report: a %i shows the server's error and paints no links", async (code, error) => {
    const h = harness({ status: code, body: { error } });
    h.choose("report");
    await settle();
    expect(h.calls.map((c) => c.url)).toEqual(["/cases/case-1/report"]);
    expect(h.status.textContent).toBe("report failed: " + error);
    expect(h.status.textContent).not.toContain("server busy");
    expect(h.reportLinks.innerHTML).toBe("");
  });

  it("report: falls back to the HTTP status when the error body is not JSON", async () => {
    const h = harness({ status: 500 });
    h.choose("report");
    await settle();
    expect(h.status.textContent).toBe("report failed: HTTP 500");
  });

  it("report: a marked busy answer says the server is busy", async () => {
    const h = harness({
      status: 503,
      body: { error: "server busy — retry shortly" },
      headers: { "X-DFIR-Server-Busy": "1" },
    });
    h.choose("report");
    await settle();
    expect(h.status.textContent).toBe("report failed: server busy — try again in a moment");
  });

  it("report-pdf: shows the server's error and closes the tab it opened", async () => {
    const h = harness({ status: 500, body: { error: "synthetic failure" } });
    h.choose("report-pdf");
    expect(h.opened).toHaveLength(1);
    await settle();
    expect(h.status.textContent).toBe("report failed: synthetic failure");
    expect(h.opened[0].closed).toBe(true);
    expect(h.opened[0].location.href).toBe("about:blank");
    expect(h.reportLinks.innerHTML).toBe("");
  });

  it("report-pdf: a network failure still closes the tab", async () => {
    const h = harness(new Error("Failed to fetch"));
    h.choose("report-pdf");
    await settle();
    expect(h.status.textContent).toBe("report failed: Failed to fetch");
    expect(h.opened[0].closed).toBe(true);
  });

  it("report: a success still paints the links", async () => {
    const h = harness({ status: 200, body: { html: "x" } });
    h.choose("report");
    await settle();
    expect(h.status.textContent).toBe("report written");
    expect(h.reportLinks.innerHTML).toContain("/cases/case-1/report/report.html");
  });
});
