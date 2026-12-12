import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { describe, expect, it } from "vitest";

// #3598: the Possible Entry Points (KEV) panel renders the server's rows, escaped, and indexes them
// by evidence event so the timeline details can show the per-event note.

const SRC = readFileSync(
  new URL("../../../public/js/dashboard-kev-entry-points.js", import.meta.url),
  "utf8",
);
const ESC = readFileSync(new URL("../../../public/js/dashboard-escape.js", import.meta.url), "utf8");

const ROW = {
  id: "host-a|ms-exchange",
  host: "host-a<img src=x>",
  productLabel: "Microsoft Exchange Server",
  firstSeen: "2023-05-02T10:00:00Z",
  evidence: [
    {
      eventId: "e1",
      timestamp: "2023-05-02T10:00:00Z",
      field: "parentCommandLine",
      value: '-ap "MSExchangeOWAAppPool"',
    },
  ],
  evidenceTotal: 7,
  noteEventIds: ["e1", "e2", "e3", "e4", "e5", "e6", "e7"],
  candidates: [
    { cveID: "CVE-2021-26855", vulnerabilityName: "x", dateAdded: "2021-11-03", knownRansomware: true },
    {
      cveID: "CVE-2024-21410",
      vulnerabilityName: "y",
      dateAdded: "2024-02-15",
      knownRansomware: false,
      listedAfterEvidence: true,
    },
  ],
  candidateTotal: 2,
  ransomwareTotal: 1,
  collectStep:
    "Collect the Microsoft Exchange Server build number and installed updates on host-a as of 2023-05-02.",
  taskTitle: "t",
  taskId: null,
};

function load(rows: unknown[], fetchImpl?: () => Promise<unknown>) {
  const win: Record<string, unknown> = {};
  const els: Record<string, { innerHTML: string; dataset: Record<string, string>; value?: string }> = {
    caseId: { innerHTML: "", dataset: {}, value: "c1" },
    "sec-kev-entry-points": { innerHTML: "", dataset: {} },
    kevEntryPoints: { innerHTML: "", dataset: {} },
  };
  const sandbox: Record<string, unknown> = {
    window: win,
    document: { getElementById: (id: string) => els[id] ?? null },
    fetch: fetchImpl ?? (async () => ({ ok: true, json: async () => ({ catalogLoaded: true, rows }) })),
    applySectionsVis: () => undefined,
    encodeURIComponent,
    JSON,
    Map,
  };
  runInNewContext(`${ESC}\nwindow.esc = esc; window.escAttr = escAttr;`, sandbox);
  sandbox.esc = win.esc;
  sandbox.escAttr = win.escAttr;
  runInNewContext(SRC, sandbox);
  return { win, els };
}

describe("Possible Entry Points (KEV) panel", () => {
  it("opens the section and renders the row escaped, with the caveat and the task button", async () => {
    const { win, els } = load([ROW]);
    await (win.renderKevEntryPoints as () => Promise<void>)();
    const html = els.kevEntryPoints.innerHTML;
    expect(els["sec-kev-entry-points"].dataset.gateOpen).toBe("1");
    expect(html).toContain("not a CVE named in the evidence");
    expect(html).toContain("host-a&lt;img src=x&gt;");
    expect(html).not.toContain("<img");
    expect(html).toContain('CVE-2021-26855 <span class="kep-tag">(ransomware)</span>');
    expect(html).toContain("listed by CISA after the first evidence");
    expect(html).toContain('data-act="kepAddTask" data-case="c1" data-row="host-a|ms-exchange"');
  });

  it("notes the triggering event in its details, and only that event", async () => {
    const { win } = load([ROW]);
    await (win.renderKevEntryPoints as () => Promise<void>)();
    const note = win.kevEntryNoteHtml as (e: { id: string }) => string;
    expect(note({ id: "e1" })).toContain("KEV entry-point candidates to verify");
    expect(note({ id: "e1" })).toContain("CVE-2021-26855, CVE-2024-21410");
    expect(note({ id: "e7" })).toContain("KEV entry-point candidates to verify");
    expect(note({ id: "e8" })).toBe("");
  });

  it("keeps the section closed with no rows", async () => {
    const { win, els } = load([]);
    await (win.renderKevEntryPoints as () => Promise<void>)();
    expect(els["sec-kev-entry-points"].dataset.gateOpen).toBe("");
  });

  it("drops a response that arrives after the analyst switched case", async () => {
    let release: () => void = () => undefined;
    const gate = new Promise<void>((r) => (release = r));
    const { win, els } = load([ROW], async () => {
      await gate;
      return { ok: true, json: async () => ({ catalogLoaded: true, rows: [ROW] }) };
    });
    const pending = (win.renderKevEntryPoints as () => Promise<void>)();
    els.caseId.value = "c2";
    release();
    await pending;
    expect(els.kevEntryPoints.innerHTML).toBe("");
    expect((win.kevEntryNoteHtml as (e: { id: string }) => string)({ id: "e1" })).toBe("");
  });

  it("an Add-as-task button from another case does nothing", async () => {
    const calls: string[] = [];
    const { win } = load([ROW], async () => {
      calls.push("fetch");
      return { ok: true, json: async () => ({}) };
    });
    const btn = { dataset: { case: "c-old", row: "host-a|ms-exchange" }, disabled: false, textContent: "" };
    await (win.kevEntryAddTask as (b: unknown) => Promise<void>)(btn);
    expect(calls).toEqual([]);
  });
});
