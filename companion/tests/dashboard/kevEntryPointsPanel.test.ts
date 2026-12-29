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

function load(
  rows: unknown[],
  fetchImpl?: () => Promise<unknown>,
  sigmaMatches: unknown[] = [],
  extra: Record<string, unknown> = {},
) {
  const win: Record<string, unknown> = {};
  const els: Record<string, { innerHTML: string; dataset: Record<string, string>; value?: string }> = {
    caseId: { innerHTML: "", dataset: {}, value: "c1" },
    "sec-kev-entry-points": { innerHTML: "", dataset: {} },
    kevEntryPoints: { innerHTML: "", dataset: {} },
  };
  const sandbox: Record<string, unknown> = {
    window: win,
    document: { getElementById: (id: string) => els[id] ?? null },
    fetch:
      fetchImpl ??
      (async () => ({ ok: true, json: async () => ({ catalogLoaded: true, rows, sigmaMatches }) })),
    applySectionsVis: () => undefined,
    encodeURIComponent,
    JSON,
    Map,
    ...extra,
  };
  runInNewContext(`${ESC}\nwindow.esc = esc; window.escAttr = escAttr;`, sandbox);
  sandbox.esc = win.esc;
  sandbox.escAttr = win.escAttr;
  runInNewContext(SRC, sandbox);
  return { win, els };
}

describe("the page redraw after the KEV rows arrive", () => {
  const MATCH = { eventId: "e9", cves: [{ cveID: "CVE-2021-26855", knownRansomware: true, note: "n" }] };
  function redraws() {
    let rows: unknown[] = [];
    let sigmaMatches: unknown[] = [];
    const answer = async () => ({
      ok: true,
      json: async () => ({ catalogLoaded: true, rows, sigmaMatches }),
    });
    let count = 0;
    const page = load([], answer, [], {
      DfirState: { lastState: () => ({ caseId: "c1" }) },
      render: () => (count += 1),
    });
    return async (r: unknown[], m: unknown[] = [], caseId = "c1") => {
      rows = r;
      sigmaMatches = m;
      page.els.caseId.value = caseId;
      const before = count;
      await (page.win.renderKevEntryPoints as () => Promise<void>)();
      return count - before;
    };
  }

  it("does not redraw a case that has no KEV note to show", async () => {
    const read = redraws();
    expect(await read([])).toBe(0);
    expect(await read([], [], "c2")).toBe(0);
  });

  it("redraws when notes appear, change or go away", async () => {
    const read = redraws();
    expect(await read([ROW])).toBe(1);
    expect(await read([ROW])).toBe(0);
    expect(await read([ROW], [MATCH])).toBe(1);
    expect(await read([])).toBe(1);
    expect(await read([], [MATCH])).toBe(1);
  });

  it("does not redraw an empty case opened after one with notes, whose rows never showed them", async () => {
    const read = redraws();
    expect(await read([ROW])).toBe(1);
    expect(await read([], [], "c2")).toBe(0);
  });
});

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

// #3601: a CVE a matched Sigma rule names that is on KEV — a KEV match, kept visually apart from the
// unverified entry-point candidates above.
const NOTE =
  'associated with Sigma rule "Exchange <b>ProxyLogon</b>" matched in this case — may indicate an exploitation attempt; the match alone does not show which CVE was attempted or that it succeeded';
const MATCH = {
  eventId: "s1",
  cves: [
    { cveID: "CVE-2021-26855", knownRansomware: true, note: NOTE },
    { cveID: "CVE-2021-26858", knownRansomware: false, note: NOTE },
  ],
};

type Fn = (e: { id: string }) => string;

describe("on CISA KEV beside a Sigma rule's CVEs (#3601)", () => {
  it("notes each KEV-listed rule CVE in the event's details, escaped, with ransomware and the caveat", async () => {
    const { win } = load([], undefined, [MATCH]);
    await (win.renderKevEntryPoints as () => Promise<void>)();
    const note = (win.kevMatchNoteHtml as Fn)({ id: "s1" });
    expect(note).toContain('class="kev-match-note"');
    expect(note).toContain("CVE-2021-26855 on CISA KEV (ransomware: known)");
    expect(note).toContain("CVE-2021-26858 on CISA KEV");
    expect(note).not.toContain("CVE-2021-26858 on CISA KEV (ransomware");
    expect(note).toContain("may indicate an exploitation attempt");
    expect(note).toContain("&lt;b&gt;ProxyLogon&lt;/b&gt;");
    expect(note).not.toContain("<b>");
    expect(note).not.toContain("kep-note");
    expect((win.kevMatchNoteHtml as Fn)({ id: "other" })).toBe("");
  });

  it("puts a small KEV badge on the row, with the CVEs in its tooltip", async () => {
    const { win } = load([], undefined, [MATCH]);
    await (win.renderKevEntryPoints as () => Promise<void>)();
    const badge = (win.kevMatchBadgeHtml as Fn)({ id: "s1" });
    expect(badge).toContain('class="ev-badge-kev"');
    expect(badge).toContain(">KEV<");
    expect(badge).toContain("CVE-2021-26855 (ransomware: known), CVE-2021-26858");
    expect((win.kevMatchBadgeHtml as Fn)({ id: "other" })).toBe("");
  });

  it("a Sigma-only response keeps the Possible Entry Points panel closed", async () => {
    const { win, els } = load([], undefined, [MATCH]);
    await (win.renderKevEntryPoints as () => Promise<void>)();
    expect(els["sec-kev-entry-points"].dataset.gateOpen).toBe("");
  });

  it("an entry-point candidate event gets no KEV badge and no on-CISA-KEV note", async () => {
    const { win } = load([ROW], undefined, [MATCH]);
    await (win.renderKevEntryPoints as () => Promise<void>)();
    expect((win.kevEntryNoteHtml as Fn)({ id: "e1" })).toContain("candidates to verify");
    expect((win.kevMatchBadgeHtml as Fn)({ id: "e1" })).toBe("");
    expect((win.kevMatchNoteHtml as Fn)({ id: "e1" })).toBe("");
  });

  it("shows nothing for the case being opened while its response is pending", async () => {
    let calls = 0;
    let release: () => void = () => undefined;
    const gate = new Promise<void>((r) => (release = r));
    const { win, els } = load([], async () => {
      calls++;
      if (calls > 1) await gate;
      return { ok: true, json: async () => ({ catalogLoaded: true, rows: [ROW], sigmaMatches: [MATCH] }) };
    });
    await (win.renderKevEntryPoints as () => Promise<void>)();
    expect((win.kevMatchBadgeHtml as Fn)({ id: "s1" })).toContain("KEV");
    els.caseId.value = "c2";
    const pending = (win.renderKevEntryPoints as () => Promise<void>)();
    expect((win.kevMatchBadgeHtml as Fn)({ id: "s1" })).toBe("");
    expect((win.kevMatchNoteHtml as Fn)({ id: "s1" })).toBe("");
    expect((win.kevEntryNoteHtml as Fn)({ id: "e1" })).toBe("");
    release();
    await pending;
    expect((win.kevMatchBadgeHtml as Fn)({ id: "s1" })).toContain("KEV");
  });
});
