import { readFile } from "node:fs/promises";
import { describe, expect, it, vi } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// The second-look control (#1554), driven the way the browser drives it.
//
// Second look used to run itself after every synthesis and write rows into the forensic record
// unasked. The record is the product, so what enters it is the analyst's decision. This suite pins
// the three things that decision needs to be a real one:
//
//   1. THE PREVIEW ARRIVES BEFORE THE PRESS. It costs nothing, so making the analyst press the
//      button to find out what the button would do is a worse trade than telling them.
//   2. THE RESULT IS STATED IN THE ANALYST'S TERMS — rows promoted, repeats held back and still
//      searchable, questions that found nothing and became leads, and whether the conclusions moved.
//   3. THE BUSY FLAG COMES OFF ON EVERY PATH. A cancelled or errored load that leaves an in-flight
//      flag on wedges the control for the rest of the session; this codebase has shipped that bug.

interface Api {
  loadSecondLookPreview(caseId: string): Promise<void>;
  runSecondLook(): Promise<void> | undefined;
  initSecondLook(): void;
  scheduleSecondLookReload(caseId: string): void;
}

interface Deferred {
  url: string;
  method: string;
  body: string;
  resolve(body: unknown, init?: { ok?: boolean; status?: number }): void;
  reject(err: Error): void;
}

interface FakeEl {
  id: string;
  value: string;
  textContent: string;
  innerHTML: string;
  checked: boolean;
  disabled: boolean;
  title: string;
  dataset: Record<string, string>;
  style: Record<string, string>;
  addEventListener(type: string, fn: (e: unknown) => void): void;
  click(): void;
  focus(): void;
  classList: { remove(c: string): void };
  scrollIntoView(o?: unknown): void;
}

function harness(extraGlobals: Record<string, unknown> = {}) {
  const pending: Deferred[] = [];
  const els = new Map<string, FakeEl>();
  const el = (id: string): FakeEl => {
    let cur = els.get(id);
    if (!cur) {
      const handlers: Record<string, ((e: unknown) => void)[]> = {};
      cur = {
        id,
        value: "",
        textContent: "",
        innerHTML: "",
        checked: true,
        disabled: false,
        title: "",
        dataset: {},
        style: {},
        addEventListener: (type, fn) => {
          (handlers[type] ||= []).push(fn);
        },
        click: () => (handlers.click || []).forEach((f) => f({ stopPropagation: () => {} })),
        focus: () => {},
        classList: { remove: () => {} },
        scrollIntoView: () => {},
      };
      els.set(id, cur);
    }
    return cur;
  };
  // loadSynthMeta lives in another module now (js/dashboard-narrative.js), so the call across the
  // seam is what this harness records. Before the panel moved it was the same file and the fetch
  // it makes was observable in `pending`; the behaviour under test is unchanged — a run that lands
  // refreshes the synthesis strip — only who owns the strip has.
  const synthMetaCalls: string[] = [];
  const globals = {
    document: { getElementById: (id: string) => el(id), addEventListener: () => {} },
    fetch: (url: string, init?: { method?: string; body?: string }) =>
      new Promise((res, rej) => {
        pending.push({
          url,
          method: init?.method || "GET",
          body: init?.body || "",
          resolve: (body, i = {}) =>
            res({ ok: i.ok ?? true, status: i.status ?? 200, json: () => Promise.resolve(body) }),
          reject: rej,
        });
      }),
    loadSynthMeta: (caseId: string) => {
      synthMetaCalls.push(caseId);
    },
    markSectionRevealed: () => {},
    // Late-bound so vi.useFakeTimers() installed after the harness is built still applies.
    setTimeout: (fn: () => void, ms: number) => setTimeout(fn, ms),
    clearTimeout: (t: ReturnType<typeof setTimeout>) => clearTimeout(t),
    ...extraGlobals,
  };
  const api = loadDashboardModule<Api>("dashboard-second-look.js", ["dashboard-escape.js"], globals);
  return { api, pending, el, synthMetaCalls };
}

const FULL_PREVIEW = {
  configured: true,
  questions: 7,
  hypotheses: 3,
  iocs: 12,
  modelRequests: 4,
  requests: 26,
  wouldPromote: 140,
  leads: ["dns cache for evil.example.com", "srum for the 3rd"],
  truncated: false,
  shapeHeld: 38,
};

/** Let every queued microtask settle — the module chains .then/.finally several deep. */
const settle = () => new Promise((r) => setTimeout(r, 0));

async function withPreview(preview: unknown = FULL_PREVIEW, extraGlobals: Record<string, unknown> = {}) {
  const h = harness(extraGlobals);
  h.api.initSecondLook();
  const load = h.api.loadSecondLookPreview("case-1");
  h.pending.shift()!.resolve(preview);
  await load;
  await settle();
  return h;
}

describe("the preview, before anything is pressed", () => {
  it("is fetched when the case loads, and asks the server to measure, not to run", async () => {
    const h = harness();
    h.api.initSecondLook();
    void h.api.loadSecondLookPreview("case-1");
    expect(h.pending).toHaveLength(1);
    expect(h.pending[0].url).toBe("/cases/case-1/second-look/preview");
    expect(h.pending[0].method).toBe("GET");
  });

  it("says what would be searched and roughly how much would land in the record", async () => {
    const h = await withPreview();
    const html = h.el("secondLookPreview").innerHTML;
    expect(html).toContain("7 open questions");
    expect(html).toContain("3 hypotheses");
    expect(html).toContain("12 IOCs");
    expect(html).toContain("4 evidence requests from the model");
    expect(html).toContain("26 searches in all");
    expect(html).toContain("About 140 rows");
    expect(html).toContain("written into this case's forensic timeline");
  });

  it("names the repeats it would hold back, and says they stay searchable", async () => {
    const html = (await withPreview()).el("secondLookPreview").innerHTML;
    expect(html).toContain("38 further rows are repeats");
    expect(html).toContain("They stay searchable in the archive");
  });

  it("says which searches would find nothing, and that those become leads", async () => {
    const html = (await withPreview()).el("secondLookPreview").innerHTML;
    expect(html).toContain("recorded as a collection lead");
  });

  it("warns when one sweep cannot read every matching row", async () => {
    const html = (await withPreview({ ...FULL_PREVIEW, truncated: true })).el("secondLookPreview").innerHTML;
    expect(html).toContain("not full coverage of the archive");
  });

  // #3290: a window larger than one sweep reads makes "found nothing" mean "nothing in the rows read".
  it("says how much of the case window it read when it could not read all of it", async () => {
    const cut = { ...FULL_PREVIEW, searchedRows: 100_000, windowRows: 240_000 };
    const html = (await withPreview(cut)).el("secondLookPreview").innerHTML;
    expect(html).toContain("Searched only the first");
    expect(html).toContain(`${(100_000).toLocaleString()} of ${(240_000).toLocaleString()}`);
    const whole = { ...FULL_PREVIEW, searchedRows: 900, windowRows: 900 };
    expect((await withPreview(whole)).el("secondLookPreview").innerHTML).not.toContain(
      "Searched only the first",
    );
  });

  it("offers no button on a case with nothing to look for", async () => {
    const h = await withPreview({
      configured: true,
      questions: 0,
      hypotheses: 0,
      iocs: 0,
      modelRequests: 0,
      requests: 0,
    });
    expect(h.el("secondLookPreview").innerHTML).toContain("Nothing to look for yet");
    expect(h.el("secondLookRunBtn").disabled).toBe(true);
  });

  // A 501 IS an answer, not a request failure the analyst can do nothing with.
  it("turns a 501 into the reason, in the panel, with the button off", async () => {
    const h = harness();
    h.api.initSecondLook();
    const load = h.api.loadSecondLookPreview("case-1");
    h.pending
      .shift()!
      .resolve({ error: "No super-timeline archive for this case." }, { ok: false, status: 501 });
    await load;
    await settle();
    expect(h.el("secondLookPreview").innerHTML).toContain("No super-timeline archive for this case.");
    expect(h.el("secondLookRunBtn").disabled).toBe(true);
  });

  it("does not claim the archive is empty when it simply could not measure", async () => {
    const h = harness();
    h.api.initSecondLook();
    const load = h.api.loadSecondLookPreview("case-1");
    h.pending.shift()!.reject(new Error("network down"));
    await load;
    await settle();
    const html = h.el("secondLookPreview").innerHTML;
    expect(html).toContain("Could not measure");
    expect(html).toContain("Nothing here says the archive holds no answers");
  });
});

describe("the re-synthesis opt-out", () => {
  it("is on by default, and the request says so", async () => {
    const h = await withPreview();
    expect(h.el("secondLookResynth").checked).toBe(true);
    void h.api.runSecondLook();
    const req = h.pending.shift()!;
    expect(req.url).toBe("/cases/case-1/second-look");
    expect(req.method).toBe("POST");
    expect(JSON.parse(req.body)).toEqual({ resynthesize: true });
  });

  it("is a visible checkbox, not a hidden default", async () => {
    const html = await readFile(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
    expect(html).toContain('id="secondLookResynth" checked');
    expect(html).toContain("Re-synthesise afterwards");
  });

  it("sends false when the analyst unticks it", async () => {
    const h = await withPreview();
    h.el("secondLookResynth").checked = false;
    void h.api.runSecondLook();
    expect(JSON.parse(h.pending.shift()!.body)).toEqual({ resynthesize: false });
  });

  it("says plainly that skipping it leaves the conclusions behind the record", async () => {
    const h = await withPreview();
    const run = h.api.runSecondLook();
    h.pending.shift()!.resolve({ promoted: 9, leads: [], summary: "", resynthesized: false, shapeCapped: 0 });
    await run;
    await settle();
    const html = h.el("secondLookResult").innerHTML;
    expect(html).toContain("conclusions were NOT written again");
    expect(html).toContain("still the ones from before these rows arrived");
  });
});

describe("what the run reports afterwards", () => {
  async function ran(body: Record<string, unknown>) {
    const h = await withPreview();
    const run = h.api.runSecondLook();
    h.pending.shift()!.resolve(body);
    await run;
    await settle();
    return h;
  }

  it("counts the rows promoted, the repeats held back and the questions that found nothing", async () => {
    const h = await ran({
      promoted: 142,
      shapeCapped: 38,
      leads: ["dns cache", "srum", "prefetch"],
      summary: "26 searches, 142 rows promoted",
      resynthesized: true,
      truncated: false,
    });
    const html = h.el("secondLookResult").innerHTML;
    expect(html).toContain("142 rows");
    expect(html).toContain("38 repeat rows were held back");
    expect(html).toContain("still in the archive and still searchable there");
    expect(html).toContain("3 searches found no matching rows");
    expect(html).toContain("recorded as a collection lead, listed below");
    expect(html).toContain("conclusions were written again");
  });

  it("says so when nothing matched, rather than showing an empty panel", async () => {
    const h = await ran({ promoted: 0, shapeCapped: 0, leads: [], summary: "", resynthesized: true });
    expect(h.el("secondLookResult").innerHTML).toContain("no row was written into the forensic timeline");
  });

  it("escapes every string the server sends — they are built from the host's own text", async () => {
    const h = await ran({
      promoted: 1,
      shapeCapped: 0,
      leads: ['<img src=x onerror="alert(1)">'],
      summary: "<script>alert(2)</script>",
      resynthesized: true,
    });
    const html = h.el("secondLookResult").innerHTML;
    expect(html).not.toContain("<img src=x");
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;script&gt;");
  });

  // Bug #7: with no AI provider the route refuses the default run BEFORE the sweep. Nothing
  // changed, so the reason alone is the answer — and it names the opt-out the analyst can use.
  it("shows a 501 refusal as the server's reason, with the opt-out usable", async () => {
    const h = await withPreview();
    const run = h.api.runSecondLook();
    const reason =
      'Re-synthesis needs an AI provider. Untick "Re-synthesise afterwards" to promote the rows only.';
    h.pending.shift()!.resolve({ error: reason }, { ok: false, status: 501 });
    await run;
    await settle();
    expect(h.el("secondLookStatus").textContent).toBe(reason);
    expect(h.el("secondLookResynth").disabled).toBe(false);
    expect(h.el("secondLookRunBtn").disabled).toBe(false);
  });

  it("surfaces a refusal as a reason, not as silence", async () => {
    const h = await withPreview();
    const run = h.api.runSecondLook();
    h.pending.shift()!.resolve({ error: "budget exceeded" }, { ok: false, status: 402 });
    await run;
    await settle();
    expect(h.el("secondLookStatus").textContent).toContain("budget exceeded");
    expect(h.el("secondLookRunBtn").disabled, "and the control is usable again").toBe(false);
  });
});

describe("the busy flag", () => {
  it("blocks a second press while a run is in flight", async () => {
    const h = await withPreview();
    void h.api.runSecondLook();
    expect(h.pending).toHaveLength(1);
    expect(h.el("secondLookRunBtn").disabled).toBe(true);
    // The flag is the lock, not the `disabled` attribute: forcing the attribute off must not let a
    // second run start.
    h.el("secondLookRunBtn").disabled = false;
    void h.api.runSecondLook();
    expect(h.pending, "a second run started while the first was still going").toHaveLength(1);
  });

  it("comes off when the request rejects — the wedge this codebase has shipped before", async () => {
    const h = await withPreview();
    const run = h.api.runSecondLook();
    h.pending.shift()!.reject(new Error("socket hang up"));
    await run;
    await settle();
    expect(h.el("secondLookRunBtn").disabled).toBe(false);
    expect(h.el("secondLookStatus").textContent).toContain("socket hang up");
    // And the control really works again, not merely looks enabled.
    void h.api.runSecondLook();
    expect(h.pending.some((p) => p.method === "POST")).toBe(true);
  });

  it("comes off when the analyst switches case mid-run, and the old run cannot re-lock it", async () => {
    const h = await withPreview();
    const run = h.api.runSecondLook();
    const inFlight = h.pending.shift()!;
    // The analyst moves on. The new case's preview is now the one in flight.
    const load = h.api.loadSecondLookPreview("case-2");
    expect(h.el("secondLookRunBtn").disabled).toBe(true); // still measuring case-2
    h.pending.shift()!.resolve(FULL_PREVIEW);
    await load;
    await settle();
    expect(h.el("secondLookRunBtn").disabled).toBe(false);
    // The abandoned run answers late. It must not paint case-1's result onto case-2, and must not
    // clear a flag it no longer owns.
    inFlight.resolve({ promoted: 999, shapeCapped: 0, leads: [], summary: "", resynthesized: true });
    await run;
    await settle();
    expect(h.el("secondLookResult").innerHTML).not.toContain("999");
    expect(h.el("secondLookRunBtn").disabled).toBe(false);
  });

  it("refreshes the synthesis strip and re-costs the preview once a run lands", async () => {
    const h = await withPreview();
    const run = h.api.runSecondLook();
    h.pending.shift()!.resolve({ promoted: 4, shapeCapped: 0, leads: [], summary: "", resynthesized: true });
    await run;
    await settle();
    // The strip is another module's now, so the refresh is a call across the seam rather than a
    // fetch this module makes. Rows are in the case either way, and both figures are stale.
    expect(h.synthMetaCalls).toContain("case-1");
    expect(h.pending.map((p) => p.url)).toContain("/cases/case-1/second-look/preview");
  });
});

// #2425: Second Look is cancellable, and a run can stop after it promoted rows. The panel must not
// call that "did not run": the rows are in the case and only the re-synthesis is missing.
describe("a run that stopped part-way (#2425)", () => {
  it("shows a cancel as the server's own words", async () => {
    const h = await withPreview();
    const run = h.api.runSecondLook();
    const msg = "second look cancelled — nothing was promoted";
    h.pending.shift()!.resolve({ error: msg, promoted: 0 }, { ok: false, status: 499 });
    await run;
    await settle();
    expect(h.el("secondLookStatus").textContent).toBe(msg);
    expect(h.el("secondLookRunBtn").disabled).toBe(false);
    expect(h.synthMetaCalls, "nothing changed, so nothing is refreshed").toEqual([]);
  });

  it("says rows were promoted when the re-synthesis failed after them, and refreshes", async () => {
    const h = await withPreview();
    const run = h.api.runSecondLook();
    h.pending.shift()!.resolve({ error: "provider down", promoted: 3 }, { ok: false, status: 500 });
    await run;
    await settle();
    const text = h.el("secondLookStatus").textContent;
    expect(text).toContain("promoted 3 raw event(s)");
    expect(text).toContain("provider down");
    expect(text).not.toContain("did not run");
    expect(h.synthMetaCalls).toContain("case-1");
    const remeasure = h.pending.find((p) => p.url === "/cases/case-1/second-look/preview")!;
    remeasure.resolve(FULL_PREVIEW);
    await settle();
    expect(h.el("secondLookStatus").textContent, "the re-measure keeps the message").toContain(
      "promoted 3 raw event(s)",
    );
  });
});

// #2833: the re-synthesis inherits the two analyst gates, and they fire AFTER the sweep wrote its
// rows. "On hold" alone then hides a change to the evidence record. The hold sentences belong to
// other modules (and may be reworded there), so they are stubbed here and the assertions build on
// the stub's output — only the promoted clause and the refresh are this panel's.
describe("a run held for an analyst decision after it promoted rows (#2833)", () => {
  const HOST_CODE = "host_merge_decision_required";
  const PRESIDIO_CODE = "presidio_approval_required";
  const HOST_HOLD = "Second look on hold — 1 possible duplicate host awaiting a merge decision. Decide it.";
  const PRESIDIO_HOLD = "Second look held for Presidio approval — review in Anonymization";
  const gates = {
    hostMergeHold: (status: number, body: { error?: string } | null) =>
      status === 409 && body?.error === HOST_CODE,
    hostMergeHoldText: () => HOST_HOLD,
    presidioHold: (status: number, body: { error?: string } | null) =>
      status === 409 && body?.error === PRESIDIO_CODE,
    presidioHoldText: () => PRESIDIO_HOLD,
  };
  const PAIRS = [{ canonical: "ws-01.lab.example", other: "ws-01", reason: "shortname-fqdn" }];

  async function held(body: unknown) {
    const h = await withPreview(FULL_PREVIEW, gates);
    const run = h.api.runSecondLook();
    h.pending.shift()!.resolve(body, { ok: false, status: 409 });
    await run;
    await settle();
    return h;
  }

  it("says how many rows the duplicate-host hold left promoted, and refreshes", async () => {
    const h = await held({ error: HOST_CODE, pairs: PAIRS, promoted: 3 });
    const text = h.el("secondLookStatus").textContent;
    expect(text.startsWith(HOST_HOLD)).toBe(true);
    expect(text).toContain("3 raw event(s) were already promoted");
    expect(text).toContain("out of date");
    expect(text).toMatch(/re-synthesise after you decide/i);
    expect(text).not.toContain(HOST_CODE);
    expect(text).not.toContain("did not run");
    expect(h.synthMetaCalls).toContain("case-1");
    const remeasure = h.pending.find((p) => p.url === "/cases/case-1/second-look/preview")!;
    expect(remeasure, "the preview is re-measured").toBeTruthy();
    remeasure.resolve(FULL_PREVIEW);
    await settle();
    expect(h.el("secondLookStatus").textContent, "the re-measure keeps the message").toBe(text);
    expect(h.el("secondLookRunBtn").disabled).toBe(false);
  });

  it.each([
    ["no count", { error: HOST_CODE, pairs: PAIRS }],
    ["a zero count", { error: HOST_CODE, pairs: PAIRS, promoted: 0 }],
    ["a negative count", { error: HOST_CODE, pairs: PAIRS, promoted: -4 }],
    ["a fractional count", { error: HOST_CODE, pairs: PAIRS, promoted: 2.5 }],
    ["a count that is not a number", { error: HOST_CODE, pairs: PAIRS, promoted: "<img src=x onerror=1>" }],
  ])("keeps today's hold sentence and refreshes nothing with %s", async (_name, body) => {
    const h = await held(body);
    expect(h.el("secondLookStatus").textContent).toBe(HOST_HOLD);
    expect(h.synthMetaCalls, "nothing is known to have changed").toEqual([]);
    expect(h.pending.map((p) => p.url)).not.toContain("/cases/case-1/second-look/preview");
  });

  it("says the same for a Presidio hold, and refreshes", async () => {
    const h = await held({ error: PRESIDIO_CODE, findings: [], promoted: 3 });
    const text = h.el("secondLookStatus").textContent;
    expect(text.startsWith(`${PRESIDIO_HOLD}. `)).toBe(true);
    expect(text).toContain("3 raw event(s) were already promoted");
    expect(text).toMatch(/re-synthesise after you decide/i);
    expect(text).not.toContain(PRESIDIO_CODE);
    expect(h.synthMetaCalls).toContain("case-1");
    expect(h.pending.map((p) => p.url)).toContain("/cases/case-1/second-look/preview");
  });

  it("keeps today's Presidio sentence when nothing was promoted", async () => {
    const h = await held({ error: PRESIDIO_CODE, findings: [] });
    expect(h.el("secondLookStatus").textContent).toBe(PRESIDIO_HOLD);
    expect(h.synthMetaCalls).toEqual([]);
  });
});

// WHERE IT LIVES CHANGED, AND THAT IS THE POINT.
//
// It was a card inside the findings panel, under the synthesis strip. The analyst could not find it
// — twice. It is a panel of its own now, beside Missed Evidence Review, which is its peer: both
// read the raw archive, both write to the forensic record. The synthesis strip keeps its one-line
// summary of the last sweep, because that line is synthesis metadata, not the control.
describe("where the panel lives", () => {
  it("is a section of its own, next to Missed Evidence Review", async () => {
    const html = await readFile(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
    const panel = html.slice(html.indexOf('id="sec-second-look"'), html.indexOf('id="sec-notebook"'));
    expect(panel).toContain('id="secondLookCard"');
    expect(panel).toContain('id="secondLookRunBtn"');
    expect(panel).toContain('id="secondLookResynth"');
    expect(panel).toContain('id="secondLookStatus"');
    expect(panel).toContain('id="secondLookResult"');
    // Adjacency, not a coincidence of ordering: sec-jev-review is the section directly above it.
    expect(html.indexOf('id="sec-jev-review"')).toBeLessThan(html.indexOf('id="sec-second-look"'));
    // And it is gone from the findings card it used to sit in.
    const findings = html.slice(html.indexOf('id="sec-findings"'), html.indexOf('id="sec-deep-pass"'));
    expect(findings).not.toContain('id="secondLookCard"');
  });

  // The strip's summary of the last sweep is synthesis metadata and stays with the other synthesis
  // facts. The control is the only thing that moved.
  it("leaves the synthesis strip's own second-look line where it was", async () => {
    const narrative = await readFile(
      new URL("../../../public/js/dashboard-narrative.js", import.meta.url),
      "utf8",
    );
    expect(narrative).toContain("m.secondLook");
    expect(narrative).toContain("raw event(s) promoted");
    // …and nothing of the control came with it.
    expect(narrative).not.toContain("secondLookRunBtn");
    expect(narrative).not.toContain("runSecondLook");
  });

  it("is registered everywhere a panel has to be, or it is invisible for the analyst", async () => {
    const html = await readFile(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
    // SECTION_DEFS drives both the left nav and the section-visibility editor in Settings.
    expect(html).toContain('{ id: "sec-second-look", label: "Second Look" }');
    // The page's initializer fan-out, guarded the way every other module's is.
    expect(html).toContain('if (typeof initSecondLook === "function") initSecondLook();');
    expect(html).toContain('<script src="/js/dashboard-second-look.js"></script>');
  });

  it("uses inline markup for every question — a browser modal blocks the harness", async () => {
    const src = await readFile(
      new URL("../../../public/js/dashboard-second-look.js", import.meta.url),
      "utf8",
    );
    const code = src
      .split("\n")
      .filter((l) => !l.trim().startsWith("//"))
      .join("\n");
    expect(code).not.toMatch(/\bconfirm\s*\(/);
    expect(code).not.toMatch(/\balert\s*\(/);
  });

  it("is reachable from the command palette", async () => {
    const reg = await readFile(
      new URL("../../../public/js/dashboard-palette-registry.js", import.meta.url),
      "utf8",
    );
    expect(reg).toContain('btn: "secondLookRunBtn"');
    expect(reg, "and the toolbar button that opens the panel").toContain('btn: "secondLookBtn"');
  });

  // The toolbar button OPENS the panel. It never starts the sweep, and it now points at the panel's
  // own section rather than at the findings card.
  it("is opened by the toolbar button, which starts nothing", async () => {
    const src = await readFile(
      new URL("../../../public/js/dashboard-second-look.js", import.meta.url),
      "utf8",
    );
    const reveal = src.slice(
      src.indexOf("function revealSecondLook()"),
      src.indexOf("function initSecondLook()"),
    );
    expect(reveal).toContain('getElementById("sec-second-look")');
    expect(reveal).toContain('markSectionRevealed("sec-second-look")');
    expect(reveal, "the reveal must not run the sweep").not.toContain("runSecondLook(");
    expect(src).toContain(
      'document.getElementById("secondLookBtn")?.addEventListener("click", revealSecondLook)',
    );
  });

  it("is measured on case connect by the panel-loader fan-out", async () => {
    const connect = await readFile(
      new URL("../../../public/js/dashboard-case-connect.js", import.meta.url),
      "utf8",
    );
    expect(connect).toContain('["secondLook", () => loadSecondLookPreview(caseId)]');
  });
});

// #2622 — the card measured the case once, on connect, and never again. A case connected before
// synthesis kept "Nothing to look for yet" while the server held questions and hypotheses.
describe("the preview after the record changes (#2622)", () => {
  const EMPTY = { ...FULL_PREVIEW, questions: 0, hypotheses: 0, iocs: 0, modelRequests: 0, requests: 0 };

  it("re-measures when the toolbar button reveals the panel", async () => {
    const h = await withPreview(EMPTY);
    expect(h.el("secondLookPreview").innerHTML).toContain("Nothing to look for yet");
    h.el("secondLookBtn").click();
    expect(h.pending).toHaveLength(1);
    expect(h.pending[0].url).toBe("/cases/case-1/second-look/preview");
    // The old numbers stay up until the new ones land: no spinner flash.
    expect(h.el("secondLookPreview").innerHTML).toContain("Nothing to look for yet");
    h.pending.shift()!.resolve(FULL_PREVIEW);
    await settle();
    const html = h.el("secondLookPreview").innerHTML;
    expect(html).toContain("7 open questions");
    expect(html).not.toContain("Nothing to look for yet");
  });

  it("does not re-measure on reveal while a run is in flight, and keeps a failed run's message", async () => {
    const h = await withPreview();
    const run = h.api.runSecondLook();
    h.pending.shift()!.reject(new Error("socket hang up"));
    await run;
    await settle();
    const msg = h.el("secondLookStatus").textContent;
    expect(msg).toContain("socket hang up");
    h.el("secondLookBtn").click();
    h.pending.shift()!.resolve(FULL_PREVIEW);
    await settle();
    expect(h.el("secondLookStatus").textContent, "the re-measure keeps the message").toBe(msg);

    void h.api.runSecondLook();
    expect(h.pending).toHaveLength(1);
    h.el("secondLookBtn").click();
    expect(h.pending, "no extra fetch while a run is in flight").toHaveLength(1);
  });

  it("debounces the re-measure on a state push to one fetch after 800 ms", async () => {
    const h = await withPreview(EMPTY);
    vi.useFakeTimers();
    try {
      h.api.scheduleSecondLookReload("case-1");
      h.api.scheduleSecondLookReload("case-1");
      vi.advanceTimersByTime(799);
      expect(h.pending).toHaveLength(0);
      vi.advanceTimersByTime(1);
      expect(h.pending).toHaveLength(1);
      expect(h.el("secondLookPreview").innerHTML, "old preview stays while pending").toContain(
        "Nothing to look for yet",
      );
    } finally {
      vi.useRealTimers();
    }
    h.pending.shift()!.resolve(FULL_PREVIEW);
    await settle();
    expect(h.el("secondLookPreview").innerHTML).toContain("7 open questions");
  });

  it("skips the state-push re-measure while a run is in flight or for another case", async () => {
    const h = await withPreview();
    vi.useFakeTimers();
    try {
      h.api.scheduleSecondLookReload("case-2");
      vi.advanceTimersByTime(1000);
      expect(h.pending).toHaveLength(0);
      void h.api.runSecondLook();
      expect(h.pending).toHaveLength(1);
      h.api.scheduleSecondLookReload("case-1");
      vi.advanceTimersByTime(1000);
      expect(h.pending, "only the run itself is in flight").toHaveLength(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it("is wired to the live state push in the case-connect handler", async () => {
    const connect = await readFile(
      new URL("../../../public/js/dashboard-case-connect.js", import.meta.url),
      "utf8",
    );
    const state = connect.slice(
      connect.indexOf('msg.type === "state"'),
      connect.indexOf("second_opinion_changed"),
    );
    expect(state).toContain("scheduleSecondLookReload(caseId)");
  });
});

// #3351: every preview reads the whole case window on the server (up to 100k archive rows). The card
// asks one at a time, and not at all while the analyst cannot see it.
describe("the preview's cost while the case is busy (#3351)", () => {
  it("keeps one re-measure in flight and queues at most one more behind it", async () => {
    const h = await withPreview();
    vi.useFakeTimers();
    try {
      h.api.scheduleSecondLookReload("case-1");
      vi.advanceTimersByTime(800);
      expect(h.pending).toHaveLength(1);
      // Two more pushes land while that one is out: no request beside it.
      h.api.scheduleSecondLookReload("case-1");
      vi.advanceTimersByTime(800);
      h.api.scheduleSecondLookReload("case-1");
      vi.advanceTimersByTime(800);
      expect(h.pending, "nothing beside the one in flight").toHaveLength(1);
    } finally {
      vi.useRealTimers();
    }
    h.pending.shift()!.resolve(FULL_PREVIEW);
    await settle();
    expect(h.pending, "exactly one more once it answers").toHaveLength(1);
    h.pending.shift()!.resolve(FULL_PREVIEW);
    await settle();
    expect(h.pending, "and no third").toHaveLength(0);
  });

  it("does not let a superseded answer fire the queued re-measure", async () => {
    const h = await withPreview();
    vi.useFakeTimers();
    try {
      h.api.scheduleSecondLookReload("case-1");
      vi.advanceTimersByTime(800);
      h.api.scheduleSecondLookReload("case-1");
      vi.advanceTimersByTime(800);
    } finally {
      vi.useRealTimers();
    }
    expect(h.pending).toHaveLength(1);
    const old = h.pending.shift()!;
    void h.api.loadSecondLookPreview("case-2"); // a case switch supersedes it
    expect(h.pending).toHaveLength(1);
    old.resolve(FULL_PREVIEW);
    await settle();
    expect(h.pending, "the old answer queued nothing for the new case").toHaveLength(1);
    expect(h.pending[0].url).toBe("/cases/case-2/second-look/preview");
  });

  function hiddenHarness() {
    const vis = { shown: false };
    const leads: string[] = [];
    const shownHooks: (() => void)[] = [];
    const resets: ((c: string | null) => void)[] = [];
    const h = harness({
      isSectionVisible: (id: string) => id !== "sec-second-look" || vis.shown,
      loadSectionsVis: () => ({}),
      isSectionRevealed: () => false,
      loadSecondLookLeads: (caseId: string) => {
        leads.push(caseId);
      },
      DfirPanelDefer: {
        onReset: (fn: (c: string | null) => void) => resets.push(fn),
        onShown: (fn: () => void) => shownHooks.push(fn),
      },
    });
    h.api.initSecondLook();
    const show = () => {
      vis.shown = true;
      shownHooks.forEach((fn) => fn());
    };
    return { ...h, vis, leads, show, resets };
  }

  it("loads the leads but no preview while the section is hidden, and measures once when shown", async () => {
    const h = hiddenHarness();
    await h.api.loadSecondLookPreview("case-1");
    expect(h.pending, "no whole-window read for a hidden card").toHaveLength(0);
    expect(h.leads).toEqual(["case-1"]);
    vi.useFakeTimers();
    try {
      h.api.scheduleSecondLookReload("case-1");
      vi.advanceTimersByTime(800);
    } finally {
      vi.useRealTimers();
    }
    expect(h.pending, "a state push while hidden reads nothing either").toHaveLength(0);
    expect(h.leads, "but the leads still refresh").toEqual(["case-1", "case-1"]);

    h.show();
    h.show(); // every repaint calls the hook; only the first one measures
    expect(h.pending).toHaveLength(1);
    expect(h.pending[0].url).toBe("/cases/case-1/second-look/preview");
    h.pending.shift()!.resolve(FULL_PREVIEW);
    await settle();
    expect(h.el("secondLookPreview").innerHTML).toContain("7 open questions");
    h.show();
    expect(h.pending, "shown and up to date: nothing more").toHaveLength(0);
  });

  it("still runs the case-switch reset while hidden", async () => {
    const h = hiddenHarness();
    h.vis.shown = true;
    const load = h.api.loadSecondLookPreview("case-1");
    h.pending.shift()!.resolve(FULL_PREVIEW);
    await load;
    await settle();
    void h.api.runSecondLook();
    expect(h.pending).toHaveLength(1);
    const run = h.pending.shift()!;
    h.vis.shown = false;
    await h.api.loadSecondLookPreview("case-2");
    expect(h.pending, "hidden: no preview for case-2").toHaveLength(0);
    expect(h.leads).toContain("case-2");
    run.resolve({
      promoted: 3,
      leads: [],
      summary: "s",
      resynthesized: true,
      shapeCapped: 0,
      truncated: false,
    });
    await settle();
    // The old case's run cannot paint on case-2, nor leave the button locked.
    expect(h.el("secondLookStatus").textContent).not.toContain("3");
    expect(h.pending, "its landing re-measures nothing for a hidden card").toHaveLength(0);
    h.show();
    expect(h.pending).toHaveLength(1);
    expect(h.pending[0].url).toBe("/cases/case-2/second-look/preview");
    h.pending.shift()!.resolve(FULL_PREVIEW);
    await settle();
    expect(h.el("secondLookRunBtn").disabled, "the old run left no busy flag on").toBe(false);
  });

  it("measures once on a toolbar reveal of a hidden card", async () => {
    const h = hiddenHarness();
    await h.api.loadSecondLookPreview("case-1");
    expect(h.pending).toHaveLength(0);
    h.vis.shown = true; // the reveal's own repaint shows the section and calls the hook
    const markRevealed = h.show;
    markRevealed();
    h.el("secondLookBtn").click();
    expect(h.pending, "one reveal, one request").toHaveLength(1);
  });
});
