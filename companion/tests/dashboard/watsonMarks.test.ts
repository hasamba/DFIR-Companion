// Task 9: Watson marks, proposal cards and the "Wrote:" line. Runs the real modules in a vm context.
import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

interface Marks {
  watsonMarksSet(proposals: unknown[]): void;
  watsonMarkHtml(kind: string, id: string, item?: unknown): string;
  watsonUndoTarget(kind: string, id: string): string;
}
interface Cards {
  watsonCardHtml(p: unknown): string;
  watsonWroteHtml(proposals: unknown[]): string;
  watsonPausedHtml(reason: string): string;
}
interface View {
  watsonTurnHtml(t: unknown, proposals: unknown[], readOnly?: boolean): string;
}

const HOSTILE = "<img src=x onerror=1> a‮b\n## Forged";
const baseDeps = [
  "dashboard-escape.js",
  "dashboard-watson-cards.js",
  "dashboard-watson-qchange.js",
  "dashboard-watson-marks.js",
];
const globals = {
  citeEvents: (ids: string[]) => (ids || []).map((id) => `[cited ${id}]`).join(" "),
  document: { getElementById: () => null, querySelector: () => null, querySelectorAll: () => [] },
};

const finding = (over: Record<string, unknown> = {}) => ({
  id: "f-watson-1a2b3c4d",
  severity: "High",
  title: "Staged archive on host-a.example.com",
  description: "An archive was written before the transfer.",
  relatedEventIds: ["e1", "e2"],
  ...over,
});
const prop = (kind: string, status: string, over: Record<string, unknown> = {}) => ({
  id: `wp-${kind}-${status}`,
  turnId: "t1",
  kind,
  status,
  targetId: "target-1",
  appliedBy: "Dana",
  ...over,
});
const fprop = (status: string, over: Record<string, unknown> = {}) =>
  prop("finding_new", status, {
    targetId: "f-watson-1a2b3c4d",
    after: finding(),
    pasteLineEvents: [],
    ...over,
  });

const marks = () => loadDashboardModule<Marks>("dashboard-watson-marks.js", ["dashboard-escape.js"], globals);

describe("watsonMarkHtml", () => {
  it("is empty unless an applied Watson proposal targets the item", () => {
    const api = marks();
    expect(api.watsonMarkHtml("finding", "f-watson-1a2b3c4d")).toBe("");
    for (const status of ["pending", "rejected", "undone"]) {
      api.watsonMarksSet([fprop(status)]);
      expect(api.watsonMarkHtml("finding", "f-watson-1a2b3c4d")).toBe("");
    }
    api.watsonMarksSet([fprop("applied")]);
    const html = api.watsonMarkHtml("finding", "f-watson-1a2b3c4d");
    expect(html).toContain("Watson");
    expect(html).toContain("Watson added this. Dana approved it.");
    expect(html).toContain('data-w-verb="undo"');
    expect(html).toContain('data-pid="wp-finding_new-applied"');
    expect(html).not.toContain("style=");
    expect(api.watsonMarkHtml("finding", "f-other")).toBe("");
    expect(api.watsonUndoTarget("finding", "f-watson-1a2b3c4d")).toBe("wp-finding_new-applied");
    expect(api.watsonUndoTarget("finding", "f-other")).toBe("");
  });

  it("marks next steps, report fields and every row a promotion actually added", () => {
    const api = marks();
    api.watsonMarksSet([
      prop("next_step_new", "applied", { targetId: "s-watson-1" }),
      prop("report_text", "applied", { targetId: "conclusions", field: "conclusions" }),
      // ev3 was requested but the case already held it: not Watson's, not marked (F8).
      prop("event_promote", "applied", {
        targetId: "ev1",
        events: [{ id: "ev1" }, { id: "ev2" }, { id: "ev3" }],
        createdEventIds: ["ev1", "ev2"],
      }),
    ]);
    expect(api.watsonMarkHtml("next_step", "s-watson-1")).toContain("watson-mark");
    expect(api.watsonMarkHtml("report", "conclusions")).toContain("watson-mark");
    expect(api.watsonMarkHtml("report", "investigationLimitations")).toBe("");
    expect(api.watsonMarkHtml("event", "ev1")).toContain("watson-mark");
    expect(api.watsonMarkHtml("event", "ev2")).toContain("watson-mark");
    expect(api.watsonMarkHtml("event", "ev3")).toBe("");
  });

  it("an event that went undone and was applied again is marked again", () => {
    const api = marks();
    const p = prop("event_promote", "undone", {
      targetId: "ev1",
      events: [{ id: "ev1" }],
      createdEventIds: ["ev1"],
    });
    api.watsonMarksSet([p]);
    expect(api.watsonMarkHtml("event", "ev1")).toBe("");
    api.watsonMarksSet([{ ...p, status: "applied" }]);
    expect(api.watsonMarkHtml("event", "ev1")).toContain("watson-mark");
  });

  it("escapes the approver and the synthesis notes of a finding", () => {
    const api = marks();
    api.watsonMarksSet([fprop("applied", { appliedBy: HOSTILE })]);
    const html = api.watsonMarkHtml("finding", "f-watson-1a2b3c4d", {
      author: "watson",
      synthesisDisagrees: { severity: "Low", title: HOSTILE, description: HOSTILE },
      similarSynthesisId: HOSTILE,
      citationsChanged: true,
    });
    expect(html).not.toContain("<img");
    expect(html).not.toContain("‮");
    expect(html).toContain("&lt;img src=x onerror=1&gt;");
    expect(html).toContain("Synthesis does not agree: Low");
    expect(html).toContain("Synthesis has a similar finding");
    expect(html).toContain("The cited evidence changed");
    expect(html).not.toContain("onclick");
    expect(html).not.toContain("style=");
  });

  it("shows the badge for a Watson-authored item whose proposal fell out of the chat, with no Undo", () => {
    const api = marks();
    const html = api.watsonMarkHtml("next_step", "s1", { author: "watson" });
    expect(html).toContain("watson-mark");
    expect(html).not.toContain('data-w-verb="undo"');
    expect(api.watsonMarkHtml("event", "e9", { provenance: ["[watson]"] })).toContain("watson-mark");
    expect(api.watsonMarkHtml("event", "e9", { provenance: ["[second-look: h2]"] })).toBe("");
  });

  it("a promoted row's Undo says it removes every row the promotion added (F9)", () => {
    const api = marks();
    api.watsonMarksSet([
      prop("event_promote", "applied", { events: [{ id: "a" }], createdEventIds: ["a", "b", "c"] }),
      prop("finding_new", "applied", { id: "wp-f", targetId: "f-watson-1" }),
    ]);
    expect(api.watsonMarkHtml("event", "b")).toContain(
      'title="Undo. This removes all 3 rows that Watson promoted"',
    );
    expect(api.watsonMarkHtml("event", "b")).toContain(
      'aria-label="Undo. This removes all 3 rows that Watson promoted"',
    );
    expect(api.watsonMarkHtml("finding", "f-watson-1")).toContain('title="Undo what Watson wrote"');
  });

  it("a report field marked by Watson keeps its badge, without Undo, once the proposal left the chat (F10)", () => {
    const slot = { dataset: { watsonSlot: "conclusions" }, innerHTML: "" };
    const other = { dataset: { watsonSlot: "investigationLimitations" }, innerHTML: "" };
    const api = loadDashboardModule<Marks & { watsonMarkReportSlots(meta: unknown): void }>(
      "dashboard-watson-marks.js",
      ["dashboard-escape.js"],
      { ...globals, document: { ...globals.document, querySelectorAll: () => [slot, other] } },
    );
    api.watsonMarksSet([]);
    api.watsonMarkReportSlots({ watsonFields: { conclusions: { proposalId: "wp-gone", at: "x" } } });
    expect(slot.innerHTML).toContain("watson-mark");
    expect(slot.innerHTML).not.toContain('data-w-verb="undo"');
    expect(other.innerHTML).toBe("");
  });
});

describe("proposal cards", () => {
  const cards = () =>
    loadDashboardModule<Cards>("dashboard-watson-cards.js", ["dashboard-escape.js"], globals);

  it("renders a next-step change: the step, what changes (done or the new priority), Watson's why, escaped", () => {
    const step = { id: "ns1", priority: "critical", action: HOSTILE, rationale: "r", pointer: "WS-FAKE01" };
    const base = {
      id: "wp-9",
      turnId: "t1",
      kind: "next_step_update",
      targetId: "ns1",
      before: step,
      why: HOSTILE,
      index: 0,
    };
    const done = cards().watsonCardHtml({ ...base, after: null, status: "pending" });
    expect(done).toContain("Next step change");
    expect(done).toContain("Done: it leaves the next steps");
    expect(done).toContain(">Change next step</button>");
    expect(done).not.toContain("<img");
    const prio = cards().watsonCardHtml({ ...base, after: { ...step, priority: "low" }, status: "applied" });
    expect(prio).toContain("Priority CRITICAL → LOW");
    expect(prio).toContain('data-w-verb="undo"');
  });

  it("renders a finding with its severity, citations and paste lines verbatim in a pre, escaped", () => {
    const html = cards().watsonCardHtml(
      fprop("pending", {
        after: finding({ title: HOSTILE, description: HOSTILE }),
        pasteLineEvents: [{ id: "p1", description: HOSTILE }],
      }),
    );
    expect(html).not.toContain("<img");
    expect(html).not.toContain("‮");
    expect(html).toContain("&lt;img src=x onerror=1&gt;");
    expect(html).toContain("High");
    expect(html).toContain("[cited e1] [cited e2]");
    expect(html).toMatch(/<pre[^>]*>[^]*&lt;img src=x onerror=1&gt;[^]*<\/pre>/);
    expect(html).toContain('data-w-verb="apply"');
    expect(html).toContain('data-w-verb="reject"');
    expect(html).not.toContain("style=");
  });

  it("renders a next step, a report text and held events", () => {
    const c = cards();
    const step = c.watsonCardHtml(
      prop("next_step_new", "applied", {
        after: { id: "s1", priority: "high", action: HOSTILE, rationale: "why", pointer: "where" },
      }),
    );
    expect(step).toContain("Next step");
    expect(step).not.toContain("<img");
    expect(step).toContain('data-w-verb="undo"');
    const rep = c.watsonCardHtml(
      prop("report_text", "pending", { field: "conclusions", before: "old", after: HOSTILE }),
    );
    expect(rep).toContain("Conclusions");
    expect(rep).not.toContain("<img");
    const events = Array.from({ length: 8 }, (_, i) => ({
      id: `ev${i}`,
      description: `row ${i}`,
      severity: "High",
    }));
    const held = c.watsonCardHtml(prop("event_promote", "pending", { events, pasteId: "pp1" }));
    expect(held).toContain("8 rows");
    expect(held).toContain("row 4");
    expect(held).not.toContain("row 5");
    expect(held).toContain("and 3 more");
    const undone = c.watsonCardHtml(prop("event_promote", "undone", { events, pasteId: "pp1" }));
    expect(undone).toContain('data-w-verb="apply"');
  });

  it("an undone finding says which events stayed because other findings cite them, escaped", () => {
    const c = cards();
    const one = c.watsonCardHtml(fprop("undone", { keptEventIds: ["ev-watson-wf-1-2"] }));
    expect(one).toContain("Watson removed the finding. It kept 1 event, because other findings cite it");
    expect(one).toContain("[cited ev-watson-wf-1-2]");
    const many = c.watsonCardHtml(fprop("undone", { keptEventIds: ["a", "b"] }));
    expect(many).toContain("It kept 2 events, because other findings cite them");
    expect(c.watsonCardHtml(fprop("undone"))).not.toContain("removed the finding");
    expect(c.watsonCardHtml(fprop("applied", { keptEventIds: ["a"] }))).not.toContain("removed the finding");
  });

  it("shows the server message of a refused undo on the card", () => {
    const html = cards().watsonCardHtml({ ...fprop("applied"), uiError: "Finding changed since; <b>x</b>" });
    expect(html).toContain("Finding changed since; &lt;b&gt;x&lt;/b&gt;");
  });

  it("shows why reactions are paused, in one line", () => {
    const c = cards();
    for (const reason of ["presidio", "limit", "errors"]) {
      const html = c.watsonPausedHtml(reason);
      expect(html).toContain("Send a message to start them again");
      expect(html).not.toContain("\n");
    }
    expect(c.watsonPausedHtml("bogus<")).toBe("");
    expect(c.watsonPausedHtml("")).toBe("");
  });
});

describe("the Wrote: line", () => {
  const cards = () =>
    loadDashboardModule<Cards>("dashboard-watson-cards.js", ["dashboard-escape.js"], globals);
  it("counts each kind that was applied", () => {
    const html = cards().watsonWroteHtml([
      fprop("applied"),
      { ...fprop("applied"), id: "wp2", kind: "finding_update", targetId: "f-watson-ffff0000" },
      prop("next_step_new", "applied", { targetId: "s1" }),
      // four rows requested, three landed: the count is the rows Watson actually added (F8)
      prop("event_promote", "applied", {
        events: [{ id: "a" }, { id: "b" }, { id: "c" }, { id: "d" }],
        createdEventIds: ["a", "b", "c"],
      }),
      prop("report_text", "applied", { field: "conclusions", targetId: "conclusions" }),
      prop("report_text", "applied", {
        id: "wp9",
        field: "investigationLimitations",
        targetId: "investigationLimitations",
      }),
      fprop("pending", { id: "wp-pending" }),
      prop("next_step_new", "rejected", { id: "wp-rej" }),
    ]);
    expect(html).toContain("Wrote:");
    expect(html).toContain("2 findings");
    expect(html).toContain("1 next step<");
    expect(html).toContain("3 events");
    expect(html).toContain("Report § Conclusions");
    expect(html).toContain("Report § Investigation limitations");
    expect(html).toContain('data-act="watsonAct"');
    expect(html).toContain('data-w-verb="jump"');
    expect(html).toContain('data-w-kind="finding"');
    expect(html).not.toContain("onclick");
    expect(html).not.toContain("style=");
  });

  it("uses the singular for one and the plural for more (F7)", () => {
    const c = cards();
    const one = c.watsonWroteHtml([
      fprop("applied"),
      prop("event_promote", "applied", { createdEventIds: ["a"] }),
    ]);
    expect(one).toContain(">1 finding<");
    expect(one).toContain(">1 event<");
    const many = c.watsonWroteHtml([
      prop("next_step_new", "applied", { targetId: "s1" }),
      prop("next_step_new", "applied", { id: "wp-s2", targetId: "s2" }),
    ]);
    expect(many).toContain(">2 next steps<");
  });

  it("leaves out the events part when a promotion added no rows", () => {
    const html = cards().watsonWroteHtml([
      fprop("applied"),
      prop("event_promote", "applied", { events: [{ id: "a" }], createdEventIds: [] }),
    ]);
    expect(html).not.toContain("event");
  });

  it("is empty when nothing was applied, and ignores question proposals", () => {
    const c = cards();
    expect(c.watsonWroteHtml([fprop("pending")])).toBe("");
    expect(c.watsonWroteHtml([prop("question_new", "applied")])).toBe("");
    expect(c.watsonWroteHtml([])).toBe("");
  });

  it("ends a Watson turn that has applied proposals", () => {
    const view = loadDashboardModule<View>("dashboard-watson-view.js", baseDeps, globals);
    const turn = {
      id: "t1",
      at: "x",
      role: "watson",
      text: "Done.",
      proposalIds: ["wp-finding_new-applied"],
    };
    const html = view.watsonTurnHtml(turn, [fprop("applied")]);
    expect(html).toContain("New finding");
    expect(html.indexOf("Wrote:")).toBeGreaterThan(html.indexOf("watson-prop"));
    const sys = view.watsonTurnHtml(
      { id: "t2", at: "x", role: "system", text: "Watson reacted to: an import" },
      [],
    );
    expect(sys).toContain("System");
    expect(sys).toContain("Watson reacted to: an import");
  });
});

// #3137: a "Wrote:" link to a promoted event and a citation [n] in an answer both page the forensic
// timeline to the row (the shared jumpToEvent), not just scroll to the section.
describe("watsonJump and citation clicks reach the timeline row", () => {
  interface Jumps {
    watsonJump(el: unknown): void;
    watsonCitationClick(e: unknown, leaveFull?: () => void): boolean;
  }
  function jumps() {
    const calls = { jumped: [] as [string, string][], revealed: [] as string[], flashed: [] as string[] };
    const findingRow = {
      scrollIntoView: () => {},
      classList: { add: (c: string) => calls.flashed.push(c), remove: () => {} },
    };
    const mark = { dataset: { wMark: "finding:f1" }, closest: () => findingRow };
    const api = loadDashboardModule<Jumps>("dashboard-watson-marks.js", ["dashboard-escape.js"], {
      ...globals,
      document: { getElementById: () => null, querySelector: () => null, querySelectorAll: () => [mark] },
      jumpToEvent: (id: string, missing: string) => calls.jumped.push([id, missing]),
      revealSection: (sec: string) => calls.revealed.push(sec),
      setTimeout: () => 0,
    });
    return { api, calls };
  }

  it("a Wrote link to an event pages the timeline through jumpToEvent, even with no row drawn", () => {
    const { api, calls } = jumps();
    api.watsonJump({ dataset: { wKind: "event", wId: "e002" } });
    expect(calls.jumped.map((c) => c[0])).toEqual(["e002"]);
    expect(calls.jumped[0][1]).toMatch(/forensic timeline/);
  });

  it("a Wrote link to a finding still uses the drawn mark", () => {
    const { api, calls } = jumps();
    api.watsonJump({ dataset: { wKind: "finding", wId: "f1" } });
    expect(calls.jumped).toEqual([]);
    expect(calls.revealed).toEqual(["sec-findings"]);
    expect(calls.flashed).toEqual(["watson-flash"]);
  });

  it("a citation click stops the hash change, leaves the full view first, then jumps", () => {
    const { api, calls } = jumps();
    const order: string[] = [];
    let prevented = false;
    const link = { getAttribute: (a: string) => (a === "data-evid" ? "e002" : null) };
    const e = {
      target: { closest: (sel: string) => (sel.includes(".ev-jump") ? link : null) },
      preventDefault: () => (prevented = true),
    };
    expect(api.watsonCitationClick(e, () => order.push(`leave:${calls.jumped.length}`))).toBe(true);
    expect(prevented).toBe(true);
    expect(order).toEqual(["leave:0"]);
    expect(calls.jumped.map((c) => c[0])).toEqual(["e002"]);
  });

  it("ignores a click that is not on a citation", () => {
    const { api, calls } = jumps();
    let prevented = false;
    const e = { target: { closest: () => null }, preventDefault: () => (prevented = true) };
    expect(api.watsonCitationClick(e, () => {})).toBe(false);
    expect(api.watsonCitationClick({ target: null, preventDefault: () => {} })).toBe(false);
    expect(prevented).toBe(false);
    expect(calls.jumped).toEqual([]);
  });
});

describe("super-timeline search and promotion cards", () => {
  const cards = () =>
    loadDashboardModule<Cards>("dashboard-watson-cards.js", ["dashboard-escape.js"], globals);
  const view = () => loadDashboardModule<View>("dashboard-watson-view.js", baseDeps, globals);
  const answer = (lookedUp: unknown) => ({ id: "t1", at: "x", role: "watson", text: "ok", lookedUp });
  const raw = (status: string, over: Record<string, unknown> = {}) =>
    prop("event_promote", status, {
      id: "wp-1",
      source: "supertimeline",
      events: [{ id: "r1", severity: "Info", description: "<img src=x onerror=alert(1)>" }],
      createdEventIds: ["r1"],
      landedRows: [{ id: "r1", severity: "Info", description: "<img src=x onerror=alert(1)>" }],
      ...over,
    });

  it("says Watson searched the super-timeline, with 'at least' for a floor", () => {
    const v = view();
    const h = v.watsonTurnHtml(
      answer({ source: "supertimeline", shown: 40, matched: 312, what: 'rows with the text "rclone"' }),
      [],
    );
    expect(h).toContain("Watson searched the super-timeline: 40 of 312 matching raw rows");
    const floor = v.watsonTurnHtml(
      answer({ source: "supertimeline", shown: 3, matched: 3, matchedIsFloor: true, what: "w" }),
      [],
    );
    expect(floor).toContain("3 of at least 3 matching raw rows");
    expect(floor).not.toContain("size limit");
  });

  it("warns, in plain words, that the size limit may have hidden rows", () => {
    const h = view().watsonTurnHtml(
      answer({ source: "supertimeline", shown: 0, matched: 0, what: "w", capEvicted: 1234 }),
      [],
    );
    expect(h).toContain("The super-timeline removed 1,234 old rows because of its size limit.");
    expect(h).toContain("This search can miss rows. Import the artifact again to search them.");
  });

  it("escapes the search description", () => {
    const h = view().watsonTurnHtml(
      answer({ source: "supertimeline", shown: 1, matched: 1, what: "<b>x</b>" }),
      [],
    );
    expect(h).not.toContain("<b>x</b>");
  });

  it("keeps the forensic-lookup line and the held-paste card unchanged", () => {
    const h = view().watsonTurnHtml(answer({ shown: 5, matched: 9, what: "w" }), []);
    expect(h).toContain("Watson looked up 5 of 9 forensic-timeline events (w)");
    const held = cards().watsonCardHtml(
      prop("event_promote", "pending", { events: [{ severity: "High", description: "d" }], pasteId: "pp1" }),
    );
    expect(held).toContain("Held events · pending");
    expect(held).toContain("rows wait for you");
    expect(held).toContain('data-w-verb="reject"');
  });

  it("shows the promoted rows escaped, with Undo", () => {
    const html = cards().watsonCardHtml(raw("applied"));
    expect(html).toContain("Promoted events · applied");
    expect(html).toContain("Watson promoted 1 super-timeline row from its answer");
    expect(html).not.toContain("<img");
    expect(html).toContain('data-w-verb="undo"');
    const many = cards().watsonCardHtml(
      raw("applied", {
        events: Array.from({ length: 7 }, (_, i) => ({ id: `r${i}`, severity: "Info", description: "d" })),
        landedRows: Array.from({ length: 7 }, (_, i) => ({
          id: `r${i}`,
          severity: "Info",
          description: "d",
        })),
      }),
    );
    expect(many).toContain("Watson promoted 7 super-timeline rows from its answer");
    expect(many).toContain("and 2 more");
  });

  it("offers an undone promotion Apply again", () => {
    expect(cards().watsonCardHtml(raw("undone"))).toContain("Apply again");
  });

  it("counts and lists only the rows that landed, and says how many were already there", () => {
    const row = (id: string) => ({ id, severity: "High", description: `desc-${id}` });
    const html = cards().watsonCardHtml(
      raw("applied", {
        events: [row("a"), row("b"), row("c")],
        landedRows: [row("a"), row("b")],
        createdEventIds: ["a", "b"],
      }),
    );
    expect(html).toContain("Watson promoted 2 super-timeline rows from its answer");
    expect(html).toContain("1 row was already in the case. Undo does not remove it.");
    expect(html).toContain("desc-b");
    expect(html).not.toContain("desc-c");
    const undone = cards().watsonCardHtml(
      raw("undone", { events: [row("a"), row("b")], landedRows: [row("a")], createdEventIds: ["a"] }),
    );
    expect(undone).toContain("Watson promoted 1 super-timeline row from");
    expect(undone).not.toContain("desc-b");
  });

  it("does not claim a promotion while the record is pending", () => {
    const html = cards().watsonCardHtml(raw("pending"));
    expect(html).toContain(
      "Watson started to promote 1 super-timeline row. The promotion is not complete. Press Apply to finish it.",
    );
    expect(html).not.toContain("promoted 1");
  });

  it("gives a stuck pending promotion only Apply, and shows the server's refusal", () => {
    const html = cards().watsonCardHtml({
      ...raw("pending"),
      uiError: "Press Apply to finish this promotion; Undo is available afterwards",
    });
    expect(html).toContain("The promotion is not complete. Press Apply to finish it.");
    expect(html).toContain('data-w-verb="apply"');
    expect(html).not.toContain('data-w-verb="reject"');
    expect(html).not.toContain('data-w-verb="undo"');
    expect(html).toContain("Press Apply to finish this promotion; Undo is available afterwards");
  });

  it("draws no card for a promotion the turn does not list (undone before it was saved)", () => {
    const turn = { id: "t1", at: "x", role: "watson", text: "ok", proposalIds: [] };
    const html = view().watsonTurnHtml(turn, [raw("undone")]);
    expect(html).not.toContain("Promoted events");
    expect(html).not.toContain("watson-prop");
  });
});

describe("#2682: a synthesis finding Watson demoted or dismissed", () => {
  const review = {
    action: "dismiss",
    reason: HOSTILE,
    eventIds: ["e2"],
    proposalId: "wp-r1",
    approvedBy: "Dana",
    at: "t",
    fromSeverity: "High",
    fromStatus: "open",
  };
  const synth = (over: Record<string, unknown> = {}) =>
    finding({ id: "f-model-9", status: "dismissed", watsonReview: review, ...over });

  it("shows the badge, the escaped reason and an Undo bound to the proposal, under any finding id", () => {
    const api = marks();
    api.watsonMarksSet([prop("finding_review", "applied", { id: "wp-r1", targetId: "f-model-1" })]);
    const html = api.watsonMarkHtml("finding", "f-model-9", synth());
    expect(html).toContain("Watson dismissed this");
    expect(html).toContain('data-pid="wp-r1"');
    expect(html).not.toContain("<img");
    expect(html).toContain("e2");
  });

  it("says when a new run reopened it, and has no Undo once the proposal left the chat", () => {
    const api = marks();
    api.watsonMarksSet([]);
    const html = api.watsonMarkHtml(
      "finding",
      "f-model-9",
      synth({ watsonReview: { ...review, newEventIds: ["e7"] } }),
    );
    expect(html).toContain("Not applied: this synthesis cites new evidence (e7)");
    expect(html).not.toContain("watson-undo");
  });

  it("the proposal card names the change and the High/Critical approval rule", () => {
    const api = loadDashboardModule<Cards>("dashboard-watson-cards.js", baseDeps, globals);
    const html = api.watsonCardHtml(
      prop("finding_review", "pending", {
        action: "demote",
        severity: "Low",
        why: HOSTILE,
        eventIds: ["e2"],
        before: finding({ id: "f-model-1" }),
      }),
    );
    expect(html).toContain("Severity High → Low");
    expect(html).toContain("Change finding");
    expect(html).toContain("only when you approve");
    expect(html).not.toContain("<img");
  });
});
