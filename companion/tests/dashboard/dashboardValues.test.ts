import { describe, expect, it } from "vitest";
import type { ValuesApi } from "./dashboardApi.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// public/js/dashboard-values.js — labels, keys, lookups and predicates (#415).
//
// Several of these take an ELEMENT as an argument. Receiving a node is not the same as reaching
// for one: they never touch `document`, so a stub with the two properties they read is enough, and
// that is exactly what makes them testable at all.

const v = loadDashboardModule<ValuesApi>("dashboard-values.js", ["dashboard-text.js", "dashboard-time.js"]);

// #2391: the super-timeline's "Group repeats" view folds a run of identical rows into one.
describe("superRepeatGroups", () => {
  const row = (id: string, ts: string, over: Record<string, unknown> = {}) => ({
    id,
    timestamp: ts,
    artifactName: "AWS CloudTrail",
    severity: "Info",
    description: "AWS AssumeRole (sts) by AWSAccount",
    ...over,
  });

  it("folds consecutive identical rows, each within the window of the previous one", () => {
    const groups = v.superRepeatGroups(
      [
        row("a", "2026-11-05T16:12:15Z"),
        row("b", "2026-11-05T16:12:15Z"),
        row("c", "2026-11-05T16:12:16Z"),
        row("d", "2026-11-05T16:12:16Z", { description: "AWS GetBucketAcl (s3)" }),
      ],
      5 * 60_000,
    );
    expect(groups.map((g) => g.map((e) => e.id))).toEqual([["a", "b", "c"], ["d"]]);
  });

  it("splits a run at a gap longer than the window, or when origin or severity differs", () => {
    const groups = v.superRepeatGroups(
      [
        row("a", "2026-11-05T15:41:31Z"),
        row("b", "2026-11-05T15:52:00Z"),
        row("c", "2026-11-05T15:52:01Z", { severity: "High" }),
        row("d", "2026-11-05T15:52:02Z", { artifactName: "Other" }),
      ],
      5 * 60_000,
    );
    expect(groups.map((g) => g.map((e) => e.id))).toEqual([["a"], ["b"], ["c"], ["d"]]);
  });

  it("never folds rows that are not next to each other, and keeps every row", () => {
    const rows = [
      row("a", "2026-11-05T16:00:00Z"),
      row("x", "2026-11-05T16:00:01Z", { description: "other" }),
      row("b", "2026-11-05T16:00:02Z"),
    ];
    const groups = v.superRepeatGroups(rows, 5 * 60_000);
    expect(groups.length).toBe(3);
    expect(groups.flat().map((e) => e.id)).toEqual(["a", "x", "b"]);
  });

  it("renders a run as its first row with a ×N badge and the rest hidden behind it", () => {
    const withEscape = loadDashboardModule<ValuesApi>("dashboard-values.js", [
      "dashboard-time.js",
      "dashboard-escape.js",
    ]);
    const rows = [
      row("a", "2026-11-05T16:12:15Z"),
      row("b", "2026-11-05T16:12:16Z"),
      row("c", "2026-11-05T16:20:00Z", { description: "x" }),
    ];
    const html = withEscape.superGroupedHtml(
      rows,
      (e, badge) => `<row ${String(e.id)}>${badge ?? ""}</row>`,
      5 * 60_000,
    );
    expect(html).toContain(
      '<row a><button type="button" class="st-group-badge" data-act="stGroupExpand" data-target="stgrp-0"',
    );
    expect(html).toContain("×2 (16:12:15–16:12:16) ▶");
    expect(html).toContain('<div id="stgrp-0" class="st-group-members" hidden><row b></row></div>');
    expect(html).toContain("<row c></row>");
  });

  it("does not fold rows without a timestamp", () => {
    expect(v.superRepeatGroups([row("a", ""), row("b", "")], 60_000).length).toBe(2);
  });
});

describe("_workflowInitials", () => {
  it.each([
    ["Ada Lovelace", "AL"],
    ["ada  lovelace", "AL"],
    ["Ada Byron King Lovelace", "AL"], // first and LAST, not first two
    ["Ada", "AD"],
    ["a", "A"],
    ["   ", "?"],
    ["", "?"],
  ])("%j -> %s", (name, expected) => expect(v._workflowInitials(name)).toBe(expected));
});

describe("pbLocalStats", () => {
  it("counts done tasks and rounds the percentage", () => {
    expect(v.pbLocalStats([{ status: "done" }, { status: "todo" }, { status: "done" }])).toEqual({
      total: 3,
      done: 2,
      completionPct: 67,
    });
  });

  it("reports 0% rather than NaN for an empty playbook", () => {
    expect(v.pbLocalStats([])).toEqual({ total: 0, done: 0, completionPct: 0 });
  });
});

describe("ticketLabel", () => {
  it("names Jira, and treats everything else as ServiceNow", () => {
    expect(v.ticketLabel("jira")).toBe("Jira");
    expect(v.ticketLabel("servicenow")).toBe("ServiceNow");
    expect(v.ticketLabel(undefined)).toBe("ServiceNow");
  });
});

// Three lookups over the same tool list with three different jobs: what IS configured for this
// extension, what COULD be, and all of them.
describe("uploadExtOf", () => {
  // The dialog's answer decides which tools it OFFERS, and the server's extension gate then decides
  // whether to accept the upload (#673). They read the same name, so they must read it the same way:
  // this mirrors integrations/tools/toolConfig.ts `uploadExtensionOf`, which is node's extname.
  it.each([
    ["Security.evtx", ".evtx"],
    ["Security.EVTX", ".evtx"],
    ["x.tar.gz", ".gz"],
    ["a.", "."],
    ["evtx", ""], // named after a format, but has no suffix
    [".evtx", ""], // a stemless dotfile, not an EVTX file
    ["a3f9c2e1", ""],
    ["", ""],
  ])("%j -> %j", (name, expected) => expect(v.uploadExtOf(name)).toBe(expected));

  it("no longer offers a tool for a suffix-less name", () => {
    const status = { tools: [{ id: "hayabusa", configured: true, extensions: [".evtx"] }] };
    expect(v.toolsForExt(v.uploadExtOf("evtx"), status)).toEqual([]);
    expect(v.toolsForExt(v.uploadExtOf("Security.evtx"), status).map((t) => t.id)).toEqual(["hayabusa"]);
  });
});

describe("looksLikeBinaryImportName (#1301)", () => {
  it.each([
    ["backgrounditems.btm", true],
    ["BackgroundItems-v4.btm", true],
    ["com.apple.LSSharedFileList.SessionLoginItems.sfl2", true],
    ["COM.APPLE.LOGINITEMS.PLIST", true],
    ["com.apple.LSSharedFileList.RecentDocuments.sfl2", false], // an MRU list, not a login item
    ["com.apple.loginwindow.plist", false],
    ["Security.evtx", false],
    ["", false],
  ])("%j -> %s", (name, expected) => expect(v.looksLikeBinaryImportName(name)).toBe(expected));

  it("agrees with the server's own gate for every name it accepts", async () => {
    const { looksLikeMacLoginItemFilename } = await import("../../src/analysis/macBinaryDetect.js");
    for (const name of [
      "backgrounditems.btm",
      "BackgroundItems-v13.btm",
      "com.apple.LSSharedFileList.SessionLoginItems.sfl2",
      "com.apple.loginitems.plist",
      "com.apple.LSSharedFileList.FavoriteVolumes.sfl2",
      "notes.txt",
    ]) {
      expect(v.looksLikeBinaryImportName(name), name).toBe(looksLikeMacLoginItemFilename(name));
    }
  });
});

describe("undecodedBinaryImportHint (#1360)", () => {
  const SFL_V1 = "com.apple.LSSharedFileList.SessionLoginItems.sfl";

  it("refuses the v1 .sfl list before it is read as text, and nothing else", () => {
    expect(v.undecodedBinaryImportHint(SFL_V1)).toMatch(
      /SessionLoginItems\.sfl \(v1, macOS 10\.11–10\.12\) is not decoded/,
    );
    expect(v.undecodedBinaryImportHint(SFL_V1.toUpperCase())).toMatch(/\.sfl2/);
    expect(v.undecodedBinaryImportHint("com.apple.LSSharedFileList.SessionLoginItems.sfl2")).toBeNull();
    expect(v.undecodedBinaryImportHint("com.apple.LSSharedFileList.RecentDocuments.sfl")).toBeNull();
    expect(v.undecodedBinaryImportHint("")).toBeNull();
  });

  it("keeps the v1 name OUT of the byte-native list — the binary routes would only 400 it", () => {
    expect(v.looksLikeBinaryImportName(SFL_V1)).toBe(false);
  });

  it("says exactly what the server's text path would say for the same name", async () => {
    const { binaryArtifactHintFor } = await import("../../src/analysis/importKindHints.js");
    expect(v.undecodedBinaryImportHint(SFL_V1)).toBe(binaryArtifactHintFor(SFL_V1));
  });
});

describe("toolForExt / suggestToolForExt / toolsForExt", () => {
  const status = {
    tools: [
      { id: "unconfigured", configured: false, extensions: [".evtx"] },
      { id: "configured", configured: true, extensions: [".evtx"] },
      { id: "other", configured: true, extensions: [".evtx", ".pf"] },
    ],
  };

  it("toolForExt returns the first CONFIGURED tool", () => {
    expect(v.toolForExt(".evtx", status)).toBe("configured");
    expect(v.toolForExt(".unknown", status)).toBeNull();
  });

  it("suggestToolForExt returns the first tool whether configured or not", () => {
    expect(v.suggestToolForExt(".evtx", status)).toBe("unconfigured");
    expect(v.suggestToolForExt(".unknown", status)).toBeNull();
  });

  it("toolsForExt returns every configured tool", () => {
    expect(v.toolsForExt(".evtx", status).map((t: { id: string }) => t.id)).toEqual(["configured", "other"]);
    expect(v.toolsForExt(".pf", status).map((t: { id: string }) => t.id)).toEqual(["other"]);
  });

  it("survives a status object that has not loaded yet", () => {
    for (const empty of [null, undefined, {}]) {
      expect(v.toolForExt(".evtx", empty)).toBeNull();
      expect(v.suggestToolForExt(".evtx", empty)).toBeNull();
      expect(v.toolsForExt(".evtx", empty)).toEqual([]);
    }
  });
});

describe("jobMenuView", () => {
  it("offers cancel only for a running or queued cancellable job", () => {
    expect(v.jobMenuView({ status: "running", cancellable: true }).cancel).toBe(true);
    expect(v.jobMenuView({ status: "queued", cancellable: true }).cancel).toBe(true);
    expect(v.jobMenuView({ status: "running", cancellable: false }).cancel).toBe(false);
    expect(v.jobMenuView({ status: "done", cancellable: true }).cancel).toBe(false);
  });

  // A failed job is resumable only when the failure says so. "Retry" on a job that failed for a
  // non-retryable reason is an invitation to burn another hour on the same error.
  it("offers resume for an interrupted job, or a failure marked retryable", () => {
    expect(v.jobMenuView({ resumable: true, status: "interrupted" }).resume).toBe(true);
    expect(v.jobMenuView({ resumable: true, status: "failed", failure: { retryable: true } }).resume).toBe(
      true,
    );
    expect(v.jobMenuView({ resumable: true, status: "failed", failure: { retryable: false } }).resume).toBe(
      false,
    );
    expect(v.jobMenuView({ resumable: false, status: "interrupted" }).resume).toBe(false);
  });

  // A finished drop sweep's detail was the last file's name, above a list that already names all 24.
  it("drops the last file's name from a finished multi-file job, and keeps it while it runs", () => {
    const j = { detail: "b.json", progress: { done: 2, total: 2 }, files: ["a.json", "b.json"] };
    expect(v.jobMenuView({ ...j, status: "succeeded" }).detail).toBe("2/2");
    expect(v.jobMenuView({ ...j, status: "running" }).detail).toBe("b.json 2/2");
    expect(v.jobMenuView({ ...j, files: ["b.json"], status: "succeeded" }).detail).toBe("b.json 2/2");
  });

  it("assembles progress, throughput, ETA, checkpoint and warnings into one detail line", () => {
    const view = v.jobMenuView({
      status: "running",
      detail: "importing",
      progress: { done: 3, total: 10 },
      throughputPerSecond: 2.5,
      lastCheckpoint: { progress: { done: 2, total: 10 } },
      warnings: ["a", "b"],
    });
    expect(view.detail).toContain("importing");
    expect(view.detail).toContain(" 3/10");
    expect(view.detail).toContain("2.5/s");
    expect(view.detail).toContain("durable checkpoint 2/10");
    expect(view.detail).toContain("2 warnings");
  });

  // A bare clock time ("ETA 16:44:07") read as "16 hours 44 minutes" — say how long is left too.
  it.each([
    [20_000, "in under a minute"],
    [90_000, "in about 2 min"],
    [45 * 60_000, "in about 45 min"],
    [(2 * 60 + 5) * 60_000, "in about 2 h 5 min"],
  ])("states the time left beside the ETA clock (%i ms away)", (ms, phrase) => {
    const now = Date.parse("2026-11-08T14:42:38Z");
    const view = v.jobMenuView(
      { status: "running", progress: { done: 54, total: 55 }, etaAt: new Date(now + ms).toISOString() },
      { now },
    );
    expect(view.detail).toMatch(/ETA \d/);
    expect(view.detail).toContain(`(${phrase})`);
  });

  it("shows no 0/0 when the total is unknown, but keeps the detail (#2384)", () => {
    const view = v.jobMenuView({
      status: "running",
      detail: "cloud collect — saving pages: s3-trail 50 page(s) saved",
      progress: { done: 0, total: 0 },
    });
    expect(view.detail).toBe("cloud collect — saving pages: s3-trail 50 pages saved");
    expect(v.jobBarPercent({ status: "running", progress: { done: 0, total: 0 } })).toBeNull();
  });

  it("reads the Sigma not-graded reason for the title hover, and nothing on other rows (#2386)", () => {
    const message = "raw\nSigma rule: R [r] — level medium\nSigma note: not graded — below the minimum";
    expect(v.sigmaNotGradedHint({ message })).toBe("Sigma rule did not set the severity: below the minimum");
    expect(v.sigmaNotGradedHint({ message: "Sigma rule: R [r] — level high" })).toBe("");
    expect(v.sigmaNotGradedHint({})).toBe("");
  });

  it("wraps a not-graded title in an escaped hover, and leaves other titles alone (#2386)", () => {
    const withEscape = loadDashboardModule<ValuesApi>("dashboard-values.js", [
      "dashboard-time.js",
      "dashboard-escape.js",
    ]);
    const message = 'Sigma note: not graded — rules below the "high" level';
    expect(withEscape.sigmaHinted({ message }, "T")).toBe(
      '<span class="sigma-hint" title="Sigma rule did not set the severity: rules below the &quot;high&quot; level">T</span>',
    );
    expect(withEscape.sigmaHinted({}, "T")).toBe("T");
  });

  it("leaves the detail empty when there is nothing to say", () => {
    expect(v.jobMenuView({ status: "done" }).detail).toBe("");
  });
});

// Every job row says when it ran, so the analyst can tell when (and whether) the last
// re-synthesis happened.
describe("job timestamps", () => {
  const Q = "2026-09-27T10:00:00.000Z";
  const S = "2026-09-27T10:00:05.000Z";
  const E = "2026-09-27T10:01:34.000Z";

  it("says queued, started, or started and ended with the run time", () => {
    expect(v.jobWhen({ queuedAt: Q })).toBe(`queued ${v.jobTime(Q)}`);
    expect(v.jobWhen({ queuedAt: Q, startedAt: S })).toBe(`started ${v.jobTime(S)}`);
    expect(v.jobWhen({ queuedAt: Q, startedAt: S, endedAt: E })).toBe(
      `started ${v.jobTime(S)} · ended ${v.jobTime(E)} (1m 29s)`,
    );
  });

  it("shows nothing rather than 'Invalid Date' for a missing or bad time", () => {
    expect(v.jobTime("not a date")).toBe("");
    expect(v.jobWhen({})).toBe("");
  });

  it("puts the time on the menu view", () => {
    expect(v.jobMenuView({ status: "succeeded", queuedAt: Q, startedAt: S, endedAt: E }).when).toContain(
      "ended",
    );
  });
});

describe("lastSynthesisLine", () => {
  const E = "2026-09-27T10:01:34.000Z";

  it("names the newest synthesis job and its outcome", () => {
    const line = v.lastSynthesisLine([
      { kind: "import", status: "succeeded", endedAt: "2026-09-27T11:00:00.000Z" },
      { kind: "synthesis", status: "failed", endedAt: E },
      { kind: "synthesis", status: "succeeded", endedAt: "2026-09-26T10:00:00.000Z" },
    ]);
    expect(line).toBe(`Last synthesis: ${v.jobTime(E)} — failed`);
  });

  it("says when a synthesis is running now", () => {
    expect(v.lastSynthesisLine([{ kind: "synthesis", status: "running", startedAt: E }])).toBe(
      `Last synthesis: running since ${v.jobTime(E)}`,
    );
  });

  // #1801: a gate hold ends cancelled, but it was not the analyst's Cancel.
  it("names a gate hold as held for the analyst, not cancelled", () => {
    const held = {
      kind: "synthesis",
      status: "cancelled",
      endedAt: E,
      failure: { code: "held_for_analyst" },
    };
    expect(v.lastSynthesisLine([held])).toBe(`Last synthesis: ${v.jobTime(E)} — held for analyst`);
    expect(v.lastSynthesisLine([{ kind: "synthesis", status: "cancelled", endedAt: E }])).toBe(
      `Last synthesis: ${v.jobTime(E)} — cancelled`,
    );
    expect(v.jobMenuView(held).statusText).toBe("held for analyst");
  });

  // A held job is history: it never resumes. Once the gate clears, the row says so and offers to
  // start the same kind of run again — but only on the newest job of that kind.
  describe("a held job after its gate clears", () => {
    const held = (kind: string) => ({
      id: "h1",
      kind,
      status: "cancelled",
      endedAt: E,
      failure: { code: "held_for_analyst" },
    });

    it.each(["synthesis", "deep-pass", "second-opinion"])("offers Re-run for a cleared %s hold", (kind) => {
      const view = v.jobMenuView(held(kind), { gateCleared: true, newestOfKind: true });
      expect(view.statusText).toBe("was held — gate cleared");
      expect(view.rerun).toBe(true);
      expect(view.resume).toBeFalsy();
    });

    it("keeps the hold wording and no button while the gate still holds", () => {
      const view = v.jobMenuView(held("synthesis"), { gateCleared: false, newestOfKind: true });
      expect(view.statusText).toBe("held for analyst");
      expect(view.rerun).toBe(false);
    });

    it("treats an unknown gate state as still holding", () => {
      expect(v.jobMenuView(held("synthesis")).rerun).toBe(false);
      expect(v.jobMenuView(held("synthesis")).statusText).toBe("held for analyst");
    });

    it("offers no Re-run on an older hold a newer run of the same kind replaced", () => {
      const view = v.jobMenuView(held("synthesis"), { gateCleared: true, newestOfKind: false });
      expect(view.statusText).toBe("was held — gate cleared");
      expect(view.rerun).toBe(false);
    });

    it("offers no Re-run for a kind the dashboard cannot start again", () => {
      expect(v.jobMenuView(held("import"), { gateCleared: true, newestOfKind: true }).rerun).toBe(false);
    });

    it("offers no Re-run on the analyst's own Cancel", () => {
      const cancelled = { kind: "synthesis", status: "cancelled", endedAt: E };
      const view = v.jobMenuView(cancelled, { gateCleared: true, newestOfKind: true });
      expect(view.rerun).toBe(false);
      expect(view.statusText).toBe("cancelled");
    });
  });

  it("says so when the job history holds no synthesis", () => {
    expect(v.lastSynthesisLine([{ kind: "import", status: "succeeded" }])).toBe(
      "Last synthesis: none in this case's job history",
    );
  });
});

describe("jobBarPercent", () => {
  it("is the whole-number percent of a running job's progress", () => {
    expect(v.jobBarPercent({ status: "running", progress: { done: 7, total: 39 } })).toBe(18);
    expect(v.jobBarPercent({ status: "running", progress: { done: 0, total: 5 } })).toBe(0);
  });

  it("is null without progress, with an empty total, or once the job stops running", () => {
    expect(v.jobBarPercent({ status: "running" })).toBeNull();
    expect(v.jobBarPercent({ status: "running", progress: { done: 0, total: 0 } })).toBeNull();
    expect(v.jobBarPercent({ status: "succeeded", progress: { done: 5, total: 5 } })).toBeNull();
  });

  it("never exceeds 100 when done overshoots total", () => {
    expect(v.jobBarPercent({ status: "running", progress: { done: 9, total: 5 } })).toBe(100);
  });
});

describe("updateJobRow", () => {
  /** The children updateJobRow reaches for, and nothing else. */
  const fakeRow = () => {
    const cells: Record<string, Record<string, unknown>> = {
      ".job-st": { className: "", textContent: "" },
      ".job-detail": { textContent: "", style: {} },
      ".job-kind": { textContent: "" },
      ".job-label": { textContent: "" },
      ".job-model": { textContent: "", style: {} },
      ".job-bar": { style: {}, setAttribute: (k: string, val: string) => (bar[k] = val) },
      ".job-bar-fill": { style: {} },
    };
    const bar: Record<string, string> = {};
    return { cells, bar, querySelector: (sel: string) => cells[sel] };
  };

  it("writes the job's fields into the row and classes the status", () => {
    const row = fakeRow();
    v.updateJobRow(row, { job: { kind: "import", label: "evtx", status: "running" }, detail: "3/10" });
    expect(row.cells[".job-kind"].textContent).toBe("import");
    expect(row.cells[".job-label"].textContent).toBe("evtx");
    expect(row.cells[".job-st"].className).toBe("job-st job-running");
    expect(row.cells[".job-detail"].textContent).toBe("3/10");
  });

  // #1601: an in-place patch shows the same text a fresh render would.
  it("patches the model cell with the served-version label, or the alias", () => {
    const row = fakeRow();
    v.updateJobRow(row, {
      job: {
        kind: "synthesis",
        status: "running",
        model: "sonnet",
        modelLabel: "sonnet (last run: Sonnet 5)",
      },
      detail: "",
    });
    expect(row.cells[".job-model"].textContent).toBe("sonnet (last run: Sonnet 5)");
    v.updateJobRow(row, { job: { kind: "synthesis", status: "running", model: "sonnet" }, detail: "" });
    expect(row.cells[".job-model"].textContent).toBe("sonnet");
    v.updateJobRow(row, { job: { kind: "enrichment", status: "running" }, detail: "" });
    expect((row.cells[".job-model"].style as Record<string, string>).display).toBe("none");
  });

  it("hides the detail cell when there is no detail, rather than leaving an empty gap", () => {
    const row = fakeRow();
    v.updateJobRow(row, { job: { kind: "k", status: "done" }, detail: "" });
    expect((row.cells[".job-detail"].style as Record<string, string>).display).toBe("none");
    expect(row.cells[".job-label"].textContent).toBe("");
  });

  it("names the model on the row, and shows the cell", () => {
    const row = fakeRow();
    v.updateJobRow(row, {
      job: { kind: "synthesis", status: "running", model: "anthropic/claude-sonnet-4" },
      detail: "",
    });
    expect(row.cells[".job-model"].textContent).toBe("anthropic/claude-sonnet-4");
    expect((row.cells[".job-model"].style as Record<string, string>).display).toBe("");
  });

  // Enrichment runs no model. An empty chip would read as "the model has no name", not "no model".
  it("hides the model cell for a job no model runs", () => {
    const row = fakeRow();
    v.updateJobRow(row, { job: { kind: "enrichment", status: "running" }, detail: "" });
    expect(row.cells[".job-model"].textContent).toBe("");
    expect((row.cells[".job-model"].style as Record<string, string>).display).toBe("none");
  });

  // The popover patches rows far more often than it rebuilds them, and a row built before this
  // change (or by any caller that renders a leaner row) simply has no model cell to write into.
  it("survives a row with no model cell at all", () => {
    const row = fakeRow();
    delete row.cells[".job-model"];
    expect(() =>
      v.updateJobRow(row, { job: { kind: "k", status: "done", model: "m" }, detail: "" }),
    ).not.toThrow();
  });

  // The bar follows progress in place (#1428): the popover patches far more often than it rebuilds.
  it("sizes the bar to the job's progress and shows it", () => {
    const row = fakeRow();
    v.updateJobRow(row, {
      job: { kind: "import", status: "running", progress: { done: 7, total: 39 } },
      detail: "",
    });
    expect((row.cells[".job-bar-fill"].style as Record<string, string>).width).toBe("18%");
    expect((row.cells[".job-bar"].style as Record<string, string>).display).toBe("");
    expect(row.bar["aria-valuenow"]).toBe("18");
  });

  it("hides the bar once the job is no longer running", () => {
    const row = fakeRow();
    v.updateJobRow(row, {
      job: { kind: "import", status: "succeeded", progress: { done: 39, total: 39 } },
      detail: "",
    });
    expect((row.cells[".job-bar"].style as Record<string, string>).display).toBe("none");
  });

  it("survives a row with no bar cell at all", () => {
    const row = fakeRow();
    delete row.cells[".job-bar"];
    delete row.cells[".job-bar-fill"];
    expect(() =>
      v.updateJobRow(row, {
        job: { kind: "k", status: "running", progress: { done: 1, total: 2 } },
        detail: "",
      }),
    ).not.toThrow();
  });

  // textContent, never innerHTML — the label is evidence-derived and the status comes off the wire.
  it("assigns through textContent so a job label cannot inject markup", () => {
    const row = fakeRow();
    v.updateJobRow(row, { job: { kind: "k", label: "<img src=x>", status: "done" }, detail: "" });
    expect(row.cells[".job-label"].textContent).toBe("<img src=x>");
  });
});

describe("deepPassResultKey / eventDeepLink", () => {
  it("namespaces the storage key by case", () => {
    expect(v.deepPassResultKey("c1")).toBe("dfir.deepPassResult:c1");
  });

  it("encodes both halves of a deep link", () => {
    expect(v.eventDeepLink("case 1", "ev&2")).toBe("?caseId=case%201#event=ev%262");
  });
});

describe("rvStatusLabel / analysisRunLabel", () => {
  it("title-cases a workflow status, spelling out peer-review", () => {
    expect(v.rvStatusLabel({ status: "peer-review" })).toBe("Peer review");
    expect(v.rvStatusLabel({ status: "final" })).toBe("Final");
    expect(v.rvStatusLabel(undefined)).toBe("Draft");
    expect(v.rvStatusLabel({})).toBe("Draft");
  });

  it("names an analysis run by kind, provider/model and start time", () => {
    const at = "2026-03-01T12:00:00Z";
    expect(
      v.analysisRunLabel({
        kind: "synthesis",
        configuration: { provider: "anthropic", model: "opus" },
        startedAt: at,
      }),
    ).toBe(`synthesis · anthropic/opus · ${new Date(at).toLocaleString()}`);
    expect(
      v.analysisRunLabel({ kind: "vision", configuration: { provider: "anthropic" }, startedAt: at }),
    ).toContain("vision · anthropic ·");
    expect(v.analysisRunLabel({ kind: "vision", startedAt: at })).toBe(
      `vision · ${new Date(at).toLocaleString()}`,
    );
  });
});

describe("fileToBase64", () => {
  it("resolves with the payload after the data: prefix", async () => {
    const sandbox = loadDashboardModule<ValuesApi>("dashboard-values.js", [], {
      FileReader: class {
        onload: (() => void) | null = null;
        onerror: (() => void) | null = null;
        result = "";
        readAsDataURL() {
          this.result = "data:application/octet-stream;base64,aGVsbG8=";
          this.onload?.();
        }
      },
    });
    await expect(sandbox.fileToBase64({})).resolves.toBe("aGVsbG8=");
  });

  it("rejects when the read fails", async () => {
    const sandbox = loadDashboardModule<ValuesApi>("dashboard-values.js", [], {
      FileReader: class {
        onerror: (() => void) | null = null;
        readAsDataURL() {
          this.onerror?.();
        }
      },
    });
    await expect(sandbox.fileToBase64({})).rejects.toThrow("read failed");
  });
});

// getClientRects() rather than an offsetParent or a class check, because it is the one test that
// covers every way an element can be invisible — display:none, a collapsed ancestor, `hidden`.
describe("paletteVisible / isSectionDataOpen / stabHidden", () => {
  it("treats an element with no client rects as not visible", () => {
    expect(v.paletteVisible({ getClientRects: () => [{}] })).toBe(true);
    expect(v.paletteVisible({ getClientRects: () => [] })).toBe(false);
    expect(v.paletteVisible(null)).toBe(false);
  });

  // Absent means open. A section is closed only when something has explicitly said so, so a
  // section rendered before the gate state loads is searchable rather than silently missing.
  it("treats a section with no gate attribute as open", () => {
    expect(v.isSectionDataOpen({ dataset: {} })).toBe(true);
    expect(v.isSectionDataOpen({ dataset: { gateOpen: "1" } })).toBe(true);
    expect(v.isSectionDataOpen({ dataset: { gateOpen: "0" } })).toBe(false);
  });

  it("hides a non-essential button only in essential mode", () => {
    const plain = { hasAttribute: () => false };
    const essential = { hasAttribute: () => true };
    expect(v.stabHidden(plain, "essential")).toBe(true);
    expect(v.stabHidden(essential, "essential")).toBe(false);
    expect(v.stabHidden(plain, "advanced")).toBe(false);
  });
});

describe("swCanvasXY", () => {
  // The canvas backing store is not the CSS box. Scaling the pointer by width/rect.width is what
  // keeps hit-testing correct on a HiDPI display or a resized swimlane.
  it("scales pointer coordinates from CSS pixels into canvas pixels", () => {
    const canvas = {
      width: 800,
      height: 400,
      getBoundingClientRect: () => ({ left: 10, top: 20, width: 400, height: 200 }),
    };
    expect(v.swCanvasXY({ clientX: 110, clientY: 70 }, canvas)).toEqual({ x: 200, y: 100 });
  });

  it("is the identity when the backing store matches the CSS box", () => {
    const canvas = {
      width: 400,
      height: 200,
      getBoundingClientRect: () => ({ left: 0, top: 0, width: 400, height: 200 }),
    };
    expect(v.swCanvasXY({ clientX: 5, clientY: 7 }, canvas)).toEqual({ x: 5, y: 7 });
  });
});

describe("wizFieldId", () => {
  it("prefixes an env key", () => {
    expect(v.wizFieldId("ANTHROPIC_API_KEY")).toBe("wizf-ANTHROPIC_API_KEY");
  });
});

describe("veloTimeScopeBody / veloTimeScopeIncomplete", () => {
  const form = (timescope: string, start = "", end = "") => ({
    querySelector: (sel: string) =>
      ({
        ".velo-timescope": { value: timescope },
        ".velo-ts-start": { value: start },
        ".velo-ts-end": { value: end },
      })[sel],
  });

  it("sends a preset when one is picked", () => {
    expect(v.veloTimeScopeBody(form("last24h"))).toEqual({ preset: "last24h" });
  });

  it("sends nothing when no scope is picked", () => {
    expect(v.veloTimeScopeBody(form(""))).toBeUndefined();
  });

  // The custom range appends ":00Z" — the picker's wall clock is UTC, matching isoToUtcInput's
  // contract on the other side of the dashboard.
  it("sends a custom range as UTC, with the end optional", () => {
    expect(v.veloTimeScopeBody(form("custom", "2026-03-01T00:00", "2026-03-02T00:00"))).toEqual({
      start: "2026-03-01T00:00:00Z",
      end: "2026-03-02T00:00:00Z",
    });
    expect(v.veloTimeScopeBody(form("custom", "2026-03-01T00:00"))).toEqual({
      start: "2026-03-01T00:00:00Z",
    });
  });

  it("reports a custom range with no start as incomplete, and nothing else", () => {
    expect(v.veloTimeScopeIncomplete(form("custom"))).toBe(true);
    expect(v.veloTimeScopeIncomplete(form("custom", "2026-03-01T00:00"))).toBe(false);
    expect(v.veloTimeScopeIncomplete(form("last24h"))).toBe(false);
  });

  it("sends nothing for a custom range with no start, matching the incomplete check", () => {
    expect(v.veloTimeScopeBody(form("custom"))).toBeUndefined();
  });
});

// The secret-blanking contract. A blank credential means "keep what is saved", so the dashboard
// never round-trips a redacted value back to the server as if it were the real one.
// The war-room bot already knows which chats it talks to (it saved them on `/dfir bind`), so the
// Chat ID box offers them instead of making the analyst go dig the number out of a JSON file. A
// destination is PRE-FILLED, never silently defaulted — notifications carry case content, so what
// is about to receive it has to be on screen before Add.
describe("ntfChatPrefill", () => {
  const chats = [
    { chatId: "12345678", caseId: "demo" },
    { chatId: "-1001234567890", caseId: "INC-2026-004" },
  ];

  it("offers every known chat and pre-fills the first", () => {
    const r = v.ntfChatPrefill(chats);
    expect(r.value).toBe("12345678");
    expect(r.options).toEqual([
      { value: "12345678", label: "12345678 — bound to demo" },
      { value: "-1001234567890", label: "-1001234567890 — bound to INC-2026-004" },
    ]);
  });

  it("pre-fills nothing when the bot knows no chats", () => {
    expect(v.ntfChatPrefill([])).toEqual({ value: "", options: [] });
    expect(v.ntfChatPrefill(undefined)).toEqual({ value: "", options: [] });
  });

  it("survives a binding with no case id rather than rendering 'undefined'", () => {
    const r = v.ntfChatPrefill([{ chatId: "5" }]);
    expect(r.value).toBe("5");
    expect(r.options[0].label).toBe("5");
  });
});

describe("ntfChannelToBody", () => {
  it("blanks the telegram bot token so the server keeps the saved one", () => {
    const body = v.ntfChannelToBody({
      type: "telegram",
      name: "n",
      telegram: { botToken: "•••", chatId: "5" },
    });
    expect(body.telegram).toEqual({ botToken: "", chatId: "5" });
  });

  it("blanks the SMTP password but carries the rest of the transport", () => {
    const body = v.ntfChannelToBody({
      type: "email",
      smtp: { host: "h", port: 587, secure: true, from: "a", to: "b", username: "u", password: "•••" },
    });
    expect(body.smtp?.password).toBe("");
    expect(body.smtp).toMatchObject({ host: "h", port: 587, secure: true, username: "u" });
    expect(body.smtp?.rejectUnauthorized).toBeUndefined();
  });

  it("carries rejectUnauthorized only when it was set, so the server default is not overwritten", () => {
    const body = v.ntfChannelToBody({ type: "email", smtp: { rejectUnauthorized: false } });
    expect(body.smtp?.rejectUnauthorized).toBe(false);
  });

  it("blanks the webhook URL for every other channel type", () => {
    expect(v.ntfChannelToBody({ type: "slack", webhookUrl: "https://real" }).webhookUrl).toBe("");
    // A channel whose type says email/telegram but whose transport is missing falls through here
    // too, which is the safe direction: it sends no credential rather than a partial one.
    expect(v.ntfChannelToBody({ type: "telegram" }).webhookUrl).toBe("");
  });
});

describe("ntfEventsSummary", () => {
  it("lists the enabled event kinds in a fixed order", () => {
    expect(v.ntfEventsSummary({ mention: true, critical_finding: true, milestone: true })).toBe(
      "findings, milestones, mentions",
    );
    expect(v.ntfEventsSummary({ playbook_update: true })).toBe("playbook");
    expect(v.ntfEventsSummary({ import: true, milestone: true })).toBe("milestones, imports"); // #2978
  });

  it("says nothing rather than rendering an empty list", () => {
    expect(v.ntfEventsSummary({})).toBe("nothing");
  });
});
