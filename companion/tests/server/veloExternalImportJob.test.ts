import { describe, it, expect } from "vitest";
import { JobManager } from "../../src/analysis/jobManager.js";
import { externalImportFields, importArtifactsUnderJob } from "../../src/routes/veloExternalImportJob.js";

// The per-artifact loop both external-import branches share (#1428): read one artifact, ingest it,
// release it, and tell the import job where it is — so the Background jobs popover can draw a bar
// and an ETA, and the session log moves.

function deps(lines: string[], statuses: string[] = []) {
  return {
    jobManager: new JobManager({ perCaseConcurrency: 1 }),
    logLine: (m: string) => lines.push(m),
    onAiStatus: (_c: string, e: { status: string }) => statuses.push(e.status),
  };
}

describe("importArtifactsUnderJob", () => {
  it("reports each artifact to the job in order, with its name and row count, then N/N", async () => {
    const lines: string[] = [];
    const d = deps(lines);
    const seen: Array<{ done: number; total: number; detail?: string }> = [];
    const out = await importArtifactsUnderJob(
      d,
      "c1",
      "hunt H.1 (external import)",
      ["A.One", "B.Two"],
      async (art) => ({ rows: art === "A.One" ? [{ x: 1 }, { x: 2 }] : [{ x: 3 }] }),
      async (art) => {
        const job = d.jobManager.list("c1")[0];
        seen.push({ done: job.progress!.done, total: job.progress!.total, detail: job.detail });
        return { addedEvents: art === "A.One" ? 2 : 1, addedIocs: 0 };
      },
    );
    expect(out).toEqual({
      imported: ["A.One", "B.Two"],
      addedEvents: 3,
      addedIocs: 0,
      failed: [],
      truncated: [],
      unread: [],
      held: [],
    });
    expect(seen).toEqual([
      { done: 0, total: 2, detail: "artifact 1/2 · A.One (2 rows)" },
      { done: 1, total: 2, detail: "artifact 2/2 · B.Two (1 rows)" },
    ]);
    const job = d.jobManager.list("c1")[0];
    expect(job.status).toBe("succeeded");
    expect(job.label).toBe("velociraptor: hunt H.1 (external import)"); // reads like the collect's row
    expect(job.progress).toEqual({ done: 2, total: 2 });
    expect(lines.filter((l) => l.includes("importing artifact"))).toHaveLength(2);
  });

  it("skips an artifact whose read fails or returns nothing, and still counts it toward the total", async () => {
    const lines: string[] = [];
    const d = deps(lines);
    const out = await importArtifactsUnderJob(
      d,
      "c1",
      "label",
      ["Bad", "Empty", "Good"],
      async (art) => {
        if (art === "Bad") throw new Error("too large");
        return { rows: art === "Good" ? [{ x: 1 }] : [] };
      },
      async () => ({ addedEvents: 1, addedIocs: 1 }),
    );
    expect(out.imported).toEqual(["Good"]);
    expect(lines.some((l) => l.includes("Bad") && l.includes("too large"))).toBe(true);
    expect(d.jobManager.list("c1")[0].progress).toEqual({ done: 3, total: 3 });
  });

  it("fails the job and rethrows when an ingest throws, so the popover shows the error", async () => {
    const statuses: string[] = [];
    const d = deps([], statuses);
    await expect(
      importArtifactsUnderJob(
        d,
        "c1",
        "label",
        ["A"],
        async () => ({ rows: [{ x: 1 }] }),
        async () => {
          throw new Error("disk full");
        },
      ),
    ).rejects.toThrow("disk full");
    const job = d.jobManager.list("c1")[0];
    expect(job.status).toBe("failed");
    expect(job.error).toBe("disk full");
    expect(statuses.at(-1)).toBe("error");
  });

  it("stops at the next artifact when the analyst cancels the job", async () => {
    const d = deps([]);
    const ingested: string[] = [];
    await expect(
      importArtifactsUnderJob(
        d,
        "c1",
        "label",
        ["A", "B"],
        async () => ({ rows: [{ x: 1 }] }),
        async (art) => {
          ingested.push(art);
          await d.jobManager.cancel(d.jobManager.list("c1")[0].id);
          return { addedEvents: 1, addedIocs: 0 };
        },
      ),
    ).rejects.toThrow(/cancelled/);
    expect(ingested).toEqual(["A"]);
    expect(d.jobManager.list("c1")[0].status).toBe("cancelled");
  });

  it("runs without a job manager (minimal wirings) and still imports", async () => {
    const out = await importArtifactsUnderJob(
      { logLine: () => {} },
      "c1",
      "label",
      ["A"],
      async () => ({ rows: [{ x: 1 }] }),
      async () => ({ addedEvents: 1, addedIocs: 0 }),
    );
    expect(out.imported).toEqual(["A"]);
  });

  // #1645: the collect records these; the external import used to read only `.rows` and drop them.
  it("keeps the not-read, cut-short and failed reads in its outcome, and logs each as it happens", async () => {
    const lines: string[] = [];
    const out = await importArtifactsUnderJob(
      deps(lines),
      "c1",
      "hunt H.1 (external import)",
      ["Unread.Empty", "Unread.Partial", "Cut", "Bad", "Fine"],
      async (art) => {
        if (art === "Bad") throw new Error("too large");
        if (art === "Unread.Empty") return { rows: [], sourcesUnknown: true as const };
        if (art === "Unread.Partial") return { rows: [{ x: 1 }], sourcesUnknown: true as const };
        if (art === "Cut")
          return {
            rows: [
              { x: 1, Timestamp: "2026-09-29T19:00:00Z" },
              { x: 2, Timestamp: "2026-09-29T00:00:00Z" },
            ],
            truncated: true,
            total: 3,
          };
        return { rows: [{ x: 1 }] };
      },
      async () => ({ addedEvents: 1, addedIocs: 0 }),
    );
    expect(out.imported).toEqual(["Unread.Partial", "Cut", "Fine"]);
    expect(out.unread).toEqual([
      { name: "Unread.Empty", rows: 0 },
      { name: "Unread.Partial", rows: 1 },
    ]);
    // #1950 — the kept span is stored, so the inventory can say which time range the rows cover.
    expect(out.truncated).toEqual([
      { name: "Cut", kept: 2, total: 3, earliest: "2026-09-29T00:00:00Z", latest: "2026-09-29T19:00:00Z" },
    ]);
    expect(out.failed).toEqual([{ name: "Bad", error: "too large" }]);
    expect(lines.some((l) => l.includes("Unread.Empty") && /not read in full/.test(l))).toBe(true);
    expect(lines.some((l) => l.includes("Unread.Partial") && /not read in full/.test(l))).toBe(true);
    expect(lines.some((l) => l.includes("Cut") && /row cap/.test(l))).toBe(true);
  });

  it("tells the ingest which reads were partial, so it stamps their rows (#1651)", async () => {
    const seen: Array<[string, boolean]> = [];
    await importArtifactsUnderJob(
      deps([]),
      "c1",
      "label",
      ["Part", "Full"],
      async (art) =>
        art === "Part" ? { rows: [{ x: 1 }], sourcesUnknown: true as const } : { rows: [{ x: 2 }] },
      async (art, _rows, read) => {
        seen.push([art, read.partlyRead]);
        return { addedEvents: 1, addedIocs: 0 };
      },
    );
    expect(seen).toEqual([
      ["Part", true],
      ["Full", false],
    ]);
  });

  it("logs a not-read artifact even when a later ingest fails the job", async () => {
    const lines: string[] = [];
    await expect(
      importArtifactsUnderJob(
        deps(lines),
        "c1",
        "label",
        ["Unread", "Boom"],
        async (art) =>
          art === "Unread" ? { rows: [], sourcesUnknown: true as const } : { rows: [{ x: 1 }] },
        async () => {
          throw new Error("disk full");
        },
      ),
    ).rejects.toThrow("disk full");
    expect(lines.some((l) => l.includes("Unread") && /not read in full/.test(l))).toBe(true);
  });
});

// #3366: one external import writes ONE "import" activity entry where it settles, never one per artifact.
interface Appended {
  category: string;
  action: string;
  detail: string;
  outcome?: string;
}
function activityStore(opts: { reject?: boolean } = {}) {
  const entries: Appended[] = [];
  const store = {
    add: async (_caseId: string, e: Appended) => {
      entries.push(e);
      if (opts.reject) throw new Error("disk full");
      return e;
    },
  };
  return { entries, store: store as never };
}
const oneRow = async () => ({ rows: [{ x: 1 }] });

describe("importArtifactsUnderJob activity entry (#3366)", () => {
  it("writes exactly one import entry for a multi-artifact import", async () => {
    const a = activityStore();
    await importArtifactsUnderJob(
      { ...deps([]), activityLogStore: a.store },
      "c1",
      "hunt H.1 (external import)",
      ["A.One", "B.Two"],
      oneRow,
      async () => ({ addedEvents: 2, addedIocs: 1, counts: { added: 2, highCritical: 0 } }),
    );
    expect(a.entries).toHaveLength(1);
    expect(a.entries[0]).toMatchObject({ category: "import", action: "import", outcome: "success" });
    expect(a.entries[0].detail).toContain("velociraptor: hunt H.1 (external import)");
    expect(a.entries[0].detail).toContain("+4 event(s)");
    expect(a.entries[0].detail).toContain("+2 IOC(s)");
  });

  it("is an error entry when every artifact read failed", async () => {
    const a = activityStore();
    await importArtifactsUnderJob(
      { ...deps([]), activityLogStore: a.store },
      "c1",
      "label",
      ["A", "B"],
      async () => {
        throw new Error("too large");
      },
      async () => ({ addedEvents: 0, addedIocs: 0 }),
    );
    expect(a.entries).toHaveLength(1);
    expect(a.entries[0].outcome).toBe("error");
    expect(a.entries[0].detail).toContain("no artifact could be read");
  });

  it("reads an import that added nothing as '+0 event(s)', never 'already imported'", async () => {
    const a = activityStore();
    await importArtifactsUnderJob(
      { ...deps([]), activityLogStore: a.store },
      "c1",
      "hunt H.1 (external import)",
      ["A"],
      oneRow,
      async () => ({ addedEvents: 0, addedIocs: 0, counts: { added: 0, highCritical: 0, superAdded: 0 } }),
    );
    expect(a.entries[0].outcome).toBe("success");
    expect(a.entries[0].detail).toContain("+0 event(s)");
    expect(a.entries[0].detail).not.toContain("already imported");
  });

  it("a cancel writes the cancelled detail", async () => {
    const a = activityStore();
    const d = { ...deps([]), activityLogStore: a.store };
    await expect(
      importArtifactsUnderJob(d, "c1", "label", ["A", "B"], oneRow, async () => {
        await d.jobManager.cancel(d.jobManager.list("c1")[0].id);
        return { addedEvents: 1, addedIocs: 0, counts: { added: 1, highCritical: 0 } };
      }),
    ).rejects.toThrow(/cancelled/);
    expect(a.entries).toHaveLength(1);
    expect(a.entries[0].detail).toContain("cancelled; kept what was imported before the cancel");
  });

  it("an ingest failure writes an error entry", async () => {
    const a = activityStore();
    await expect(
      importArtifactsUnderJob(
        { ...deps([]), activityLogStore: a.store },
        "c1",
        "label",
        ["A"],
        oneRow,
        async () => {
          throw new Error("ingest exploded");
        },
      ),
    ).rejects.toThrow("ingest exploded");
    expect(a.entries).toHaveLength(1);
    expect(a.entries[0].outcome).toBe("error");
    expect(a.entries[0].detail).toContain("ingest exploded");
  });

  it("an activity store whose append rejects does not fail the import", async () => {
    const a = activityStore({ reject: true });
    const out = await importArtifactsUnderJob(
      { ...deps([]), activityLogStore: a.store },
      "c1",
      "label",
      ["A"],
      oneRow,
      async () => ({ addedEvents: 1, addedIocs: 0 }),
    );
    expect(out.imported).toEqual(["A"]);
  });
});

describe("externalImportFields (#1645)", () => {
  const base = {
    ...{ imported: [], addedEvents: 0, addedIocs: 0 },
    ...{ failed: [], truncated: [], unread: [], held: [] },
  };

  it("says 'no rows' only when every read was complete", () => {
    const f = externalImportFields(base, ["A", "B"], "the hunt returned no rows yet");
    expect(f).toEqual({
      artifacts: [],
      requestedArtifacts: ["A", "B"],
      note: "the hunt returned no rows yet",
    });
  });

  it("never says 'no rows' when an artifact was not read in full, and names it", () => {
    const f = externalImportFields(
      { ...base, unread: [{ name: "Windows.System.TaskScheduler", rows: 0 }] },
      ["Windows.System.TaskScheduler"],
      "the hunt returned no rows yet",
    );
    expect(f.artifacts).toEqual([]); // `artifacts` means imported, never the requested list
    expect(f.unreadArtifacts).toEqual([{ name: "Windows.System.TaskScheduler", rows: 0 }]);
    expect(f.note).not.toMatch(/returned no rows/);
    expect(f.note).toMatch(/not read in full/);
    expect(f.note).toMatch(/not evidence/);
  });

  it("never says 'no rows' when every read failed", () => {
    const f = externalImportFields(
      { ...base, failed: [{ name: "A", error: "timeout" }] },
      ["A"],
      "the hunt returned no rows yet",
    );
    expect(f.note).not.toMatch(/returned no rows/);
    expect(f.failedArtifacts).toEqual([{ name: "A", error: "timeout" }]);
  });

  it("carries the gaps with no note when rows did import", () => {
    const f = externalImportFields(
      {
        ...base,
        imported: ["A"],
        truncated: [{ name: "A", kept: 2, total: 3 }],
        unread: [{ name: "B", rows: 0 }],
      },
      ["A", "B"],
      "the hunt returned no rows yet",
    );
    expect(f).toEqual({
      artifacts: ["A"],
      requestedArtifacts: ["A", "B"],
      truncatedArtifacts: [{ name: "A", kept: 2, total: 3 }],
      unreadArtifacts: [{ name: "B", rows: 0 }],
    });
  });
});

// #2700: the per-artifact hooks the re-import ledger records through.
describe("importArtifactsUnderJob hooks (#2700)", () => {
  const ingestOk = async () => ({ addedEvents: 1, addedIocs: 0 });

  it("marks each artifact before its read and reports how it settled", async () => {
    const calls: string[] = [];
    const reads: Record<string, unknown> = {
      Full: { rows: [{}], total: 1 },
      Cut: { rows: [{}], total: 9, truncated: true },
      Erred: { rows: [{}], total: 1, diagnostics: "permission denied on one source" },
      Empty: { rows: [], total: 0 },
    };
    const lines: string[] = [];
    await importArtifactsUnderJob(
      deps(lines),
      "c1",
      "hunt H.1",
      ["Full", "Cut", "Erred", "Empty", "Gone"],
      async (a) => {
        if (a === "Gone") throw new Error("timed out");
        return reads[a] as { rows: unknown[] };
      },
      ingestOk,
      {
        onStart: async (a) => void calls.push(`start ${a}`),
        onDone: async (a, d) =>
          void calls.push(`done ${a} ${d.status} ${d.rows} ${(d.gaps ?? []).join(",")}`),
      },
    );
    expect(calls).toEqual([
      "start Full",
      "done Full complete 1 ",
      "start Cut",
      "done Cut partial 1 truncated",
      "start Erred",
      "done Erred partial 1 error",
      "start Empty",
      "done Empty complete 0 ",
      "start Gone",
      "done Gone failed 0 ",
    ]);
    expect(lines.some((l) => l.includes("Erred read reported errors"))).toBe(true);
  });

  it("an ingest that throws leaves the artifact without an outcome (its pending mark stands)", async () => {
    const calls: string[] = [];
    await expect(
      importArtifactsUnderJob(
        deps([]),
        "c1",
        "hunt H.1",
        ["A"],
        async () => ({ rows: [{}] }),
        async () => {
          throw new Error("disk full");
        },
        {
          onStart: async (a) => void calls.push(`start ${a}`),
          onDone: async (a) => void calls.push(`done ${a}`),
        },
      ),
    ).rejects.toThrow("disk full");
    expect(calls).toEqual(["start A"]);
  });
});

describe("importArtifactsUnderJob — the size hold", () => {
  it("leaves a held artifact out, names it, settles it as read, and never says 'no rows'", async () => {
    const ingested: string[] = [];
    const done: string[] = [];
    const out = await importArtifactsUnderJob(
      { logLine: () => {} },
      "c1",
      "hunt H.1",
      ["Big", "Small"],
      async () => ({ rows: [{ a: 1 }] }),
      async (art) => (ingested.push(art), { addedEvents: 1, addedIocs: 0 }),
      {
        hold: async (art) => (art === "Big" ? "held over the hunt artifact size limit" : undefined),
        onDone: async (art, d) => void done.push(`${art}:${d.status}`),
      },
    );
    expect(ingested).toEqual(["Small"]);
    expect(out.held).toEqual([
      { name: "Big", error: "held over the hunt artifact size limit", notImported: "held" },
    ]);
    expect(done).toEqual(["Big:complete", "Small:complete"]);
    const fields = externalImportFields({ ...out, imported: [] }, ["Big"], "the hunt returned no rows yet");
    expect(fields.heldArtifacts).toHaveLength(1);
    expect(fields.note).toMatch(/held files list/);
    expect(fields.note).not.toMatch(/returned no rows/);
  });
});
