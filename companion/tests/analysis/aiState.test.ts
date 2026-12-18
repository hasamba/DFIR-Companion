import { describe, it, expect } from "vitest";
import {
  deriveAiState,
  effectiveOutOfDate,
  PRESIDIO_CLEARED_REASON,
  SYNTHESIS_OWED_REASON,
  type AiStateInput,
} from "../../src/analysis/aiState.js";
import type { Job } from "../../src/analysis/jobRegistry.js";
import type { CustomEntity } from "../../src/analysis/anonymize.js";

const PAIR = { canonical: "win11.windomain.local", other: "win11", reason: "shortname-fqdn" as const };
const FINDING: CustomEntity = { value: "Jane Doe", category: "PERSON" };

function job(overrides: Partial<Job> = {}): Job {
  return {
    id: "j1",
    caseId: "c1",
    kind: "synthesis",
    status: "running",
    priority: "normal",
    queuedAt: "2026-08-16T10:00:00.000Z",
    updatedAt: "2026-08-16T10:00:00.000Z",
    ...overrides,
  } as Job;
}

const base: AiStateInput = { aiConfigured: true, enabled: true };

describe("deriveAiState — nothing configured, and the live toggle", () => {
  it("reports off only when no model is configured", () => {
    expect(deriveAiState({ ...base, aiConfigured: false })).toMatchObject({
      state: "off",
      detail: "no AI model configured",
    });
  });

  // `AiControl.enabled` gates the LIVE screenshot loop only — manual synthesis, deep pass and
  // imports all run with it off — and it DEFAULTS TO FALSE. Folding it into "off" would report
  // every fresh case as switched off. Caught by the route test, which saw a quiet case as "off".
  it("does not call a paused case off — the toggle is a fact, not a state", () => {
    const state = deriveAiState({ ...base, enabled: false });
    expect(state.state).toBe("idle");
    expect(state.livePaused).toBe(true);
    expect(state.detail).toContain("live analysis paused");
  });

  // The sharper half of the same mistake: a paused case can still be genuinely held, and reporting
  // "off" would hide a decision the analyst has to make before anything will run again.
  it("still reports blocked when a paused case is held at a gate", () => {
    const state = deriveAiState({ ...base, enabled: false, hostDuplicates: [PAIR] });
    expect(state.state).toBe("blocked");
    expect(state.livePaused).toBe(true);
    expect(state.holds).toHaveLength(1);
  });
});

describe("deriveAiState — gates", () => {
  it("is blocked on an unresolved duplicate pair, worded like the gate itself", () => {
    const state = deriveAiState({ ...base, hostDuplicates: [PAIR] });
    expect(state.state).toBe("blocked");
    expect(state.detail).toBe("1 possible duplicate host awaiting a merge decision");
  });

  it("is blocked on a pending Presidio finding", () => {
    const state = deriveAiState({ ...base, presidioPending: [FINDING] });
    expect(state.state).toBe("blocked");
    expect(state.detail).toContain("Presidio");
  });

  it("names both gates when both are pending", () => {
    const state = deriveAiState({ ...base, hostDuplicates: [PAIR], presidioPending: [FINDING] });
    expect(state.holds.map((h) => h.kind)).toEqual(["host-duplicates", "presidio"]);
    expect(state.detail).toContain("duplicate host");
    expect(state.detail).toContain("Presidio");
  });

  it("pluralises each gate's count", () => {
    const state = deriveAiState({
      ...base,
      hostDuplicates: [PAIR, { ...PAIR, other: "dc01", canonical: "dc01.windomain.local" }],
      presidioPending: [FINDING, { value: "John Smith", category: "PERSON" }],
    });
    expect(state.detail).toContain("2 possible duplicate hosts");
    expect(state.detail).toContain("2 Presidio findings");
  });

  // THE BUG THIS WHOLE MODULE EXISTS FOR (mode 3): a held case that is simply sitting there must
  // never derive as idle/ready. Before this, a page reload asked /health — which is server-wide and
  // cannot know about a case — and set the pill to "ready (waiting for activity)".
  it("never derives idle while a gate is pending", () => {
    for (const input of [
      { ...base, hostDuplicates: [PAIR] },
      { ...base, presidioPending: [FINDING] },
      {
        ...base,
        hostDuplicates: [PAIR],
        jobs: [job({ status: "succeeded", endedAt: "2026-08-16T11:00:00.000Z" })],
      },
    ]) {
      expect(deriveAiState(input).state).not.toBe("idle");
    }
  });
});

describe("deriveAiState — work in flight", () => {
  // A running import is real work even while synthesis is held. Reporting that as plain "blocked"
  // would hide it — the mirror of the bug where a held run was reported as "synthesizing".
  it("reports running work while still naming what is held", () => {
    const state = deriveAiState({
      ...base,
      hostDuplicates: [PAIR],
      jobs: [job({ kind: "import", label: "evtx import" })],
    });
    expect(state.state).toBe("analyzing");
    expect(state.detail).toBe("evtx import");
    expect(state.holds).toHaveLength(1);
    expect(state.holds[0].kind).toBe("host-duplicates");
  });

  it("counts a queued job as work in flight", () => {
    expect(deriveAiState({ ...base, jobs: [job({ status: "queued" })] }).state).toBe("analyzing");
  });

  it("lists every running job so the pill can name the work", () => {
    const state = deriveAiState({
      ...base,
      jobs: [job({ id: "a", kind: "import", label: "evtx" }), job({ id: "b", kind: "enrichment" })],
    });
    expect(state.running).toEqual([
      { kind: "import", label: "evtx" },
      { kind: "enrichment", label: "enrichment" },
    ]);
  });
});

describe("deriveAiState — failures", () => {
  it("reports the latest ended job when it failed", () => {
    const state = deriveAiState({
      ...base,
      jobs: [job({ status: "failed", endedAt: "2026-08-16T11:00:00.000Z", error: "model returned 500" })],
    });
    expect(state).toMatchObject({ state: "error", detail: "model returned 500" });
  });

  // A failure that has since been superseded by successful work must not pin the pill red forever;
  // run history belongs to the cockpit's activity cards, not to a live status indicator.
  it("clears once later work has succeeded", () => {
    const state = deriveAiState({
      ...base,
      jobs: [
        job({ id: "a", status: "failed", endedAt: "2026-08-16T11:00:00.000Z", error: "boom" }),
        job({ id: "b", kind: "import", status: "succeeded", endedAt: "2026-08-16T12:00:00.000Z" }),
      ],
    });
    expect(state.state).toBe("idle");
  });

  // The analyst restarting their own server is not an AI failure. An import (no AI at all) that was
  // mid-flight at shutdown painted a red "AI: error — server restarted…" pill on a case whose AI
  // never ran. The interrupted job stays in the jobs list with its Resume button; the pill says so
  // without the red.
  it("does not call a job a server restart interrupted an AI error", () => {
    const state = deriveAiState({
      ...base,
      enabled: false,
      jobs: [
        job({
          kind: "import",
          label: "evtx import",
          status: "interrupted",
          endedAt: "2026-08-16T11:00:00.000Z",
          error: "server restarted before this job reached a terminal state",
          failure: {
            code: "server_restart",
            message: "server restarted before this job reached a terminal state",
            retryable: true,
            at: "2026-08-16T11:00:00.000Z",
          },
        }),
      ],
    });
    expect(state.state).toBe("idle");
    expect(state.detail).toBe("evtx import was stopped by a server restart — run it again");
  });

  // The jobs list offers Resume only on a resumable job, so the pill promises it only then.
  it("points at Resume only when the interrupted job can resume", () => {
    const state = deriveAiState({
      ...base,
      jobs: [
        job({
          kind: "deep-pass",
          label: "deep pass",
          status: "interrupted",
          resumable: true,
          endedAt: "2026-08-16T11:00:00.000Z",
          failure: { code: "server_restart", message: "restart", retryable: true, at: "x" },
        }),
      ],
    });
    expect(state).toMatchObject({
      state: "idle",
      detail: "deep pass was stopped by a server restart — resume it from the jobs list",
    });
  });

  it("still reports a real failure as an error", () => {
    const state = deriveAiState({
      ...base,
      jobs: [
        job({
          status: "failed",
          endedAt: "2026-08-16T11:00:00.000Z",
          error: "model returned 500",
          failure: { code: "job_failed", message: "model returned 500", retryable: false, at: "x" },
        }),
      ],
    });
    expect(state.state).toBe("error");
  });

  it("still prefers a pending gate over an old failure", () => {
    const state = deriveAiState({
      ...base,
      hostDuplicates: [PAIR],
      jobs: [job({ status: "failed", endedAt: "2026-08-16T11:00:00.000Z", error: "boom" })],
    });
    expect(state.state).toBe("blocked");
  });
});

describe("deriveAiState — the quiet case", () => {
  it("is idle with nothing pending, nothing running and nothing broken", () => {
    expect(deriveAiState(base)).toMatchObject({ state: "idle", holds: [], running: [] });
  });

  it("treats absent optional inputs as nothing, never as unknown", () => {
    expect(deriveAiState({ aiConfigured: true, enabled: true }).state).toBe("idle");
  });
});

// #1599: an action that no longer starts a synthesis leaves the case "out of date" — the pill must
// not keep saying "up to date" over conclusions the analyst just changed underneath.
describe("deriveAiState — conclusions out of date (#1599)", () => {
  const mark = (reason: string) => ({ reason, at: "2026-09-25T10:00:00.000Z", revision: 1 });

  it("says the conclusions are out of date and names Re-synthesize", () => {
    const s = deriveAiState({ ...base, outOfDate: mark("false positive marked") });
    expect(s.state).toBe("idle");
    expect(s.outOfDate).toBe(true);
    expect(s.detail).toBe("conclusions out of date — press Re-synthesize");
  });

  it("says ready, not on hold, once the last Presidio approval clears the gate", () => {
    const s = deriveAiState({ ...base, outOfDate: mark("presidio-cleared") });
    expect(s.state).toBe("idle");
    expect(s.detail).toBe("ready — press Re-synthesize");
  });

  it("reports up to date with no marker", () => {
    const s = deriveAiState({ ...base, outOfDate: null });
    expect(s.outOfDate).toBe(false);
    expect(s.detail).toBe("up to date");
  });

  it("a hold still wins over out of date", () => {
    const s = deriveAiState({ ...base, presidioPending: [FINDING], outOfDate: mark("x") });
    expect(s.state).toBe("blocked");
  });

  // #1953: a failed background synthesis leaves the marker. While the failure is the latest ended
  // job the pill stays red; once later work succeeds it must say "out of date", not "up to date".
  it("says out of date, not up to date, after later work succeeds over a failed synthesis", () => {
    const s = deriveAiState({
      ...base,
      jobs: [
        job({ id: "a", status: "failed", endedAt: "2026-08-16T11:00:00.000Z", error: "provider timeout" }),
        job({ id: "b", kind: "enrichment", status: "succeeded", endedAt: "2026-08-16T12:00:00.000Z" }),
      ],
      outOfDate: mark("last synthesis failed"),
    });
    expect(s.state).toBe("idle");
    expect(s.outOfDate).toBe(true);
    expect(s.detail).toBe("conclusions out of date — press Re-synthesize");
  });

  it("running work still wins over out of date", () => {
    const s = deriveAiState({ ...base, jobs: [job()], outOfDate: mark("x") });
    expect(s.state).toBe("analyzing");
  });
});

// A case that has never finished a synthesis has no conclusions, so nothing can be out of date. The
// trigger: a brand-new case, masking switched off before any run, and the pill said "conclusions out
// of date — press Re-synthesize" about conclusions that did not exist.
describe("effectiveOutOfDate — no conclusions, nothing out of date", () => {
  const marker = { reason: "anonymization changed", at: "2026-09-25T10:00:00Z", revision: 1 };

  it("drops the marker when no synthesis has ever finished", () => {
    expect(effectiveOutOfDate(marker, "")).toBeNull();
    expect(effectiveOutOfDate(marker, undefined)).toBeNull();
    expect(effectiveOutOfDate(marker, "   ")).toBeNull();
  });

  it("keeps the marker once a synthesis has finished", () => {
    expect(effectiveOutOfDate(marker, "2026-09-25T09:00:00Z")).toBe(marker);
  });

  it("keeps the Presidio-cleared marker even before the first run: the held run is now ready", () => {
    const cleared = { ...marker, reason: PRESIDIO_CLEARED_REASON };
    expect(effectiveOutOfDate(cleared, "")).toBe(cleared);
  });

  it("returns null with no marker", () => {
    expect(effectiveOutOfDate(null, "2026-09-25T09:00:00Z")).toBeNull();
    expect(effectiveOutOfDate(undefined, "")).toBeNull();
  });
});

// #3785: evidence in the forensic timeline and no synthesis ever finished (a restart inside the
// auto-synthesis debounce, or a case whose AI was off at import). The #1674 rule drops the marker on
// a never-synthesized case, so without this the pill read "up to date" over zero conclusions.
describe("deriveAiState — evidence never synthesized (#3785)", () => {
  it("says the evidence is not yet synthesized and paints the stale pill", () => {
    const s = deriveAiState({ ...base, unsynthesizedEvidence: true });
    expect(s.state).toBe("idle");
    expect(s.outOfDate).toBe(true);
    expect(s.detail).toContain("not yet synthesized");
  });

  it("says synthesis scheduled, not stale, while an automatic run is pending", () => {
    const s = deriveAiState({ ...base, unsynthesizedEvidence: true, synthesisScheduled: true });
    expect(s.state).toBe("idle");
    expect(s.outOfDate).toBe(false);
    expect(s.detail).toBe("synthesis scheduled");
  });

  it("lets running work and a hold win over the never-synthesized note", () => {
    expect(deriveAiState({ ...base, unsynthesizedEvidence: true, jobs: [job()] }).state).toBe("analyzing");
    expect(deriveAiState({ ...base, unsynthesizedEvidence: true, presidioPending: [FINDING] }).state).toBe(
      "blocked",
    );
  });

  it("keeps saying up to date on an empty, never-synthesized case (#1674)", () => {
    const s = deriveAiState({ ...base, unsynthesizedEvidence: false });
    expect(s.outOfDate).toBe(false);
    expect(s.detail).toBe("up to date");
  });
});

// #3818: a pending automatic run now leaves a persisted owed marker while it waits, so the pill must
// keep saying "synthesis scheduled" (not stale) through the debounce, and the marker shows only once
// the run is gone — after a restart that lost it.
describe("deriveAiState — owed synthesis marker (#3818)", () => {
  const owed = { reason: SYNTHESIS_OWED_REASON };

  it("says synthesis scheduled, not stale, while the run it marks is pending", () => {
    const s = deriveAiState({ ...base, outOfDate: owed, synthesisScheduled: true });
    expect(s.detail).toBe("synthesis scheduled");
    expect(s.outOfDate).toBe(false);
  });

  it("says out of date once no run is pending (the restart case)", () => {
    const s = deriveAiState({ ...base, outOfDate: owed, synthesisScheduled: false });
    expect(s.outOfDate).toBe(true);
    expect(s.detail).toContain("out of date");
  });
});
