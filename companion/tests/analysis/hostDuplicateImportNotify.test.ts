// Task 11: the near-duplicate merge gate lives in synthesize() (hostDuplicateGate.ts), but a case
// with AI disabled never reaches synthesize() at all — resynthesizeInBackground() bails at its
// `!pipeline.hasSynthesisProvider()` guard before any gate runs. Without a separate check, that
// case would sit on an unresolved duplicate forever with no signal. notifyHostDuplicates() runs
// the same derivation import-side, ahead of both early returns, so an AI-disabled install still
// gets told.
import { describe, it, expect, beforeEach, vi } from "vitest";
import type { NotificationEvent } from "../../src/analysis/notifications.js";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AssetOverridesStore } from "../../src/analysis/assetOverrides.js";
import { HostDuplicateDismissalStore } from "../../src/analysis/hostDuplicateDismissals.js";
import { createCaptureAnalysis } from "../../src/composition/captureAnalysis.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { pollFor } from "../helpers/poll.js";

function ev(id: string, asset: string): ForensicEvent {
  return {
    id,
    timestamp: "2026-04-22T11:41:00Z",
    description: "d",
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset,
    sources: ["Sysmon"],
  };
}

let cases: CaseStore;
let stateStore: StateStore;
let dispatchNotify: ReturnType<typeof vi.fn<(event: NotificationEvent) => void>>;

async function seed(assets: string[]): Promise<void> {
  const s = emptyState("c1");
  assets.forEach((a, i) => s.forensicTimeline.push(ev(`e${i}`, a)));
  await stateStore.save(s);
}

// The check is coalesced per case (#2584, hostDuplicateNotify.ts); these tests run it with no
// quiet period so they observe one kick's outcome. Coalescing has its own suite.
function analysis(
  extra: {
    superTimelineStore?: unknown;
    quietMs?: number;
    onHostDuplicates?: (caseId: string) => void;
    jobManager?: unknown;
  } = {},
) {
  return createCaptureAnalysis({
    store: cases,
    options: {
      ...(extra.onHostDuplicates ? { onHostDuplicates: extra.onHostDuplicates } : {}),
      stateStore,
      assetOverridesStore: new AssetOverridesStore(cases),
      hostDuplicateDismissalStore: new HostDuplicateDismissalStore(cases),
      ...(extra.superTimelineStore ? { superTimelineStore: extra.superTimelineStore as never } : {}),
      ...(extra.jobManager ? { jobManager: extra.jobManager as never } : {}),
    },
    hostDuplicateNotify: { quietMs: extra.quietMs ?? 0, importPollMs: 20, importSettleMs: 40 },
    hasAiProvider: () => false,
    getControl: async () => ({ enabled: false }) as never,
    setControl: async () => ({ enabled: false }) as never,
    recordAiError: () => {},
    autoEnrichIfEnabled: () => {},
    dispatchNotify,
  });
}

// notifyHostDuplicates() is deliberately fire-and-forget (`void notifyHostDuplicates(caseId)`), so
// there is no promise the test can await directly. It also does real I/O — StateStore.load()
// round-trips through a worker_threads worker (caseSqliteWorker.ts), and the alias-index +
// dismissal-store loads are each a real fs readFile — so a single setImmediate/microtask tick does
// not reach the dispatchNotify call; measured empirically the full chain takes ~13-18ms. Poll on
// wall-clock time (tests/helpers/poll.ts), the same helper resynthesisCoalescing.test.ts already
// uses to observe this same fire-and-forget function.
const waitForDispatch = () =>
  pollFor(
    () => `dispatchNotify to have been called, last saw ${dispatchNotify.mock.calls.length} call(s)`,
    async () => (dispatchNotify.mock.calls.length > 0 ? true : undefined),
  );

// For a "stays silent" assertion there is no positive signal to poll for — silence is the outcome
// being proven. Wait a fixed budget comfortably above the ~13-18ms measured chain duration (see
// waitForDispatch's comment) before asserting nothing arrived.
const SILENCE_BUDGET_MS = 300;
const waitPastSilenceBudget = () => new Promise((r) => setTimeout(r, SILENCE_BUDGET_MS));

beforeEach(async () => {
  const root = await mkdtemp(join(tmpdir(), "dfir-hostdup-notify-"));
  cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  dispatchNotify = vi.fn();
});

describe("import-time near-duplicate notification", () => {
  it("dispatches one milestone naming both spellings", async () => {
    await seed(["WIN11", "WIN11.windomain.local"]);
    analysis().resynthesizeInBackground("c1");
    await waitForDispatch();
    expect(dispatchNotify).toHaveBeenCalledTimes(1);
    const event = dispatchNotify.mock.calls[0][0];
    expect(event.kind).toBe("milestone");
    expect(JSON.stringify(event)).toContain("win11.windomain.local");
  });

  // With AI off, no "blocked"/"idle" status reaches the dashboard during a long import, so the
  // notification was the only signal and the open dashboard showed no chip until a reload.
  it("tells an open dashboard at the same time as the notification", async () => {
    await seed(["HOST-A", "host-a.corp.example.com"]);
    const told: string[] = [];
    analysis({ onHostDuplicates: (caseId) => told.push(caseId) }).resynthesizeInBackground("c1");
    await waitForDispatch();
    // Refreshed by every check (one before the push is due, then the one that pushes).
    expect(told.length).toBeGreaterThanOrEqual(1);
    expect(new Set(told)).toEqual(new Set(["c1"]));
  });

  it("does not tell the dashboard when nothing is pending", async () => {
    await seed(["WIN11", "DC01"]);
    const told: string[] = [];
    analysis({ onHostDuplicates: (caseId) => told.push(caseId) }).resynthesizeInBackground("c1");
    await waitPastSilenceBudget();
    expect(told).toEqual([]);
  });

  it("stays silent on a case with no duplicates", async () => {
    await seed(["WIN11", "DC01"]);
    analysis().resynthesizeInBackground("c1");
    await waitPastSilenceBudget();
    expect(dispatchNotify).not.toHaveBeenCalled();
  });

  it("stays silent once the pair is dismissed", async () => {
    await seed(["WIN11", "WIN11.windomain.local"]);
    await new HostDuplicateDismissalStore(cases).append("c1", {
      canonical: "win11.windomain.local",
      other: "win11",
      dismissedAt: "t",
      dismissedBy: "a",
    });
    analysis().resynthesizeInBackground("c1");
    await waitPastSilenceBudget();
    expect(dispatchNotify).not.toHaveBeenCalled();
  });

  // #2584: the check reads every host name in the super-timeline. One check per import made a large
  // drop pay one whole-store scan per file. A burst of imports now costs one scan.
  it("a burst of imports scans the super-timeline once, not once per import", async () => {
    await seed(["WIN11", "WIN11.windomain.local"]);
    let scans = 0;
    const superTimelineStore = {
      memoizeScan: async () => {
        scans++;
        return { assets: new Map(), references: new Map() };
      },
    };
    const a = analysis({ superTimelineStore, quietMs: 50 });
    for (let i = 0; i < 40; i++) a.resynthesizeInBackground("c1");
    await waitForDispatch();
    await waitPastSilenceBudget();
    expect(scans).toBe(1);
    expect(dispatchNotify).toHaveBeenCalledTimes(1);
    a.dispose();
  });

  // The analyst is told once the import is over, not between its files, and only once per set.
  it("holds the push while an import job runs, then sends it once", async () => {
    await seed(["HOST-A", "host-a.corp.example.com"]);
    let importing = true;
    const jobManager = { hasActive: (_c: string, kind: string) => importing && kind === "import" };
    const told: string[] = [];
    const a = analysis({ jobManager, onHostDuplicates: (caseId) => told.push(caseId) });
    a.resynthesizeInBackground("c1");
    a.resynthesizeInBackground("c1");
    await waitPastSilenceBudget();
    expect(dispatchNotify).not.toHaveBeenCalled();
    importing = false;
    await waitForDispatch();
    a.resynthesizeInBackground("c1"); // another settle with the same pairs
    await pollFor(
      () => `a second dashboard refresh, saw ${told.length}`,
      async () => (told.length >= 2 ? true : undefined),
    );
    expect(dispatchNotify).toHaveBeenCalledTimes(1);
    a.dispose();
  });
});
