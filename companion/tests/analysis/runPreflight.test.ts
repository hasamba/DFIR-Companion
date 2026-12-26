// #4168: a synthesis with the Presidio analyzer down used to back up the case, load it and build the
// whole prompt before the scan found nobody answering. The run now asks the analyzer first.
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { runAiPreview } from "../../src/analysis/ai/aiPreviewScope.js";
import {
  PREFLIGHT_HOLD_READ_MS,
  PRESIDIO_PREFLIGHT_RETRY_MS,
  presidioPreflight,
  type RunPreflightContext,
} from "../../src/analysis/ai/runPreflight.js";
import { AnonControlStore } from "../../src/analysis/anonControl.js";
import { AssetOverridesStore } from "../../src/analysis/assetOverrides.js";
import { HostDuplicateDismissalStore } from "../../src/analysis/hostDuplicateDismissals.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import {
  PRESIDIO_SAMPLE_TEXT,
  PresidioScanError,
  PresidioTimeoutError,
  type PresidioClient,
} from "../../src/analysis/presidio.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { createConsoleLogger } from "../../src/logging/logger.js";
import type { AIProvider, AnalyzeRequest } from "../../src/providers/provider.js";
import { CaseStore } from "../../src/storage/caseStore.js";

const URL_ = "http://localhost:5002";
const refused = () => new Error("fetch failed");
const timedOut = () => new PresidioTimeoutError(5_000, 80);

/** A health client that answers `script` in order (an Error is thrown), then answers cleanly. */
function health(...script: Array<Error | "ok">) {
  const texts: string[] = [];
  const client: PresidioClient = {
    analyze: async (text) => {
      texts.push(text);
      const next = script[texts.length - 1];
      if (next instanceof Error) throw next;
      return [];
    },
  };
  return { client, texts };
}
const down = () => health(refused(), refused(), refused(), refused(), refused(), refused());

const DELTA = JSON.stringify({
  findings: [],
  iocs: [],
  mitreTechniques: [],
  forensicEvents: [],
  threadsOpened: [],
  threadsClosed: [],
  timelineNote: "",
  summary: "s",
  evidenceRequests: [{ keywords: ["rsync"], reason: "rows the prompt did not show" }],
});

class CountingProvider implements AIProvider {
  readonly name = "stub";
  readonly model = "stub-model";
  readonly requests: AnalyzeRequest[] = [];
  async analyze(req: AnalyzeRequest) {
    this.requests.push(req);
    return { rawText: DELTA };
  }
}

const ev = (id: string, asset: string, description = "suspicious logon"): ForensicEvent => ({
  id,
  timestamp: "2026-04-22T11:41:00Z",
  description,
  severity: "High",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset,
});

let cases: CaseStore;
let stateStore: StateStore;
let anonStore: AnonControlStore;
let superTimelineStore: SuperTimelineStore;
let provider: CountingProvider;

async function seed(assets: string[]): Promise<void> {
  await stateStore.save({ ...emptyState("c1"), forensicTimeline: assets.map((a, i) => ev(`e${i}`, a)) });
}

const presidioWith = (healthClient?: PresidioClient) => ({
  client: { analyze: async () => [] },
  url: URL_,
  minScore: 0.6,
  ...(healthClient ? { healthClient } : {}),
  healthRetryMs: 1,
});

const pipelineWith = (healthClient?: PresidioClient) =>
  new AnalysisPipeline({
    provider,
    stateStore,
    anonStore,
    superTimelineStore,
    assetOverridesStore: new AssetOverridesStore(cases),
    hostDuplicateDismissalStore: new HostDuplicateDismissalStore(cases),
    presidio: presidioWith(healthClient),
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/png" }),
  });

/** The check alone, with the real 3 s wait (drive it with fake timers). */
const contextWith = (
  healthClient: PresidioClient,
  extra: Partial<RunPreflightContext["opts"]> = {},
): RunPreflightContext => ({
  log: createConsoleLogger("error"),
  opts: {
    stateStore,
    presidio: { client: { analyze: async () => [] }, url: URL_, minScore: 0.6, healthClient },
    anonStore,
    ...extra,
  },
});

const failure = (work: Promise<unknown>): Promise<Error> =>
  work.then(
    () => {
      throw new Error("expected the run to stop");
    },
    (err: Error) => err,
  );

beforeEach(async () => {
  cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-preflight-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  anonStore = new AnonControlStore(cases);
  superTimelineStore = new SuperTimelineStore(cases);
  provider = new CountingProvider();
  await seed(["srv-01"]);
});

afterEach(() => vi.useRealTimers());

describe("synthesize() with the analyzer down (#4168)", () => {
  it("stops after two refused checks, before the case load and the model", async () => {
    const h = down();
    const load = vi.spyOn(stateStore, "load");
    const err = await failure(pipelineWith(h.client).synthesize("c1", { force: true }));
    expect(err).toBeInstanceOf(PresidioScanError);
    expect(err.message).toMatch(
      /^Presidio is not reachable at http:\/\/localhost:5002\. The AI call did not/,
    );
    expect(err.message).toMatch(/untick Presidio for this case/);
    expect(err.message).not.toMatch(/Also on hold/);
    // Only the fixed synthetic sample is sent, never case text.
    expect(h.texts).toEqual([PRESIDIO_SAMPLE_TEXT, PRESIDIO_SAMPLE_TEXT]);
    expect(load).not.toHaveBeenCalled();
    expect(provider.requests).toHaveLength(0);
  });

  it("runs when the second check answers", async () => {
    const h = health(refused(), "ok");
    await pipelineWith(h.client).synthesize("c1", { force: true });
    expect(h.texts).toHaveLength(2);
    expect(provider.requests.length).toBeGreaterThan(0);
  });

  it("does not stop on a check that timed out — a busy analyzer is not a dead one", async () => {
    const h = health(timedOut());
    await pipelineWith(h.client).synthesize("c1", { force: true });
    expect(h.texts).toHaveLength(1);
    expect(provider.requests.length).toBeGreaterThan(0);
  });

  it("does not stop when the second check times out", async () => {
    const h = health(refused(), timedOut());
    await pipelineWith(h.client).synthesize("c1", { force: true });
    expect(h.texts).toHaveLength(2);
    expect(provider.requests.length).toBeGreaterThan(0);
  });

  it("names the duplicate-host hold at the same time, as a count without host names", async () => {
    await seed(["srv-01", "srv-01.example.test", "srv-02", "srv-02.example.test"]);
    const err = await failure(pipelineWith(down().client).synthesize("c1", { force: true }));
    expect(err).toBeInstanceOf(PresidioScanError);
    expect(err.message).toContain("Also on hold: 2 possible duplicate hosts awaiting a merge decision");
    expect(err.message).toContain("Duplicate Hosts panel");
    expect(err.message).not.toMatch(/srv-0/);
  });
});

describe("the check does not run when the gate would not (#4168)", () => {
  it.each([
    ["masking is off for the case", { enabled: false }],
    ["Presidio is off for the case", { presidio: false }],
  ])("%s", async (_why, patch) => {
    await anonStore.save("c1", { ...(await anonStore.load("c1")), ...patch });
    const h = down();
    await pipelineWith(h.client).presidioPreflight("c1");
    expect(h.texts).toHaveLength(0);
  });

  it("no analyzer is configured, or none was wired for the check", async () => {
    const h = down();
    await presidioPreflight(contextWith(h.client, { presidio: undefined }), "c1");
    await pipelineWith(undefined).presidioPreflight("c1");
    expect(h.texts).toHaveLength(0);
  });

  it("an AI preview is running: it reports the failed scan itself", async () => {
    const h = down();
    await superTimelineStore.query("c1", {}); // opened once: a preview may not write storage upkeep
    const result = await runAiPreview(() => pipelineWith(h.client).synthesize("c1", { force: true }));
    expect(result).toMatchObject({ outcome: "captured" });
    expect(h.texts).toHaveLength(0);
  });
});

describe("the wait between the two checks (#4168)", () => {
  const fake = () => vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });

  it("is three seconds", async () => {
    // Loaded before the clock is faked: file reads need real time.
    const control = await anonStore.load("c1");
    fake();
    const h = down();
    const ctx = contextWith(h.client, { anonStore: { load: async () => control } as never });
    const stopped = failure(presidioPreflight(ctx, "c1"));
    await vi.advanceTimersByTimeAsync(PRESIDIO_PREFLIGHT_RETRY_MS - 1);
    expect(PRESIDIO_PREFLIGHT_RETRY_MS).toBe(3_000);
    expect(h.texts).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(await stopped).toBeInstanceOf(PresidioScanError);
    expect(h.texts).toHaveLength(2);
  });

  it("ends at once when the job is cancelled, with no second check", async () => {
    const h = down();
    const job = new AbortController();
    const stopped = failure(presidioPreflight(contextWith(h.client), "c1", job.signal));
    await vi.waitFor(() => expect(h.texts).toHaveLength(1));
    job.abort();
    expect((await stopped).name).toBe("AbortError");
    expect(h.texts).toHaveLength(1);
  });

  it.each([
    ["never answers", () => new Promise<never>(() => undefined)],
    ["fails", () => Promise.reject(new Error("state unreadable"))],
  ])("a duplicate-host read that %s does not hold back the message", async (_how, load) => {
    const control = await anonStore.load("c1");
    fake();
    const ctx = contextWith(down().client, {
      anonStore: { load: async () => control } as never,
      hostDuplicateDismissalStore: { load } as never,
    });
    const stopped = failure(presidioPreflight(ctx, "c1"));
    await vi.advanceTimersByTimeAsync(PRESIDIO_PREFLIGHT_RETRY_MS + PREFLIGHT_HOLD_READ_MS);
    const err = await stopped;
    expect(err).toBeInstanceOf(PresidioScanError);
    expect(err.message).not.toMatch(/Also on hold/);
  });
});

describe("the other runs that end in a synthesis (#4168)", () => {
  it("a deep pass reads no batch", async () => {
    const h = down();
    const err = await failure(pipelineWith(h.client).deepPass("c1", { minSeverity: "High" }));
    expect(err).toBeInstanceOf(PresidioScanError);
    expect(h.texts).toHaveLength(2);
    expect(provider.requests).toHaveLength(0);
  });

  it("a deep pass cancelled during the check ends as cancelled, not as an error", async () => {
    const job = new AbortController();
    const client: PresidioClient = {
      analyze: async () => {
        job.abort();
        throw refused();
      },
    };
    const result = await pipelineWith(client).deepPass("c1", { minSeverity: "High", signal: job.signal });
    expect(result.aborted).toBe(true);
    expect(provider.requests).toHaveLength(0);
  });

  it("a second look promotes nothing when its re-synthesis could not finish", async () => {
    await pipelineWith(health("ok").client).synthesize("c1", { force: true });
    await superTimelineStore.append("c1", [ev("rawhit", "srv-01", "rsync -a /data archive.zip")]);
    const onPromotionStarted = vi.fn();
    const err = await failure(pipelineWith(down().client).secondLook("c1", { onPromotionStarted }));
    expect(err).toBeInstanceOf(PresidioScanError);
    expect(onPromotionStarted).not.toHaveBeenCalled();
    expect((await stateStore.load("c1")).forensicTimeline.map((e) => e.id)).toEqual(["e0"]);
  });

  it("a second look without re-synthesis needs no analyzer and does not ask it", async () => {
    const h = down();
    await superTimelineStore.append("c1", [ev("rawhit", "srv-01", "rsync -a /data archive.zip")]);
    await pipelineWith(h.client).secondLook("c1", { resynthesize: false });
    expect(h.texts).toHaveLength(0);
  });
});
