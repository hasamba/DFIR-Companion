import { describe, it, expect, beforeEach, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../../src/storage/caseStore.js";
import { HypothesisStore } from "../../../src/analysis/hypothesisStore.js";
import { EvidenceAttestationStore } from "../../../src/analysis/evidenceAttestationStore.js";
import { autoGenerateHypotheses } from "../../../src/analysis/ai/synthesisHypotheses.js";
import { buildHostAliasIndex } from "../../../src/analysis/hostAlias.js";
import type { SynthesisContext } from "../../../src/analysis/ai/synthesis.js";
import type { InvestigationState } from "../../../src/analysis/stateTypes.js";

// No hosts in play here (#1111's wiring test only): an empty alias index behaves exactly like the
// pre-#1110 unscoped case-wide check, which this test's fixtures rely on.
const NO_HOSTS = buildHostAliasIndex([], {});

// Thin-wiring test for #1111: autoGenerateHypotheses must load the case's own ACTIVE attestations
// and pass them into gateRefutedSeeds. The gate's own coverage/disclosure logic is exhaustively
// covered in refutationGate.test.ts — this only pins that the plumbing between the two is correct.

let cases: CaseStore;

function ctxWith(
  evidenceAttestationStore?: EvidenceAttestationStore,
  hypothesisStore: HypothesisStore = new HypothesisStore(cases),
  warn = vi.fn(),
): SynthesisContext {
  return {
    log: { warn, info: vi.fn(), error: vi.fn(), debug: vi.fn() },
    opts: {
      hypothesisStore,
      ...(evidenceAttestationStore ? { evidenceAttestationStore } : {}),
    },
  } as unknown as SynthesisContext;
}

const STATE: InvestigationState = {
  forensicTimeline: [],
  iocs: [],
} as unknown as InvestigationState;

beforeEach(async () => {
  const root = await mkdtemp(join(tmpdir(), "dfir-synth-hyp-"));
  cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
});

function rawHypothesis(title: string) {
  return {
    title,
    description: "",
    expectedOutcome: "",
    status: "refuted" as const,
    relatedTechniques: [],
    relatedEventIds: [],
    relatedIocIds: [],
    contradictingEventIds: [],
    discriminator: "",
    subjectScope: "",
    subjectHosts: [],
  };
}

describe("autoGenerateHypotheses — evidence attestation wiring (#1111)", () => {
  it("an active attestation lets a refutation the collection alone cannot support still stand", async () => {
    const attestationStore = new EvidenceAttestationStore(cases);
    await attestationStore.attest("c1", {
      evidenceClass: "execution",
      confirmedBy: "a.analyst@example.invalid",
      confirmedAt: "2026-08-13T09:41:00Z",
      reason: "Reviewed the full Prefetch and Sysmon export against the incident window",
    });
    const ctx = ctxWith(attestationStore);
    await autoGenerateHypotheses(
      ctx,
      "c1",
      [rawHypothesis("The payload never ran on the host")],
      STATE,
      [],
      NO_HOSTS,
    );
    const stored = await new HypothesisStore(cases).load("c1");
    expect(stored[0].status).toBe("refuted");
    expect(stored[0].description).toContain("analyst-attested coverage");
  });

  it("without an evidenceAttestationStore wired, behaves exactly as before (backward compatible)", async () => {
    const ctx = ctxWith(undefined);
    await autoGenerateHypotheses(
      ctx,
      "c1",
      [rawHypothesis("The payload never ran on the host")],
      STATE,
      [],
      NO_HOSTS,
    );
    const stored = await new HypothesisStore(cases).load("c1");
    expect(stored[0].status).toBe("unknown");
  });
});

// #3206: the hypothesis step runs after the case is saved. A failure in it (an unreadable attestation
// file, a failed hypothesis write) must be logged and never fail the run — otherwise the run record,
// the skip hash and the dashboard push that follow it are all skipped for a synthesis already on disk.
describe("autoGenerateHypotheses — a failure never fails the synthesis run (#3206)", () => {
  it("an attestation store that throws is logged, not rethrown", async () => {
    const warn = vi.fn();
    const broken = {
      activeAttestations: () => Promise.reject(new Error("Unexpected token in attestations")),
    } as unknown as EvidenceAttestationStore;
    const ctx = ctxWith(broken, undefined, warn);
    await expect(
      autoGenerateHypotheses(ctx, "c1", [rawHypothesis("The payload never ran")], STATE, [], NO_HOSTS),
    ).resolves.toBeUndefined();
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn.mock.calls[0][0]).toContain("hypothesis");
    expect(warn.mock.calls[0][0]).toContain("Unexpected token in attestations");
    expect(warn.mock.calls[0][0]).not.toContain("The payload never ran");
    expect(warn.mock.calls[0][1]).toEqual({ caseId: "c1" });
  });

  it("a hypothesis write that fails is logged, not rethrown", async () => {
    const warn = vi.fn();
    const store = new HypothesisStore(cases);
    vi.spyOn(store, "applyAutoGenerated").mockRejectedValue(new Error("ENOSPC: no space left"));
    const ctx = ctxWith(undefined, store, warn);
    await expect(
      autoGenerateHypotheses(ctx, "c1", [rawHypothesis("The payload never ran")], STATE, [], NO_HOSTS),
    ).resolves.toBeUndefined();
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn.mock.calls[0][0]).toContain("ENOSPC: no space left");
  });
});
