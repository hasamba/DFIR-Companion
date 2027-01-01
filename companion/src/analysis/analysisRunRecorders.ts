import type { EnrichSummary } from "../enrichment/enrichService.js";
import type { AIProvider } from "../providers/provider.js";
import type { AnonPolicy } from "./anonymize.js";
import { claimSnapshot, hashManifestValue } from "./analysisRunHash.js";
import type { AnalysisRunStore } from "./analysisRunStore.js";
import type { AnalysisRunOutput } from "./analysisRunTypes.js";
import type { ScopeWindow } from "./scope.js";
import type { InvestigationState, Severity } from "./stateTypes.js";
import type { SynthFallback, SynthesisCoverage } from "./synthMeta.js";
import {
  busyPeriodSplit,
  duplicateCopiesFolded,
  periodMediumLeftOut,
  refusedRowsLeftOut,
} from "./synthCoverageText.js";

export function uniqueProviderModels(
  providers: Array<AIProvider | undefined>,
): Array<{ provider: string; model: string }> {
  const configured = providers.filter((provider): provider is AIProvider => provider !== undefined);
  return [
    ...new Map(
      configured.map((provider) => [
        `${provider.name}\n${provider.model}`,
        { provider: provider.name, model: provider.model },
      ]),
    ).values(),
  ];
}

interface DeepPassRecord {
  id: string;
  parentRunId?: string;
  startedAt: string;
  status?: "completed" | "failed";
  error?: string;
  provider: string;
  model: string;
  eventIds: string[];
  minSeverity: Severity;
  maxBatches: number;
  rowsPerBatch: number;
  scope: ScopeWindow;
  falsePositiveMarkers: number;
  batchesFailed: number;
  /** #2076: reads the fallback model answered after the configured model's safety filter stopped. */
  batchesOnFallback?: number;
  fallbackModel?: string;
  /** The configured model's label, named in the fallback warning. */
  primaryLabel?: string;
  output: InvestigationState;
  observePrompt: string;
  synthesisPrompt: string;
}

// The record keeps the CONFIGURED model in configuration.model; these lines say what went unread and
// which reads another model answered (#2076), so the record never credits the primary with them.
function deepPassWarnings(input: DeepPassRecord): string[] {
  const warnings: string[] = [];
  if (input.batchesFailed)
    warnings.push(`${input.batchesFailed} batch(es) were not read in full; the server log says why`);
  if (input.batchesOnFallback && input.fallbackModel) {
    warnings.push(
      `${input.batchesOnFallback} batch(es) answered by the fallback model ${input.fallbackModel} ` +
        `after ${input.primaryLabel ?? input.model}'s safety filter stopped them`,
    );
  }
  return warnings;
}

export async function recordDeepPassRun(
  store: AnalysisRunStore | undefined,
  caseId: string,
  input: DeepPassRecord,
): Promise<void> {
  if (!store) return;
  await store.record(caseId, {
    id: input.id,
    kind: "deep-pass",
    parentRunId: input.parentRunId,
    status: input.status,
    error: input.error,
    startedAt: input.startedAt,
    finishedAt: new Date().toISOString(),
    versions: { schema: "deep-pass/v1" },
    input: {
      artifacts: [],
      eventIds: input.eventIds,
      entityIds: [],
      selectionHash: hashManifestValue(input.eventIds),
    },
    configuration: {
      promptHash: hashManifestValue({
        observe: input.observePrompt,
        synthesis: input.synthesisPrompt,
      }),
      provider: input.provider,
      model: input.model,
      parameters: {
        minSeverity: input.minSeverity,
        maxBatches: input.maxBatches,
        rowsPerBatch: input.rowsPerBatch,
      },
      filteringPolicy: {
        scope: { ...input.scope },
        falsePositiveMarkers: input.falsePositiveMarkers,
        infoEventsExcluded: true,
      },
    },
    execution: {
      retries: input.batchesFailed,
      warnings: deepPassWarnings(input),
    },
    output:
      input.status === "failed"
        ? { entityIds: [], hashes: [], claims: [] }
        : {
            entityIds: input.output.findings.map((finding) => finding.id),
            hashes: [
              {
                id: "investigation-conclusions",
                sha256: hashManifestValue(input.output.findings),
              },
            ],
            claims: input.output.findings.map((finding) =>
              claimSnapshot(finding.id, {
                title: finding.title,
                severity: finding.severity,
                description: finding.description,
                evidenceEventIds: finding.relatedEventIds,
              }),
            ),
          },
  });
}

interface SynthesisRecord {
  parentRunId?: string;
  startedAt: string;
  provider: string;
  model: string;
  /** #1601: the concrete model the provider reported serving the call, when it reported one. */
  resolvedModel?: string;
  eventIds: string[];
  inputState: InvestigationState;
  outputState: InvestigationState;
  prompt: string;
  maxEvents: number;
  thinkingTokens: number;
  // #1468: where the thinking budget came from. Spelled out here rather than imported from
  // synthThinking.ts (analysis/ai) — the recorder sits in analysis/case and may not import upward.
  thinkingSource: "toggle" | "env" | "off";
  correlationWindowSeconds: number;
  anonymizationPolicy: AnonPolicy;
  scope: ScopeWindow;
  falsePositiveMarkers: number;
  infoEventsExcluded: boolean;
  observationsIncluded: boolean;
  parseRetries: number;
  coverage: SynthesisCoverage;
  /** #1754: findings that cite no event, and whether the citation retry ran — already worded. */
  citationWarnings?: string[];
  /** #2603: the fallback model answered after the synthesis model's safety filter stopped it. */
  synthFallback?: SynthFallback;
}

// #2603: same wording family as deepPassWarnings. configuration.model already names the fallback
// that answered; this line says it was a fallback and which model was stopped.
function synthesisFallbackWarning(f: SynthFallback | undefined): string[] {
  if (!f) return [];
  const times = `${f.safetyStops} ${f.safetyStops === 1 ? "time" : "times"}`;
  return [`answered by the fallback model ${f.to} after ${f.from}'s safety filter stopped it ${times}`];
}

export async function recordSynthesisRun(
  store: AnalysisRunStore | undefined,
  caseId: string,
  input: SynthesisRecord,
): Promise<void> {
  if (!store) return;
  await store.record(caseId, {
    kind: "synthesis",
    parentRunId: input.parentRunId,
    startedAt: input.startedAt,
    finishedAt: new Date().toISOString(),
    versions: { schema: "synthesis/v1" },
    input: {
      artifacts: [],
      eventIds: input.eventIds,
      entityIds: input.inputState.iocs.map((ioc) => ioc.id),
      selectionHash: hashManifestValue({
        eventIds: [...input.eventIds].sort(),
        existingFindingIds: input.inputState.findings.map((finding) => finding.id).sort(),
      }),
    },
    configuration: {
      promptHash: hashManifestValue(input.prompt),
      provider: input.provider,
      model: input.model,
      ...(input.resolvedModel ? { resolvedModel: input.resolvedModel } : {}),
      parameters: {
        maxEvents: input.maxEvents,
        thinkingTokens: input.thinkingTokens,
        thinkingSource: input.thinkingSource,
        correlationWindowSeconds: input.correlationWindowSeconds,
      },
      anonymizationPolicy: {
        enabled: input.anonymizationPolicy.enabled,
        categories: { ...input.anonymizationPolicy.categories },
        redactSecrets: input.anonymizationPolicy.redactSecrets,
        maskPublicIps: input.anonymizationPolicy.maskPublicIps,
      },
      filteringPolicy: {
        scope: { ...input.scope },
        falsePositiveMarkers: input.falsePositiveMarkers,
        infoEventsExcluded: input.infoEventsExcluded,
        observationsIncluded: input.observationsIncluded,
      },
    },
    execution: {
      retries: input.parseRetries,
      warnings: [
        ...synthesisFallbackWarning(input.synthFallback),
        ...(input.coverage.omittedBudget > 0
          ? [`${input.coverage.omittedBudget} event(s) omitted by the prompt budget`]
          : []),
        ...(input.coverage.omittedHighSeverity > 0
          ? [`${input.coverage.omittedHighSeverity} high-severity event(s) used deterministic backfill`]
          : []),
        ...(input.coverage.omittedCloudOperations > 0
          ? [`${input.coverage.omittedCloudOperations} cloud operation(s) not sent to the AI`]
          : []),
        ...[
          refusedRowsLeftOut(input.coverage.refusedRows),
          busyPeriodSplit(input.coverage),
          periodMediumLeftOut(input.coverage.periodMediumCut),
        ].filter(Boolean),
        ...(input.coverage.foldedCopies > 0 ? [duplicateCopiesFolded(input.coverage.foldedCopies)] : []),
        ...(input.citationWarnings ?? []),
      ],
    },
    output: {
      entityIds: input.outputState.findings.map((finding) => finding.id),
      hashes: [
        {
          id: "investigation-conclusions",
          sha256: hashManifestValue({
            findings: input.outputState.findings,
            attackerPath: input.outputState.attackerPath,
            keyQuestions: input.outputState.keyQuestions,
            nextSteps: input.outputState.nextSteps,
          }),
        },
      ],
      claims: input.outputState.findings.map((finding) =>
        claimSnapshot(finding.id, {
          title: finding.title,
          severity: finding.severity,
          description: finding.description,
          evidenceEventIds: finding.relatedEventIds,
        }),
      ),
    },
  });
}

interface EnrichmentRecord {
  parentRunId?: string;
  startedAt: string;
  providerNames: string[];
  force: boolean;
  maxIocs: number;
  delayMs: number;
  /**
   * The process events the chain validation looked at (every event with processName and
   * parentName), or none when no chain-capable provider ran: the run then read no events (#1887).
   */
  eventIds: string[];
  /** The IOCs the run considered. */
  iocIds: string[];
  /** The case as saved, from investigationOutput or investigationOutputOfCase. */
  output: AnalysisRunOutput;
  summary: EnrichSummary;
}

export async function recordEnrichmentRun(
  store: AnalysisRunStore | undefined,
  caseId: string,
  input: EnrichmentRecord,
): Promise<void> {
  if (!store) return;
  await store.record(caseId, {
    kind: "enrichment",
    parentRunId: input.parentRunId,
    startedAt: input.startedAt,
    finishedAt: new Date().toISOString(),
    versions: {
      schema: "enrichment/v1",
      data: hashManifestValue([...input.providerNames].sort()),
    },
    input: {
      artifacts: [],
      eventIds: input.eventIds,
      entityIds: input.iocIds,
    },
    configuration: {
      provider: input.providerNames.join(","),
      parameters: {
        force: input.force,
        maxIocs: input.maxIocs,
        delayMs: input.delayMs,
      },
      filteringPolicy: {
        enabledProviders: input.providerNames,
        alreadyEnrichedSkipped: !input.force,
      },
    },
    execution: {
      retries: 0,
      warnings: [
        ...(input.summary.errors ? [`${input.summary.errors} provider lookup error(s)`] : []),
        ...(input.summary.unavailable.length
          ? [`unavailable providers: ${input.summary.unavailable.join(", ")}`]
          : []),
        // The cap deferring work is a property of THIS run, and the ledger is what a reviewer
        // reads to know whether the case was enriched completely.
        ...(input.summary.capped ? [`${input.summary.capped} IOC(s) deferred by maxIocs`] : []),
      ],
    },
    output: input.output,
  });
}
