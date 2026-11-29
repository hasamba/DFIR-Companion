import { AI_ERROR_KINDS, type AiErrorKind } from "./operationalMetrics.js";
import type { OperationalDiagnostics } from "./operationalDiagnostics.js";
import { AI_ROLE_LABELS } from "./localAiProvider.js";

// #3115: only the fixed role names ever reach the bundle — never a provider, model or URL.
const KNOWN_ROLE_LABELS: ReadonlySet<string> = new Set(Object.values(AI_ROLE_LABELS));

export interface SupportBundleInput {
  generatedAt: string;
  version: string;
  uptimeMs: number;
  disk: { totalBytes: number; freeBytes: number; usedPct: number; level: string };
  cases: { count: number; open: number; closed: number; archived: number };
  queue: { queued: number; running: number; stalled: number };
  ai: {
    configured: boolean;
    local: boolean;
    externalRoles?: readonly string[];
    restartPending?: boolean;
    errorsByKind: Record<string, number>;
  };
  operational: OperationalDiagnostics | null;
}

export interface SupportBundle {
  schemaVersion: 1;
  generatedAt: string;
  application: { name: "DFIR Companion"; version: string; node: string; platform: string };
  system: {
    uptimeMs: number;
    disk: SupportBundleInput["disk"];
    caseCounts: SupportBundleInput["cases"];
    queue: SupportBundleInput["queue"];
    ai: {
      configured: boolean;
      local: boolean;
      // #3115: the AI roles that can send case data off this machine, by their fixed names.
      externalRoles: string[];
      // #3121: a saved AI change waits for a restart — a boolean only, never a key, URL or model.
      restartPending: boolean;
      errorsByKind: Partial<Record<AiErrorKind, number>>;
    };
  };
  operational: OperationalDiagnostics | null;
  redactions: {
    secrets: "excluded";
    caseEvidence: "excluded";
    caseIdentifiers: "excluded";
    evidenceFilenames: "excluded";
    hostnamesAndUsers: "excluded";
    iocs: "excluded";
    absolutePaths: "excluded";
  };
}

function safeErrorCounts(input: Readonly<Record<string, number>>): Partial<Record<AiErrorKind, number>> {
  return Object.fromEntries(
    AI_ERROR_KINDS.flatMap((kind) => {
      const value = input[kind];
      return value !== undefined && Number.isFinite(value) && value > 0 ? [[kind, Math.floor(value)]] : [];
    }),
  );
}

/** Build the deliberately aggregate-only payload shown before a support download. */
export function buildSupportBundle(input: SupportBundleInput): SupportBundle {
  return {
    schemaVersion: 1,
    generatedAt: input.generatedAt,
    application: {
      name: "DFIR Companion",
      version: input.version,
      node: process.version,
      platform: process.platform,
    },
    system: {
      uptimeMs: Math.max(0, input.uptimeMs),
      disk: { ...input.disk },
      caseCounts: { ...input.cases },
      queue: { ...input.queue },
      ai: {
        configured: input.ai.configured,
        local: input.ai.local,
        externalRoles: (input.ai.externalRoles ?? []).filter((r) => KNOWN_ROLE_LABELS.has(r)),
        restartPending: input.ai.restartPending === true,
        errorsByKind: safeErrorCounts(input.ai.errorsByKind),
      },
    },
    operational: input.operational,
    redactions: {
      secrets: "excluded",
      caseEvidence: "excluded",
      caseIdentifiers: "excluded",
      evidenceFilenames: "excluded",
      hostnamesAndUsers: "excluded",
      iocs: "excluded",
      absolutePaths: "excluded",
    },
  };
}
