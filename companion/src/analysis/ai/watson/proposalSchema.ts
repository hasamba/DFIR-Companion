import { z } from "zod";
import type { Finding, ForensicEvent, InvestigationQuestion, NextStep } from "../../stateTypes.js";
import { pendingMarkerSchema } from "./decisionMarker.js";
import type { WatsonProposal } from "./types.js";

// The persisted shape of one Watson proposal: a lenient parse for the chat file. A proposal that
// does not parse is dropped, never the whole chat. zod strips keys a schema does not name, so every
// field a proposal carries is named here, or it would vanish on the next save.

const withId = <T>() =>
  z.custom<T>((v) => typeof v === "object" && v !== null && typeof (v as { id?: unknown }).id === "string");

const question = withId<InvestigationQuestion>();
const finding = withId<Finding>();
const event = withId<ForensicEvent>();
const step = withId<NextStep>();

const common = {
  id: z.string(),
  turnId: z.string(),
  status: z.enum(["pending", "applied", "rejected", "undone", "launching", "uncertain"]),
  appliedBy: z.string().optional(),
  appliedAt: z.string().optional(),
  ...pendingMarkerSchema,
};

const createdRows = {
  createdEventIds: z.array(z.string()).optional(),
  promotedAt: z.string().optional(),
};

// D9b: a malformed list drops to undefined, never the proposal.
const rawEvidence = { rawEvidenceIds: z.array(z.string()).optional().catch(undefined) };

const questionProposal = z.object({
  ...common,
  ...rawEvidence,
  kind: z.enum(["question_update", "question_new"]),
  questionId: z.string(),
  targetId: z.string().optional(),
  before: question.optional(),
  after: question,
});

const findingProposal = z.object({
  ...common,
  ...rawEvidence,
  ...createdRows,
  kind: z.enum(["finding_new", "finding_update"]),
  targetId: z.string(),
  before: finding.optional(),
  after: finding,
  pasteLineEvents: z.array(event).catch([]),
  keptEventIds: z.array(z.string()).optional().catch(undefined),
});

const nextStepProposal = z.object({
  ...common,
  ...rawEvidence,
  kind: z.literal("next_step_new"),
  targetId: z.string(),
  after: step,
});

const nextStepUpdateProposal = z.object({
  ...common,
  ...rawEvidence,
  kind: z.literal("next_step_update"),
  targetId: z.string(),
  before: step,
  after: step.nullable(),
  why: z.string().catch(""),
  index: z.number().int().nonnegative().catch(0),
});

// #2682: a malformed severity drops to undefined; the writer then refuses a demotion (fail closed).
const findingReviewProposal = z.object({
  ...common,
  ...rawEvidence,
  kind: z.literal("finding_review"),
  targetId: z.string(),
  action: z.enum(["demote", "dismiss"]),
  severity: z.enum(["Critical", "High", "Medium", "Low", "Info"]).optional().catch(undefined),
  why: z.string().catch(""),
  eventIds: z.array(z.string()).catch([]),
  before: finding,
  seenEventIds: z.array(z.string()).optional().catch(undefined),
  key: z.string().optional().catch(undefined),
});

const reportTextProposal = z.object({
  ...common,
  ...rawEvidence,
  kind: z.literal("report_text"),
  targetId: z.string(),
  field: z.enum(["conclusions", "investigationLimitations"]),
  before: z.string(),
  after: z.string(),
});

const eventPromoteProposal = z.object({
  ...common,
  ...createdRows,
  kind: z.literal("event_promote"),
  targetId: z.string(),
  events: z.array(event),
  pasteId: z.string().optional(),
  source: z.literal("supertimeline").optional().catch(undefined),
  landedRows: z
    .array(
      z.object({
        id: z.string(),
        severity: z.enum(["Critical", "High", "Medium", "Low", "Info"]),
        description: z.string(),
      }),
    )
    .optional()
    .catch(undefined),
});

// A malformed risk drops to undefined: the writer's recheck is then strict and refuses (fail closed).
const riskAccepted = z
  .object({ by: z.string(), at: z.string(), reasons: z.array(z.string()) })
  .optional()
  .catch(undefined);

const veloLaunchProposal = z.object({
  ...common,
  kind: z.literal("velo_launch"),
  targetId: z.string(),
  mode: z.enum(["hunt", "collection"]),
  hostname: z.string().optional(),
  title: z.string(),
  vql: z.string(),
  fingerprint: z.string(),
  fingerprints: z.array(z.string()).catch([]),
  launched: z
    .object({
      huntId: z.string().optional(),
      clientId: z.string().optional(),
      flowId: z.string().optional(),
      serverSetId: z.string().optional(),
      at: z.string(),
      by: z.string(),
      riskAccepted,
    })
    .optional()
    .catch(undefined),
  risk: z
    .object({
      reasons: z.array(z.string()),
      checks: z.array(z.string()),
      display: z.array(z.string()).optional().catch(undefined),
    })
    .optional()
    .catch(undefined),
  resolvedBy: z.string().optional().catch(undefined),
  launching: z
    .object({
      at: z.string(),
      by: z.string(),
      fingerprint: z.string(),
      planned: z.array(z.string()).optional().catch(undefined),
      reserved: z.array(z.string()).catch([]),
      error: z.string().optional(),
      riskAccepted,
    })
    .optional()
    .catch(undefined),
  watch: z
    .object({
      deadline: z.string(),
      state: z.enum(["watching", "finished", "failed", "timeout"]),
      ingested: z.literal(true).optional().catch(undefined),
      ingesting: z.literal(true).optional().catch(undefined),
      notified: z.literal(true).optional().catch(undefined),
      truncated: z.literal(true).optional().catch(undefined),
      total: z.number().optional().catch(undefined),
      rows: z.number().optional().catch(undefined),
      added: z.number().optional().catch(undefined),
      proposalIds: z.array(z.string()).optional().catch(undefined),
      error: z.string().optional().catch(undefined),
    })
    .optional()
    .catch(undefined),
});

// #2666: a CrowdStrike Next-Gen SIEM search card. A malformed watch drops to undefined.
const csSearchProposal = z.object({
  ...common,
  kind: z.literal("cs_search"),
  targetId: z.string(),
  title: z.string(),
  query: z.string(),
  start: z.string(),
  end: z.string(),
  repository: z.string(),
  launched: z.object({ jobId: z.string(), at: z.string(), by: z.string() }).optional().catch(undefined),
  watch: z
    .object({
      state: z.enum(["running", "finished", "failed"]),
      rows: z.number().optional().catch(undefined),
      added: z.number().optional().catch(undefined),
      truncated: z.literal(true).optional().catch(undefined),
      text: z.string().optional().catch(undefined),
      notified: z.literal(true).optional().catch(undefined),
    })
    .optional()
    .catch(undefined),
});

export const proposalSchema: z.ZodType<WatsonProposal, z.ZodTypeDef, unknown> = z.union([
  questionProposal,
  findingProposal,
  nextStepProposal,
  nextStepUpdateProposal,
  findingReviewProposal,
  reportTextProposal,
  eventPromoteProposal,
  veloLaunchProposal,
  csSearchProposal,
]);
