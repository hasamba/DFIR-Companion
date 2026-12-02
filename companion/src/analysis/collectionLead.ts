import { z } from "zod";

// Classified analysis/intel beside playbook.ts, which reads its schema; the builder that turns sweep
// requests into lead details lives with the sweep (secondLook.ts), so this file imports nothing upward.
//
// #3212: a second-look collection lead — a request the sweep could not answer from the raw archive —
// tracked as a Playbook task. The task is an ordinary custom task; this attribution says which lead it
// tracks and which synthesis run asked for it. Every string comes from the server's own synth-meta
// record of the sweep, never from the browser (the #1578 precedent): the browser sends an id only.

/** Title length before the request is clipped; the description always carries it whole. */
const TITLE_MAX = 160;

/** One recorded lead: its id (the search, hashed), the words it was asked in, and what it searched. */
export const collectionLeadDetailSchema = z.object({
  id: z.string(),
  reason: z.string(),
  source: z.string().catch(""),
  keywords: z.array(z.string()).catch([]),
  host: z.string().optional().catch(undefined),
  from: z.string().optional().catch(undefined),
  to: z.string().optional().catch(undefined),
});
export type CollectionLeadDetail = z.infer<typeof collectionLeadDetailSchema>;

/** The synthesis run whose open questions and requests the sweep searched. */
export const leadOriginSchema = z.object({
  synthesizedAt: z.string(),
  synthModel: z.string().optional().catch(undefined),
});
export type LeadOrigin = z.infer<typeof leadOriginSchema>;

export const collectionLeadAttributionSchema = z.object({
  kind: z.literal("second-look-lead"),
  leadId: z.string(),
  request: z.string(),
  sweptAt: z.string(),
  synthesizedAt: z.string(), // "" when the sweep recorded no run (a sweep before any synthesis)
  synthModel: z.string().optional(),
});
export type CollectionLeadAttribution = z.infer<typeof collectionLeadAttributionSchema>;

interface LeadKeyed {
  collectionLead?: { leadId: string };
}

/** One task per lead, whatever its status: a done or skipped task means the analyst already decided. */
export function collectionLeadDuplicate(existing: LeadKeyed, input: LeadKeyed): boolean {
  return (
    !!existing.collectionLead &&
    !!input.collectionLead &&
    existing.collectionLead.leadId === input.collectionLead.leadId
  );
}

function clip(text: string): string {
  return text.length > TITLE_MAX ? `${text.slice(0, TITLE_MAX - 1).trimEnd()}…` : text;
}

function searchedLine(d: CollectionLeadDetail): string {
  const parts = [`terms: ${d.keywords.join(", ") || "(none)"}`];
  if (d.host) parts.push(`host: ${d.host}`);
  if (d.from || d.to) parts.push(`window: ${d.from ?? "…"} to ${d.to ?? "…"}`);
  return parts.join("; ");
}

/** The task a tracked lead becomes — a `NewPlaybookTask` (playbookStore.ts), structurally. */
export interface CollectionLeadTask {
  title: string;
  description: string;
  priority: "medium";
  collectionLead: CollectionLeadAttribution;
}

export function collectionLeadTaskInput(
  d: CollectionLeadDetail,
  sweep: { sweptAt: string; origin?: LeadOrigin },
): CollectionLeadTask {
  const origin = sweep.origin;
  const run = origin
    ? `the synthesis run of ${origin.synthesizedAt}${origin.synthModel ? ` (${origin.synthModel})` : ""}`
    : "a synthesis run (the synthesis run is not recorded for this sweep)";
  return {
    title: clip(`Collect: ${d.reason}`),
    description:
      `${d.reason}\n\n` +
      `Collection lead from the second look of ${sweep.sweptAt}, which searched the open questions of ${run}. ` +
      `The sweep found no matching rows in the raw archive within the case's active window (${searchedLine(d)}). ` +
      "Collect this evidence, import it, then run synthesis again.",
    priority: "medium",
    collectionLead: {
      kind: "second-look-lead",
      leadId: d.id,
      request: d.reason,
      sweptAt: sweep.sweptAt,
      synthesizedAt: origin?.synthesizedAt ?? "",
      ...(origin?.synthModel ? { synthModel: origin.synthModel } : {}),
    },
  };
}
