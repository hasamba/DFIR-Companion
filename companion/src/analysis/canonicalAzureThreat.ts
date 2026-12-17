// The envelope blocks of the Azure traffic analytics threat join (#3724). An NTAIpDetails row marks an
// address as a threat; a flow to or from that address is graded Allowed -> High, Denied -> Low. In one
// upload the importer joins them itself (azureTrafficAnalytics.ts). Across uploads the join reads these
// blocks, stamped by the importer from the raw record, never the row's description:
//   - `azureThreatIntel` on a threat-marked NTAIpDetails row: the address and the threat label;
//   - `azureThreatFlow` on every flow group: whether it was allowed (the grader's own test), and, once
//     a threat verdict graded it, the label and where the verdict came from.
// Kept beside canonicalEvent.ts so the envelope schema stays within its size bound.

import { z } from "zod";

export const azureThreatIntelBlockSchema = z.object({
  ip: z.string().max(64),
  /** e.g. "C2 (traffic analytics threat intelligence)". */
  label: z.string().max(200),
});

/** Where a flow's threat verdict came from: its own upload, a threat row already in the case, or a
 * threat file that arrived after the flow was demoted (promoted from the super-timeline). */
export const AZURE_THREAT_SCOPES = ["upload", "case", "promoted"] as const;
export type AzureThreatScope = (typeof AZURE_THREAT_SCOPES)[number];

export const azureThreatFlowBlockSchema = z.object({
  allowed: z.boolean(),
  /** The threat label that graded this flow; absent while no threat verdict applies ("open"). */
  label: z.string().max(200).optional(),
  scope: z.enum(AZURE_THREAT_SCOPES).optional(),
});

export type AzureThreatIntelBlock = z.infer<typeof azureThreatIntelBlockSchema>;
export type AzureThreatFlowBlock = z.infer<typeof azureThreatFlowBlockSchema>;
