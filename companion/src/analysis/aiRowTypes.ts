/** Which AI path created a forensic row (#4064). Absent: the row is imported evidence. */
export const AI_EXTRACTIONS = ["screenshot", "csv", "log", "agent"] as const;

export type AiExtraction = (typeof AI_EXTRACTIONS)[number];

export interface AiRowFields {
  // Written by our code on the rows an AI path creates; a model's claim of it is stripped. See aiRows.ts.
  aiExtraction?: AiExtraction;
}
