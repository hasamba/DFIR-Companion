// The list the analyst checked and what the check found, kept with the case (#4385) in
// state/indicator-check.json. It is NOT part of InvestigationState, so synthesis and Watson cannot
// see it, and a restore never rewinds it (NEVER_SNAPSHOT_STATE_FILES).

import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import { withCaseWrite } from "../storage/caseIncarnation.js";
import type { CaseStore } from "../storage/caseStore.js";
import { MAX_LIST_BYTES, MAX_LIST_VALUES } from "./indicatorList.js";
import { replaceStateFile } from "../storage/lenientRows.js";

export const INDICATOR_CHECK_FILE = "indicator-check.json";

const count = z.number().int().nonnegative();
const valueSchema = z.object({
  raw: z.string(),
  value: z.string().max(600),
  type: z.enum(["ip", "range", "domain", "hash", "file", "url"]),
  line: count,
  ambiguous: z.boolean().optional(),
});
const resultSchema = z.object({
  rows: count,
  occurrences: count,
  forensicRows: count,
  superOnlyRows: count,
  labRows: count,
  subdomainRows: count,
  undatedRows: count,
  aggregatedRows: count,
  hosts: z.array(z.string()),
  moreHosts: z.boolean(),
  firstSeen: z.string().optional(),
  lastSeen: z.string().optional(),
  forensicIds: z.array(z.string()),
  superIds: z.array(z.string()),
  common: z.array(z.string()),
  ioc: z.object({ id: z.string(), verdict: z.string().optional() }).optional(),
});
// What was last seen of the forensic rows: the checked rows' digest, and whether the case's rows
// still matched it at this gate (analysis/indicatorCheckStamp.ts).
const seenSchema = z.object({
  digest: z.string(),
  generation: z.number().int(),
  mark: z.string(),
  changed: z.boolean(),
});
export type ForensicSeen = z.infer<typeof seenSchema>;

const lossesSchema = z.object({
  evictedRows: count,
  evictedFrom: z.string(),
  evictedTo: z.string(),
  cutGroups: count,
  cutRowsKept: count,
  filesNotImported: count,
  filesUnknown: z.boolean(),
});
const recordSchema = z.object({
  version: z.literal(1),
  listText: z.string().max(MAX_LIST_BYTES),
  values: z.array(valueSchema).max(MAX_LIST_VALUES),
  unread: z.array(z.object({ line: count, text: z.string(), reason: z.string() })),
  unreadTotal: count,
  run: z.object({
    /** New for every check: ticks and add/promote requests belong to one of them. */
    id: z.string(),
    at: z.string(),
    author: z.string(),
    status: z.enum(["running", "done", "cancelled", "failed", "interrupted"]),
    rowsForensic: count,
    rowsSuperOnly: count,
    changedDuringRun: z.boolean(),
    superVersion: z.string(),
    forensic: seenSchema,
    losses: lossesSchema,
    error: z.string().optional(),
  }),
  /** One per value, in `values` order; empty while the run is not finished. */
  results: z.array(resultSchema).max(MAX_LIST_VALUES),
});

export type IndicatorCheckRecord = z.infer<typeof recordSchema>;
export type IndicatorResult = z.infer<typeof resultSchema>;

export class IndicatorCheckStore {
  constructor(private readonly cases: CaseStore) {}

  private path(caseId: string): string {
    return join(this.cases.stateDir(caseId), INDICATOR_CHECK_FILE);
  }

  /** Null when there is none, or the file is damaged (a restored archive is untrusted). */
  async load(caseId: string): Promise<IndicatorCheckRecord | null> {
    let text: string;
    try {
      text = await readFile(this.path(caseId), "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw err;
    }
    try {
      const parsed = recordSchema.safeParse(JSON.parse(text));
      return parsed.success ? parsed.data : null;
    } catch {
      return null;
    }
  }

  async save(caseId: string, record: IndicatorCheckRecord): Promise<void> {
    const path = this.path(caseId);
    await withCaseWrite(path, () =>
      replaceStateFile(path, JSON.stringify(record), (v) => recordSchema.safeParse(v).success),
    );
  }
}
