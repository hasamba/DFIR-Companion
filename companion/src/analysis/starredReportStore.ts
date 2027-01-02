import { join } from "node:path";
import type { CaseStore } from "../storage/caseStore.js";
import { isPlainObject, replaceStateFile } from "../storage/lenientRows.js";
import { readStateJson } from "../storage/stateFileCorrupt.js";

// The analyst-saved Starred Events Report (the TimeSketch-style AI summary over starred events).
// A per-case side file (state/starred-report.json) — NOT in InvestigationState, so synthesis never
// wipes it. Single-slot: saving overwrites the previous saved report. null = nothing saved yet.
// Deliberately NOT in SNAPSHOT_STATE_FILES — nothing mutates this file during synthesis/import,
// so the rollback snapshot adds no protection.
export interface SavedStarredReport {
  markdown: string; // the report as raw Markdown
  savedAt: string; // ISO timestamp of the save
  eventCount: number; // starred events the report was generated from (0 when unknown)
}

export class StarredReportStore {
  constructor(private readonly cases: CaseStore) {}

  private path(caseId: string): string {
    return join(this.cases.stateDir(caseId), "starred-report.json");
  }

  // Only a missing file means nothing was saved. Any other read failure throws.
  async load(caseId: string): Promise<SavedStarredReport | null> {
    const stored = await readStateJson(this.path(caseId), {
      caseId,
      file: "starred-report.json",
      consequence: "Saving a new report replaces it; a copy of the damaged file is kept.",
    });
    const raw = (stored ?? {}) as Partial<SavedStarredReport>;
    if (typeof raw.markdown !== "string" || !raw.markdown) return null;
    return {
      markdown: raw.markdown,
      savedAt: typeof raw.savedAt === "string" ? raw.savedAt : "",
      eventCount: Number(raw.eventCount) || 0,
    };
  }

  async save(caseId: string, report: SavedStarredReport): Promise<void> {
    await replaceStateFile(
      this.path(caseId),
      JSON.stringify(report, null, 2),
      (v) => isPlainObject(v) && typeof v.markdown === "string",
    );
  }
}
