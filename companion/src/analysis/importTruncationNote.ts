import { CaseKeyedMap } from "../storage/caseKeyedState.js";
import type { AggregateStats } from "./logAggregate.js";

/**
 * The pattern cap a log's triage hit (#10 trigger b), held per case until that file's import record
 * takes it. An import that fails or records nothing leaves its note behind, so the note names its
 * file and another file's import never records it.
 */
export class ImportTruncationNotes extends CaseKeyedMap<AggregateStats> {
  private readonly owner = new CaseKeyedMap<string>(this.root);

  note(caseId: string, stats: AggregateStats | null, file: string): void {
    this.owner.set(caseId, file);
    if (stats) this.set(caseId, stats);
    else this.delete(caseId);
  }

  take(caseId: string, file?: string): AggregateStats | undefined {
    const stats = this.get(caseId);
    const owner = this.owner.get(caseId);
    this.delete(caseId);
    return file === undefined || owner === undefined || owner === file ? stats : undefined;
  }
}
