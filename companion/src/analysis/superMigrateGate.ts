import { missingInReadOnlyScope } from "../storage/readOnlyScope.js";
import { caseSqliteWorker } from "./caseSqliteWorker.js";

/** The paths the super-timeline migration reads, plus whatever else the worker message carries. */
type SuperMigrateMessage = Readonly<Record<string, unknown>> & {
  readonly dbPath: string;
  readonly eventsPath: string;
  readonly labelsPath: string;
  readonly tagsPath: string;
};

/**
 * Whether the super-timeline migration is due for a case (#2129: a READ op, so a settled case's
 * reads never post a writer op).
 *
 * #3902: inside a read-only preview, a fresh case — no database and none of the legacy side files —
 * has nothing to migrate, and every super read already answers empty for a missing database. Asking
 * the worker would answer "due" and the migration write would be refused, so the preview reported a
 * storage upgrade that does not exist. Outside a scope missingInReadOnlyScope is always false, so a
 * real run asks the worker exactly as before (mirrors StateStore, #3867). When a legacy file does
 * exist, the migration is genuinely pending and the preview keeps its storage-upgrade answer.
 */
export async function superMigrateDue(message: SuperMigrateMessage): Promise<boolean> {
  const { dbPath, eventsPath, labelsPath, tagsPath } = message;
  for (const path of [dbPath, eventsPath, labelsPath, tagsPath])
    if (!(await missingInReadOnlyScope(path)))
      return caseSqliteWorker.request<boolean>({ ...message, op: "superMigrateNeeded" });
  return false;
}
