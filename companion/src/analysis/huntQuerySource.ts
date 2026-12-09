import type { HuntEventPage, HuntEventSource, HuntSourceRequest } from "./huntQueryExecutor.js";
import type { StateStore } from "./stateStore.js";
import { prepareIocTextIndex, readIocLinkedIds } from "./iocTextIndexRequest.js";
import type { SuperTimelineStore } from "./superTimelineStore.js";

export class SqliteHuntEventSource implements HuntEventSource {
  constructor(
    private readonly stateStore: StateStore,
    private readonly superTimelineStore?: SuperTimelineStore,
  ) {}

  // #3456: an `ioc=` hunt on a case indexed before text indicators were indexed builds them first.
  // Both datasets live in the one case database, so the forensic store's path names it.
  async prepare(request: Pick<HuntSourceRequest, "caseId" | "dataset" | "plan">): Promise<void> {
    if (request.plan.iocIncludesText) await prepareIocTextIndex(this.stateStore.databasePath(request.caseId));
  }

  // #3460: the events case IOCs were extracted from, for the `ioc =` recheck (huntIocLinks.ts).
  // Asked before the first page; the one-row store read first opens (and migrates) a legacy case.
  async iocLinkedIds(caseId: string, values: readonly string[]): Promise<Record<string, readonly string[]>> {
    await this.stateStore.queryForensicTimeline(caseId, { limit: 1, includeTotal: false });
    return readIocLinkedIds(this.stateStore.databasePath(caseId), values);
  }

  async readPage(request: HuntSourceRequest): Promise<HuntEventPage> {
    const query = {
      cursor: request.cursor ?? undefined,
      limit: request.limit,
      ...request.plan,
      includeTotal: false,
    };
    if (request.dataset === "forensic") {
      const page = await this.stateStore.queryForensicTimeline(request.caseId, query);
      return { events: page.entities, nextCursor: page.nextCursor };
    }
    if (!this.superTimelineStore) {
      throw new Error("super-timeline is not configured");
    }
    const page = await this.superTimelineStore.queryIndexed(request.caseId, query);
    return { events: page.entities, nextCursor: page.nextCursor };
  }
}
