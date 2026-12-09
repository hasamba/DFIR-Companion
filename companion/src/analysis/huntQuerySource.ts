import type { HuntEventPage, HuntEventSource, HuntSourceRequest } from "./huntQueryExecutor.js";
import type { StateStore } from "./stateStore.js";
import { prepareHuntFieldIndex, prepareIocTextIndex } from "./iocTextIndexRequest.js";
import type { SuperTimelineStore } from "./superTimelineStore.js";

export class SqliteHuntEventSource implements HuntEventSource {
  constructor(
    private readonly stateStore: StateStore,
    private readonly superTimelineStore?: SuperTimelineStore,
  ) {}

  // #3456: an `ioc=` hunt on a case indexed before text indicators were indexed builds them first;
  // #3470: a host.name= / event.source= hunt likewise builds its host/source entries. Both datasets
  // live in the one case database, so the forensic store's path names it.
  async prepare(request: Pick<HuntSourceRequest, "caseId" | "dataset" | "plan">): Promise<void> {
    const dbPath = this.stateStore.databasePath(request.caseId);
    if (request.plan.iocIncludesText) await prepareIocTextIndex(dbPath);
    if (request.plan.huntHost || request.plan.huntSource) await prepareHuntFieldIndex(dbPath);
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
