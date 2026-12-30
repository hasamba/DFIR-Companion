import type { HuntEventPage, HuntEventSource, HuntSourceRequest } from "./huntQueryExecutor.js";
import type { StateStore } from "./stateStore.js";
import {
  prepareHuntFieldIndex,
  prepareIocTextIndex,
  readIocLinkedPage,
  readIocLinks,
  type IocLinkLookup,
} from "./iocTextIndexRequest.js";
import { linkedOrdinalSlice, mergeLinkedPage } from "./huntIocLinks.js";
import { upgradeForensicEvent } from "./canonicalEvent.js";
import type { ForensicEvent } from "./stateTypes.js";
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

  async getByIds(
    request: Pick<HuntSourceRequest, "caseId" | "dataset">,
    ids: readonly string[],
  ): Promise<ForensicEvent[]> {
    if (request.dataset === "super") {
      if (!this.superTimelineStore) throw new Error("super-timeline is not configured");
      return this.superTimelineStore.getMany(request.caseId, ids);
    }
    const found: ForensicEvent[] = [];
    for (const entityId of ids) {
      const query = { entityId, limit: 1, includeTotal: false };
      found.push(...(await this.stateStore.queryForensicTimeline(request.caseId, query)).entities);
    }
    return found;
  }

  // #3460: the events case IOCs were extracted from (huntIocLinks.ts), read once per hunt. Asked
  // before the first page, so the one-row store read first opens (and migrates) a legacy case.
  async iocLinks(
    request: Pick<HuntSourceRequest, "caseId" | "dataset">,
    values: readonly string[],
  ): Promise<IocLinkLookup> {
    await this.stateStore.queryForensicTimeline(request.caseId, { limit: 1, includeTotal: false });
    return readIocLinks(this.stateStore.databasePath(request.caseId), kindOf(request.dataset), values);
  }

  async readPage(request: HuntSourceRequest): Promise<HuntEventPage> {
    const query = {
      cursor: request.cursor ?? undefined,
      limit: request.limit,
      ...request.plan,
      includeTotal: false,
    };
    let page;
    if (request.dataset === "forensic") {
      page = await this.stateStore.queryForensicTimeline(request.caseId, query);
    } else if (!this.superTimelineStore) {
      throw new Error("super-timeline is not configured");
    } else {
      page = await this.superTimelineStore.queryIndexed(request.caseId, query);
    }
    if (!request.iocLinkedOrdinals?.length) return { events: page.entities, nextCursor: page.nextCursor };
    return this.withLinkedRows(request, page);
  }

  // #3460: the IOC-linked rows for this cursor, merged into the index page by ordinal.
  private async withLinkedRows(
    request: HuntSourceRequest,
    page: { entities: ForensicEvent[]; ordinals?: number[]; nextCursor: number | null },
  ): Promise<HuntEventPage> {
    const slice = linkedOrdinalSlice(request.iocLinkedOrdinals ?? [], request.cursor, request.limit);
    const { huntHost, huntSource, severity, entityId, from, to } = request.plan;
    const linked = await readIocLinkedPage<ForensicEvent>(
      this.stateStore.databasePath(request.caseId),
      kindOf(request.dataset),
      {
        linkedOrdinals: slice.ordinals,
        limit: request.limit,
        huntHost,
        huntSource,
        severity,
        entityId,
        from,
        to,
      },
    );
    const linkedPage = { ...linked, entities: linked.entities.map(upgradeForensicEvent) };
    return mergeLinkedPage(page, linkedPage, slice.ordinals, slice.more, request.limit);
  }
}

function kindOf(dataset: HuntSourceRequest["dataset"]): "forensicTimeline" | "superTimeline" {
  return dataset === "forensic" ? "forensicTimeline" : "superTimeline";
}
