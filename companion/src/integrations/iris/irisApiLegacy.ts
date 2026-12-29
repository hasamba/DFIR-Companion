// DFIR-IRIS v2.4 endpoints (`/case/*`, `/manage/*`). IRIS v3 removed them — see irisApiV3.ts.
// Case-scoped calls take a `cid` query param (and most also expect it in the body). Responses use
// the envelope { status: "success"|"error", data, message }.

import type {
  IrisApi,
  IrisAssetBody,
  IrisCaseCreate,
  IrisCaseRef,
  IrisDirRef,
  IrisEventBody,
  IrisIocBody,
  IrisRow,
  IrisTaskBody,
  IrisTaskRef,
} from "./irisApi.js";
import { matchCaseByName } from "./irisCaseName.js";
import { IrisApiError, rowsOf, tooManyPages, type IrisTransport } from "./irisTransport.js";

const CASE_PAGE_SIZE = 100;
const CASE_MAX_PAGES = 1000;

export class IrisApiLegacy implements IrisApi {
  readonly summaryCanBeOverwritten = false;

  constructor(private readonly http: IrisTransport) {}

  async probe(): Promise<void> {
    await this.http.requestEnvelope<unknown>("GET", "/manage/cases/filter?page=1&per_page=1");
  }

  casePath(caseId: number): string {
    return `/case?cid=${caseId}`;
  }

  // ---- cases ---------------------------------------------------------------

  // The filter is a substring match, ten cases a page. It names the case in `name`, not `case_name`.
  async findCaseByName(name: string, customerId?: number): Promise<IrisCaseRef | null> {
    const found: IrisRow[] = [];
    for (let page = 1; ; page += 1) {
      const query = new URLSearchParams({
        case_name: name,
        page: String(page),
        per_page: String(CASE_PAGE_SIZE),
        order_by: "case_id",
      });
      const data = await this.http.requestEnvelope<{ cases?: unknown; last_page?: unknown }>(
        "GET",
        `/manage/cases/filter?${query}`,
      );
      // Read as "no such case", an answer without its list would make the push create one more.
      found.push(...rowsOf(data.cases, "/manage/cases/filter"));
      if (page >= Number(data.last_page ?? 1)) return matchCaseByName(found, name, customerId);
      if (page >= CASE_MAX_PAGES) throw tooManyPages("the case search");
    }
  }

  async createCase(body: IrisCaseCreate): Promise<IrisCaseRef> {
    const data = await this.http.requestEnvelope<Record<string, unknown>>("POST", "/manage/cases/add", {
      body,
    });
    const id = Number(data.case_id ?? (data as { case?: { case_id?: number } }).case?.case_id);
    if (!Number.isFinite(id))
      throw new IrisApiError("IRIS created no case id — retry once IRIS is healthy", 200, "http");
    return { caseId: id, caseName: body.case_name };
  }

  // List all cases (used by the IMPORT picker — issue #88). Tolerant of envelope shape.
  async listCases(): Promise<IrisCaseRef[]> {
    const data = await this.http.requestEnvelope<{ cases?: IrisRow[] } | IrisRow[]>(
      "GET",
      "/manage/cases/list",
    );
    const rows = Array.isArray(data) ? data : (data.cases ?? []);
    return rows
      .map((c) => ({ caseId: Number(c.case_id), caseName: String(c.case_name ?? `case #${c.case_id}`) }))
      .filter((c) => Number.isFinite(c.caseId));
  }

  // The collaborative case summary (distinct from case_description metadata). Replaces the
  // whole summary — intended for seeding an exported case.
  async setSummary(caseId: number, markdown: string): Promise<void> {
    await this.http.requestEnvelope<unknown>("POST", "/case/summary/update", {
      body: { case_description: markdown, cid: caseId },
    });
  }

  // ---- type-id resolution (resolve names→ids at runtime; ids vary by install) ----

  async iocTypeMap(): Promise<Map<string, number>> {
    const rows = await this.http.requestEnvelope<IrisRow[]>("GET", "/manage/ioc-types/list", {
      cid: 1,
    });
    const m = new Map<string, number>();
    for (const r of Array.isArray(rows) ? rows : [])
      m.set(String(r.type_name ?? "").toLowerCase(), Number(r.type_id));
    return m;
  }

  async assetTypeMap(): Promise<Map<string, number>> {
    const rows = await this.http.requestEnvelope<IrisRow[]>("GET", "/manage/asset-type/list");
    const m = new Map<string, number>();
    for (const r of Array.isArray(rows) ? rows : [])
      m.set(String(r.asset_name ?? "").toLowerCase(), Number(r.asset_id));
    return m;
  }

  // Timeline event categories (MITRE tactics) — name (lowercased) → id, for auto-categorizing events.
  async eventCategoryMap(): Promise<Map<string, number>> {
    const rows = await this.http.requestEnvelope<IrisRow[]>("GET", "/manage/event-categories/list");
    const m = new Map<string, number>();
    for (const r of Array.isArray(rows) ? rows : []) m.set(String(r.name ?? "").toLowerCase(), Number(r.id));
    return m;
  }

  // Task statuses — status_name (lowercased) → id (1 = "To do" on a stock install).
  async taskStatusMap(): Promise<Map<string, number>> {
    const rows = await this.http.requestEnvelope<IrisRow[]>("GET", "/manage/task-status/list");
    const m = new Map<string, number>();
    for (const r of Array.isArray(rows) ? rows : [])
      m.set(String(r.status_name ?? "").toLowerCase(), Number(r.id));
    return m;
  }

  // ---- assets --------------------------------------------------------------

  async addAsset(cid: number, body: IrisAssetBody): Promise<number> {
    const data = await this.http.requestEnvelope<Record<string, unknown>>("POST", "/case/assets/add", {
      cid,
      body: { ...body, cid },
    });
    return Number(data.asset_id);
  }

  // Full asset rows (every field) for the IMPORT path.
  async getRawAssets(cid: number): Promise<IrisRow[]> {
    const data = await this.http.requestEnvelope<{ assets?: IrisRow[] } | IrisRow[]>(
      "GET",
      "/case/assets/list",
      { cid },
    );
    return Array.isArray(data) ? data : (data.assets ?? []);
  }

  // ---- iocs ----------------------------------------------------------------

  async addIoc(cid: number, body: IrisIocBody): Promise<number> {
    const data = await this.http.requestEnvelope<Record<string, unknown>>("POST", "/case/ioc/add", {
      cid,
      body: { ...body, cid },
    });
    return Number(data.ioc_id);
  }

  // Full IOC rows (value + type + tags) for the IMPORT path.
  async getRawIocs(cid: number): Promise<IrisRow[]> {
    const data = await this.http.requestEnvelope<{ ioc?: IrisRow[] } | IrisRow[]>("GET", "/case/ioc/list", {
      cid,
    });
    return Array.isArray(data) ? data : (data.ioc ?? []);
  }

  // ---- timeline ------------------------------------------------------------

  async addEvent(cid: number, body: IrisEventBody): Promise<number> {
    const data = await this.http.requestEnvelope<Record<string, unknown>>(
      "POST",
      "/case/timeline/events/add",
      {
        cid,
        body: { ...body, cid },
      },
    );
    return Number(data.event_id);
  }

  // The list endpoint is `…/events/list/filter/<asset>` (0 = no asset filter = ALL events) —
  // `/case/timeline/events/<id>` is single-event-by-id, so the bare `/case/timeline/events` 404s.
  async getRawTimeline(cid: number): Promise<IrisRow[]> {
    const data = await this.http.requestEnvelope<{ timeline?: IrisRow[] } | IrisRow[]>(
      "GET",
      "/case/timeline/events/list/filter/0",
      { cid },
    );
    return Array.isArray(data) ? data : rowsOf(data.timeline, "/case/timeline/events/list");
  }

  // ---- tasks ---------------------------------------------------------------

  async listTasks(cid: number): Promise<IrisTaskRef[]> {
    const data = await this.http.requestEnvelope<{ tasks?: IrisRow[] } | IrisRow[]>(
      "GET",
      "/case/tasks/list",
      { cid },
    );
    const rows = Array.isArray(data) ? data : rowsOf(data.tasks, "/case/tasks/list");
    return rows.map((r) => ({ id: Number(r.task_id), title: String(r.task_title ?? "") }));
  }

  // Add a task. The v1 endpoint requires the `task_assignees_id` KEY to be present, but an empty
  // array is accepted (creates an unassigned task) — so no real user id is needed.
  async addTask(cid: number, body: IrisTaskBody): Promise<number> {
    const data = await this.http.requestEnvelope<Record<string, unknown>>("POST", "/case/tasks/add", {
      cid,
      body: { task_assignees_id: [], custom_attributes: {}, ...body, cid },
    });
    return Number(data.task_id);
  }

  // ---- notes (directories are the current API; groups were removed at 2.0.1) ----

  async listDirectories(cid: number): Promise<IrisDirRef[]> {
    const data = await this.http.requestEnvelope<IrisRow[] | { directories?: IrisRow[] }>(
      "GET",
      "/case/notes/directories/filter",
      { cid },
    );
    const rows = Array.isArray(data) ? data : (data.directories ?? []);
    return rows.map((r) => ({ id: Number(r.id), name: String(r.name ?? "") }));
  }

  async addDirectory(cid: number, name: string): Promise<number> {
    const data = await this.http.requestEnvelope<Record<string, unknown>>(
      "POST",
      "/case/notes/directories/add",
      {
        cid,
        body: { name },
      },
    );
    return Number(data.id);
  }

  // Deleting a directory removes all notes inside it — used to cleanly replace the
  // Companion-managed notes on re-export (so notes always reflect current state, no dupes).
  async deleteDirectory(cid: number, directoryId: number): Promise<void> {
    await this.http.requestEnvelope<unknown>("POST", `/case/notes/directories/delete/${directoryId}`, {
      cid,
    });
  }

  async addNote(cid: number, directoryId: number, title: string, content: string): Promise<number> {
    const data = await this.http.requestEnvelope<Record<string, unknown>>("POST", "/case/notes/add", {
      cid,
      body: { note_title: title, note_content: content, directory_id: directoryId },
    });
    return Number(data.note_id ?? (data as { id?: number }).id);
  }
}
