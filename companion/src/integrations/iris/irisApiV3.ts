// DFIR-IRIS v3 endpoints (`/api/v2/*`), checked against a live v3.0.0. Answers carry no envelope: a
// single object comes as itself, a list as { total, data, last_page, current_page, next_page }.
//
// A list without its rows, or a created object without its id, throws. Read as "nothing there", it
// would make a re-push add everything a second time.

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

const CASES = "/api/v2/cases";
const PAGE_SIZE = 200;
const EVENT_PAGE_SIZE = 500; // the most IRIS answers in one page of events
const MAX_PAGES = 1000;

interface EventPage {
  tim?: unknown;
  pagination?: { last_page?: unknown };
}

const inCase = (cid: number, tail: string): string => `${CASES}/${cid}/${tail}`;

function idOf(row: IrisRow, field: string, path: string): number {
  const raw = row?.[field];
  const id = typeof raw === "number" ? raw : NaN;
  if (!Number.isSafeInteger(id) || id <= 0)
    throw new IrisApiError(
      `IRIS answered without an id on ${path} — retry once IRIS is healthy`,
      200,
      "http",
    );
  return id;
}

export class IrisApiV3 implements IrisApi {
  // The v3 summary editor keeps a live copy that the REST update does not reach.
  readonly summaryCanBeOverwritten = true;

  constructor(private readonly http: IrisTransport) {}

  async probe(): Promise<void> {
    const path = `${CASES}?page=1&per_page=1`;
    rowsOf((await this.http.requestBare<{ data?: unknown }>("GET", path)).data, path);
  }

  casePath(caseId: number): string {
    return `/case/${caseId}`;
  }

  // Every page of a list. IRIS orders by primary key, so rows do not move between pages.
  private async list(path: string, filter: Record<string, string> = {}): Promise<IrisRow[]> {
    const out: IrisRow[] = [];
    for (let page = 1; page <= MAX_PAGES; page += 1) {
      const query = new URLSearchParams({ ...filter, page: String(page), per_page: String(PAGE_SIZE) });
      const answer = await this.http.requestBare<{ data?: unknown; last_page?: unknown }>(
        "GET",
        `${path}?${query}`,
      );
      out.push(...rowsOf(answer.data, path));
      if (page >= Number(answer.last_page ?? 1)) return out;
    }
    throw tooManyPages(path);
  }

  private async create(path: string, idField: string, body: unknown): Promise<number> {
    return idOf(await this.http.requestBare<IrisRow>("POST", path, { body }), idField, path);
  }

  private async typeMap(path: string, nameField: string, idField: string): Promise<Map<string, number>> {
    const rows = await this.list(path);
    return new Map(rows.map((r) => [String(r[nameField] ?? "").toLowerCase(), idOf(r, idField, path)]));
  }

  // ---- cases ---------------------------------------------------------------

  async findCaseByName(name: string, customerId?: number): Promise<IrisCaseRef | null> {
    return matchCaseByName(await this.list(CASES, { case_name: name }), name, customerId);
  }

  async createCase({ case_customer, ...body }: IrisCaseCreate): Promise<IrisCaseRef> {
    const caseId = await this.create(CASES, "case_id", { ...body, case_customer_id: case_customer });
    return { caseId, caseName: body.case_name };
  }

  async listCases(): Promise<IrisCaseRef[]> {
    return (await this.list(CASES)).map((c) => ({
      caseId: idOf(c, "case_id", CASES),
      caseName: String(c.case_name ?? `case #${c.case_id}`),
    }));
  }

  async setSummary(caseId: number, markdown: string): Promise<void> {
    await this.http.requestBare<unknown>("PUT", `${CASES}/${caseId}`, {
      body: { case_description: markdown },
    });
  }

  // ---- type-id resolution --------------------------------------------------

  iocTypeMap(): Promise<Map<string, number>> {
    return this.typeMap("/api/v2/manage/case-objects/ioc-types", "type_name", "type_id");
  }

  assetTypeMap(): Promise<Map<string, number>> {
    return this.typeMap("/api/v2/manage/case-objects/asset-types", "asset_name", "asset_id");
  }

  eventCategoryMap(): Promise<Map<string, number>> {
    return this.typeMap("/api/v2/manage/event-categories", "name", "id");
  }

  taskStatusMap(): Promise<Map<string, number>> {
    return this.typeMap("/api/v2/manage/task-statuses", "status_name", "id");
  }

  // ---- assets, iocs --------------------------------------------------------

  getRawAssets(cid: number): Promise<IrisRow[]> {
    return this.list(inCase(cid, "assets"));
  }

  addAsset(cid: number, body: IrisAssetBody): Promise<number> {
    return this.create(inCase(cid, "assets"), "asset_id", body);
  }

  getRawIocs(cid: number): Promise<IrisRow[]> {
    return this.list(inCase(cid, "iocs"));
  }

  addIoc(cid: number, body: IrisIocBody): Promise<number> {
    return this.create(inCase(cid, "iocs"), "ioc_id", body);
  }

  // ---- timeline ------------------------------------------------------------

  // IRIS repeats a parent or child event on every page that shows its relative, so rows are kept
  // once by id. (`/timelines` lists the case's named timelines, not its events.)
  async getRawTimeline(cid: number): Promise<IrisRow[]> {
    const path = inCase(cid, "events");
    const byId = new Map<number, IrisRow>();
    for (let page = 1; page <= MAX_PAGES; page += 1) {
      const answer = await this.http.requestBare<EventPage>(
        "GET",
        `${path}?page=${page}&per_page=${EVENT_PAGE_SIZE}`,
      );
      for (const row of rowsOf(answer.tim, path)) byId.set(idOf(row, "event_id", path), row);
      if (page >= Number(answer.pagination?.last_page ?? 1)) return [...byId.values()];
    }
    throw tooManyPages(path);
  }

  addEvent(cid: number, body: IrisEventBody): Promise<number> {
    return this.create(inCase(cid, "events"), "event_id", body);
  }

  // ---- tasks ---------------------------------------------------------------

  async listTasks(cid: number): Promise<IrisTaskRef[]> {
    const path = inCase(cid, "tasks");
    return (await this.list(path)).map((r) => ({
      id: idOf(r, "id", path),
      title: String(r.task_title ?? ""),
    }));
  }

  // `task_assignees_id` must be present; an empty list makes an unassigned task.
  addTask(cid: number, body: IrisTaskBody): Promise<number> {
    return this.create(inCase(cid, "tasks"), "id", { task_assignees_id: [], custom_attributes: {}, ...body });
  }

  // ---- notes ---------------------------------------------------------------

  async listDirectories(cid: number): Promise<IrisDirRef[]> {
    const path = inCase(cid, "notes-directories");
    return (await this.list(path)).map((r) => ({ id: idOf(r, "id", path), name: String(r.name ?? "") }));
  }

  addDirectory(cid: number, name: string): Promise<number> {
    return this.create(inCase(cid, "notes-directories"), "id", { name });
  }

  // The notes inside go with the folder.
  async deleteDirectory(cid: number, directoryId: number): Promise<void> {
    await this.http.requestBare<unknown>("DELETE", inCase(cid, `notes-directories/${directoryId}`));
  }

  addNote(cid: number, directoryId: number, title: string, content: string): Promise<number> {
    return this.create(inCase(cid, "notes"), "note_id", {
      note_title: title,
      note_content: content,
      directory_id: directoryId,
    });
  }
}
