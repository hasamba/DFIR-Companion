// Client for the DFIR-IRIS REST API. IRIS v3 removed the endpoints v2.4 uses, so the client asks the
// server for its version and talks to it through irisApiLegacy.ts (v2.4) or irisApiV3.ts (v3).

import type {
  IrisApi,
  IrisAssetBody,
  IrisAssetRef,
  IrisCaseCreate,
  IrisCaseRef,
  IrisDirRef,
  IrisEventBody,
  IrisEventRef,
  IrisIocBody,
  IrisIocRef,
  IrisRow,
  IrisTaskBody,
  IrisTaskRef,
} from "./irisApi.js";
import { IrisApiLegacy } from "./irisApiLegacy.js";
import { IrisApiV3 } from "./irisApiV3.js";
import { IrisApiError, IrisTransport, type IrisClientOptions } from "./irisTransport.js";

export type * from "./irisApi.js";
export { IrisApiError, type IrisClientOptions } from "./irisTransport.js";

const FIRST_V3_MAJOR = 3;
const VERSION_PATHS = ["/api/versions", "/api/v2/versions"];

/** What the push needs to know about the server beyond its data. */
export interface IrisServerTraits {
  casePath: string;
  summaryCanBeOverwritten: boolean;
}

export class IrisClient {
  private readonly http: IrisTransport;
  private api?: IrisApi;

  constructor(opts: IrisClientOptions) {
    this.http = new IrisTransport(opts);
  }

  // The first path answers on v2.4 and v3 alike; v3 calls it deprecated in favour of the second. A server without it, or with a version that cannot
  // be read, is taken for the older generation; any other failure is the caller's to see.
  private async detect(): Promise<IrisApi> {
    let version = "";
    for (const path of VERSION_PATHS) {
      try {
        const data = await this.http.requestEnvelope<{ iris_current?: unknown }>("GET", path);
        version = String(data?.iris_current ?? "");
        break;
      } catch (err) {
        if (!(err instanceof IrisApiError && err.kind === "notfound")) throw err;
      }
    }
    const major = Number(/^v?(\d+)\./i.exec(version)?.[1] ?? 0);
    this.api = major >= FIRST_V3_MAJOR ? new IrisApiV3(this.http) : new IrisApiLegacy(this.http);
    return this.api;
  }

  private async current(): Promise<IrisApi> {
    return this.api ?? this.detect();
  }

  // A push, an import and the connection test start with one of the next three calls. Each asks for
  // the version again, so an IRIS upgraded while the Companion runs is noticed.

  /** Auth, version, and the case list push and import begin with — `/api/ping` answers without it. */
  async ping(): Promise<void> {
    await (await this.detect()).probe();
  }

  async findCaseByName(name: string, customerId?: number): Promise<IrisCaseRef | null> {
    return (await this.detect()).findCaseByName(name, customerId);
  }

  async listCases(): Promise<IrisCaseRef[]> {
    return (await this.detect()).listCases();
  }

  async serverTraits(caseId: number): Promise<IrisServerTraits> {
    const api = await this.current();
    return { casePath: api.casePath(caseId), summaryCanBeOverwritten: api.summaryCanBeOverwritten };
  }

  async createCase(body: IrisCaseCreate): Promise<IrisCaseRef> {
    return (await this.current()).createCase(body);
  }

  // The collaborative case summary. Replaces the whole summary.
  async setSummary(caseId: number, markdown: string): Promise<void> {
    await (await this.current()).setSummary(caseId, markdown);
  }

  // ---- type-id resolution (names → ids at runtime; ids vary by install) ----

  async iocTypeMap(): Promise<Map<string, number>> {
    return (await this.current()).iocTypeMap();
  }

  async assetTypeMap(): Promise<Map<string, number>> {
    return (await this.current()).assetTypeMap();
  }

  async eventCategoryMap(): Promise<Map<string, number>> {
    return (await this.current()).eventCategoryMap();
  }

  async taskStatusMap(): Promise<Map<string, number>> {
    return (await this.current()).taskStatusMap();
  }

  // ---- assets, iocs, timeline: full rows for the import, narrow ones for the push's dedupe ----

  async getRawAssets(cid: number): Promise<IrisRow[]> {
    return (await this.current()).getRawAssets(cid);
  }

  async listAssets(cid: number): Promise<IrisAssetRef[]> {
    const rows = await this.getRawAssets(cid);
    return rows.map((r) => ({ id: Number(r.asset_id), name: String(r.asset_name ?? "") }));
  }

  async addAsset(cid: number, body: IrisAssetBody): Promise<number> {
    return (await this.current()).addAsset(cid, body);
  }

  async getRawIocs(cid: number): Promise<IrisRow[]> {
    return (await this.current()).getRawIocs(cid);
  }

  async listIocs(cid: number): Promise<IrisIocRef[]> {
    const rows = await this.getRawIocs(cid);
    return rows.map((r) => ({ id: Number(r.ioc_id), value: String(r.ioc_value ?? "") }));
  }

  async addIoc(cid: number, body: IrisIocBody): Promise<number> {
    return (await this.current()).addIoc(cid, body);
  }

  async getRawTimeline(cid: number): Promise<IrisRow[]> {
    return (await this.current()).getRawTimeline(cid);
  }

  async listEvents(cid: number): Promise<IrisEventRef[]> {
    const rows = await this.getRawTimeline(cid);
    return rows.map((r) => ({
      id: Number(r.event_id),
      title: String(r.event_title ?? ""),
      date: String(r.event_date ?? ""),
    }));
  }

  async addEvent(cid: number, body: IrisEventBody): Promise<number> {
    return (await this.current()).addEvent(cid, body);
  }

  // ---- tasks, notes --------------------------------------------------------

  async listTasks(cid: number): Promise<IrisTaskRef[]> {
    return (await this.current()).listTasks(cid);
  }

  async addTask(cid: number, body: IrisTaskBody): Promise<number> {
    return (await this.current()).addTask(cid, body);
  }

  async listDirectories(cid: number): Promise<IrisDirRef[]> {
    return (await this.current()).listDirectories(cid);
  }

  async addDirectory(cid: number, name: string): Promise<number> {
    return (await this.current()).addDirectory(cid, name);
  }

  // Deleting a directory removes all notes inside it — used to cleanly replace the
  // Companion-managed notes on re-export (so notes always reflect current state, no dupes).
  async deleteDirectory(cid: number, directoryId: number): Promise<void> {
    await (await this.current()).deleteDirectory(cid, directoryId);
  }

  async addNote(cid: number, directoryId: number, title: string, content: string): Promise<number> {
    return (await this.current()).addNote(cid, directoryId, title, content);
  }
}
