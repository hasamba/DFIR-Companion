// The IRIS calls the push and the import need, whichever IRIS version answers them.

// Subset of the IRIS case/asset/ioc objects we read back.
export interface IrisCaseRef {
  caseId: number;
  caseName: string;
  sameName?: number[]; // other cases with the same name (irisCaseName.ts)
}
export interface IrisAssetRef {
  id: number;
  name: string;
}
export interface IrisIocRef {
  id: number;
  value: string;
}
export interface IrisEventRef {
  id: number;
  title: string;
  date: string;
}
export interface IrisDirRef {
  id: number;
  name: string;
}
export interface IrisTaskRef {
  id: number;
  title: string;
}

export interface IrisCaseCreate {
  case_name: string;
  case_description: string;
  case_customer: number; // customer id (default seeded customer = 1)
  classification_id: number; // case classification id (default 1)
  case_soc_id: string; // may be ""
}

// Bodies are intentionally loose (Record) — the mappers build them and the client just
// forwards, injecting `cid` where the v1 API needs it duplicated in the body.
export type IrisAssetBody = Record<string, unknown>;
export type IrisIocBody = Record<string, unknown>;
export type IrisEventBody = Record<string, unknown>;
export type IrisTaskBody = Record<string, unknown>;

export type IrisRow = Record<string, unknown>;

export interface IrisApi {
  /** Reads one page of the case list — the call push and import start with. */
  probe(): Promise<void>;
  /** The IRIS page of a case, relative to the server URL. */
  casePath(caseId: number): string;
  /** True when an open summary editor can write its older copy over a pushed summary. */
  readonly summaryCanBeOverwritten: boolean;
  findCaseByName(name: string, customerId?: number): Promise<IrisCaseRef | null>;
  createCase(body: IrisCaseCreate): Promise<IrisCaseRef>;
  listCases(): Promise<IrisCaseRef[]>;
  setSummary(caseId: number, markdown: string): Promise<void>;
  iocTypeMap(): Promise<Map<string, number>>;
  assetTypeMap(): Promise<Map<string, number>>;
  eventCategoryMap(): Promise<Map<string, number>>;
  taskStatusMap(): Promise<Map<string, number>>;
  getRawAssets(cid: number): Promise<IrisRow[]>;
  addAsset(cid: number, body: IrisAssetBody): Promise<number>;
  getRawIocs(cid: number): Promise<IrisRow[]>;
  addIoc(cid: number, body: IrisIocBody): Promise<number>;
  getRawTimeline(cid: number): Promise<IrisRow[]>;
  addEvent(cid: number, body: IrisEventBody): Promise<number>;
  listTasks(cid: number): Promise<IrisTaskRef[]>;
  addTask(cid: number, body: IrisTaskBody): Promise<number>;
  listDirectories(cid: number): Promise<IrisDirRef[]>;
  addDirectory(cid: number, name: string): Promise<number>;
  deleteDirectory(cid: number, directoryId: number): Promise<void>;
  addNote(cid: number, directoryId: number, title: string, content: string): Promise<number>;
}
