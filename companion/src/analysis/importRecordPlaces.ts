import { AsyncLocalStorage } from "node:async_hooks";

/**
 * The import-scoped record places (#4191). A CrowdStrike Next-Gen SIEM export holds the logs of
 * several tools; each tool's records are taken out and imported as a text of their own, so that
 * importer numbers them from the start of the group. This scope carries each record's place in the
 * uploaded file, and the steps every importer ends in (importState.ts, cloudRecordIngest.ts) use it
 * to move the evidence pointers, and the file hash, from the group to the upload.
 *
 * AsyncLocalStorage, not a parameter: about 50 places in the importers write a pointer, and an option
 * per importer would miss the next one (as importPreGradeScope.ts). Outside the scope every function
 * here returns its input unchanged. A pointer is placed once: place what is saved, never what is
 * still on its way to a save that places it.
 */
export interface RecordPlaces {
  /** For each record of the group, its place in the uploaded file (counted from 0). */
  places: readonly number[];
  /** The `sha256:` hash of the uploaded text. */
  uploadHash: string;
  /** What this group's importer calls its first record in a `record:` pointer; 0 when absent. */
  firstRecord?: number;
}

const scope = new AsyncLocalStorage<RecordPlaces>();

/** Run `fn`, the import of one group of records taken out of an upload, with their places. */
export function inImportRecordPlaces<T>(places: RecordPlaces, fn: () => Promise<T>): Promise<T> {
  return scope.run(places, fn);
}

/** The uploaded file's hash, while one group of records taken out of it is imported. */
export const scopedUploadHash = (): string | undefined => scope.getStore()?.uploadHash;

const POINTER = /^(record|row|line):(\d+)((?:\/.*)?)$/s;
// The same pointer inside a row's text. Not `record:4` cut from `record:41` by a text bound (`#`, `…`).
const POINTER_IN_TEXT = /(?<![\w:/-])(?:record|row|line):\d+(?:\/[a-z]+:\d+)*(?![\w:/#…-])/g;
const POINTER_KEY = /locators?$/i;
/** What the dashboard reads as "no pointer". */
const NO_POINTER = "omitted";

function moved(locator: string, at: RecordPlaces): string {
  const m = POINTER.exec(locator);
  if (!m) return locator; // `event:…`, `<import>:record:…` and the like name no place in the group
  const first = m[1] === "line" ? 1 : m[1] === "record" ? (at.firstRecord ?? 0) : 0;
  const place = at.places[Number(m[2]) - first];
  return place === undefined ? NO_POINTER : `${m[1]}:${place + first}${m[3]}`;
}

/** One pointer, moved to the uploaded file. */
export function placeLocator(locator: string): string {
  const at = scope.getStore();
  return at ? moved(locator, at) : locator;
}

/** A stored record (a ledger member, a stored sign-in) with its pointer moved. */
export function placeLocated<T extends { locator?: string }>(record: T): T {
  if (!scope.getStore() || record.locator === undefined) return record;
  return { ...record, locator: placeLocator(record.locator) };
}

// Every string under a `…locator` / `…locators` key, and every value of a `locatorMap`. `seen`
// collects what moved, for the row's text.
function placeTree(value: unknown, pointer: boolean, at: RecordPlaces, seen: Map<string, string>): unknown {
  if (typeof value === "string") {
    if (!pointer) return value;
    const to = moved(value, at);
    seen.set(value, to);
    return to;
  }
  if (Array.isArray(value)) return value.map((v) => placeTree(v, pointer, at, seen));
  if (value === null || typeof value !== "object") return value;
  return Object.fromEntries(
    Object.entries(value).map(([key, v]) => {
      const isMap = key === "locatorMap" && v !== null && typeof v === "object";
      return [
        key,
        isMap
          ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, placeTree(x, true, at, seen)]))
          : placeTree(v, POINTER_KEY.test(key), at, seen),
      ];
    }),
  );
}

function withUploadHash<C extends object>(canonical: C, uploadHash: string): C {
  const evidence = (canonical as { evidence?: { sourceArtifactHash?: string } }).evidence;
  if (!evidence?.sourceArtifactHash) return canonical;
  return { ...canonical, evidence: { ...evidence, sourceArtifactHash: uploadHash } };
}

/**
 * A row with its pointers and its file hash moved to the upload: in the envelope, and in the text
 * the pointers the envelope cites (a command line that reads `record:3` stays as written).
 */
export function placeEvent<T extends { description: string; canonical?: object }>(event: T): T {
  const at = scope.getStore();
  if (!at || !event.canonical) return event;
  const seen = new Map<string, string>();
  const canonical = withUploadHash(placeTree(event.canonical, false, at, seen) as object, at.uploadHash);
  const description = event.description.replace(POINTER_IN_TEXT, (p) => seen.get(p) ?? p);
  return { ...event, description, canonical };
}

/** An import's delta with every event placed. */
export function placeDelta<D extends { forensicEvents?: { description: string; canonical?: object }[] }>(
  delta: D,
): D {
  if (!scope.getStore() || !delta.forensicEvents) return delta;
  return { ...delta, forensicEvents: delta.forensicEvents.map((e) => placeEvent(e)) };
}
