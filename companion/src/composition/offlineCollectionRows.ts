/**
 * The rows of an opened Velociraptor offline collection (#3336), imported one artifact at a time
 * through the SAME seam as a flow pulled from the Velociraptor server (`ingestVeloArtifactMap`, see
 * routes/velociraptor.ts → import-external): the existing Velociraptor row mapping, the host as the
 * flow's client (collector basis), and the one merge → tag → demote settle. So grading is unchanged,
 * and a `superTimelineOnly` collection lands in the super-timeline only.
 *
 * - A result file that is not JSON Lines (or a JSON array) of objects is skipped and named.
 * - A result file over the drop folder's in-memory cap is staged on disk (outside the case) and
 *   streamed a record at a time (#3356) — an MFT or USN result is often larger than the cap. It is
 *   still charged to the collection's expansion budget first. Only JSON Lines streams: anything else
 *   that large, or a server without the batched importer, is not imported, and named. Its lines are
 *   checked first by the same rules as the in-memory parse: the streamed reader would drop a bad line
 *   silently, so a file with one is skipped and the line named, never ledgered as imported.
 * - Every imported file is recorded in the archive's ledger (composition/dropHuntZipLedger.ts) as
 *   soon as it is committed, so a retry or a restart skips it; a failed file is tried again.
 * - A result file read whole records its stored copy in the ledger too, so a restart between its
 *   import and its outcome line reuses that copy instead of storing a second one (#3901). A result
 *   streamed from disk keeps no copy in imports/ (ingestVeloArtifactFile), so it has none to reuse.
 */
import { decodeImportedText } from "../ingest/decodeText.js";
import { createImportDebugRecorder, type ImportDebugRecorder } from "../analysis/importDebug.js";
import { addCounts, type ImportCounts } from "../analysis/importNotification.js";
import type { CollectorLink } from "../analysis/ingest/collectorBuildMatch.js";
import { createReadStream } from "node:fs";
import { open, rm } from "node:fs/promises";
import { isUtf16Bom, MAX_NDJSON_RECORD_BYTES } from "../analysis/velociraptorFileRowStream.js";
import { basename, join } from "node:path";
import { createStagingDir } from "../storage/exportStaging.js";
import { readZipMember, writeZipMember, type ZipMember } from "../storage/zipMembers.js";
import { memberRetry, type HuntZipLedger, type MemberOutcome } from "./dropHuntZipLedger.js";
import { resumeDropCopy, sha256OfText, type DropResumeDeps } from "./dropRetryCopy.js";
import type { OpenCollection } from "./offlineCollectionOpen.js";
import type { VeloExternalIngest } from "./veloExternalIngest.js";

export type IngestArtifactMap = VeloExternalIngest["ingestVeloArtifactMap"];
export type IngestArtifactFile = VeloExternalIngest["ingestVeloArtifactFile"];

export interface CollectionRowsDeps {
  ingestVeloArtifactMap: IngestArtifactMap;
  /** The most one result file may be to be read whole (the drop folder's in-memory cap). */
  maxMemberBytes: number;
  /** Streams a result file over that cap from disk (#3356); absent → such a file is not imported. */
  ingestVeloArtifactFile?: IngestArtifactFile;
  /** Where such a file is staged: outside every case. Required for the streamed path. */
  stagingRoot?: string;
  /** The case store: a result read whole after a restart reuses its stored copy (#3901); absent → never. */
  store?: DropResumeDeps["store"];
  recordImportFailure?: (
    caseId: string,
    kind: string,
    name: string,
    err: unknown,
    debug?: ImportDebugRecorder,
  ) => void;
}

export interface CollectionRowsArgs {
  caseId: string;
  collection: OpenCollection;
  /** The host the rows came from ("" when none is known: rows keep their own host fields). */
  host: string;
  link: CollectorLink;
  ledger: HuntZipLedger;
  /** Stable per archive, so re-importing the same collection dedups instead of duplicating. */
  idBase: string;
  /** The collection zip's name: a streamed result's rows name it and the member as their source. */
  source?: string;
  onProgress?: (done: number, total: number, current?: string) => void;
}

export interface CollectionRowsResult {
  /** Outcome per result file: this run's, and the ledger's from earlier runs. */
  done: Map<string, MemberOutcome>;
  /** Set when progress could not be recorded: stop, the rest resumes on the next attempt. */
  interrupted?: string;
}

const msg = (e: unknown): string => (e instanceof Error ? e.message : String(e));

/** The file's rows: JSON Lines of objects, or one JSON array of objects. Throws naming the bad line. */
export function parseResultRows(text: string): Record<string, unknown>[] {
  const trimmed = text.trim();
  if (!trimmed) return [];
  const isRow = (v: unknown): v is Record<string, unknown> =>
    !!v && typeof v === "object" && !Array.isArray(v);
  if (trimmed.startsWith("[")) {
    const arr: unknown = JSON.parse(trimmed);
    if (!Array.isArray(arr) || !arr.every(isRow))
      throw new Error("the JSON array holds something other than rows");
    return arr;
  }
  const rows: Record<string, unknown>[] = [];
  const lines = trimmed.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    let v: unknown;
    try {
      v = JSON.parse(line);
    } catch {
      throw new Error(`line ${i + 1} is not JSON`);
    }
    if (!isRow(v)) throw new Error(`line ${i + 1} is not a row object`);
    rows.push(v);
  }
  return rows;
}

// One staged line, judged by parseResultRows' rules: blank is fine, else a JSON row object.
function checkLine(bytes: Buffer, n: number): void {
  const text = bytes.toString("utf8");
  const line = (n === 1 && text.charCodeAt(0) === 0xfeff ? text.slice(1) : text).trim();
  if (!line) return;
  let v: unknown;
  try {
    v = JSON.parse(line);
  } catch {
    throw new Error(`line ${n} is not JSON`);
  }
  if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error(`line ${n} is not a row object`);
}

/**
 * Throws naming the first line of the staged result file that is not a JSON row object — the
 * in-memory path's rule. The streamed importer drops such a line silently, so it runs first: a file
 * with a bad line imports nothing and is never ledgered. A UTF-16 file is left to the importer's
 * own refusal. Lines are bounded as the streamed reader bounds them.
 */
export async function assertStagedRows(path: string): Promise<void> {
  let pending: Buffer[] = [];
  let pendingBytes = 0;
  let n = 0;
  const take = (piece: Buffer): void => {
    n++;
    if (pendingBytes + piece.length > MAX_NDJSON_RECORD_BYTES) throw new Error(`line ${n} is too long`);
    checkLine(pending.length ? Buffer.concat([...pending, piece]) : piece, n);
    pending = [];
    pendingBytes = 0;
  };
  for await (const chunk of createReadStream(path) as AsyncIterable<Buffer>) {
    if (n === 0 && !pendingBytes && isUtf16Bom(chunk)) return;
    let start = 0;
    for (let nl = chunk.indexOf(0x0a); nl !== -1; nl = chunk.indexOf(0x0a, start)) {
      take(chunk.subarray(start, nl));
      start = nl + 1;
    }
    if (start < chunk.length) {
      pending.push(chunk.subarray(start));
      pendingBytes += chunk.length - start;
      if (pendingBytes > MAX_NDJSON_RECORD_BYTES) throw new Error(`line ${n + 1} is too long`);
    }
  }
  if (pendingBytes) take(Buffer.alloc(0));
}

async function importOne(
  deps: CollectionRowsDeps,
  a: CollectionRowsArgs,
  path: string,
  artifact: string,
  stem: string,
): Promise<MemberOutcome> {
  const member = a.collection.byName.get(path);
  if (!member) return { ok: false, reason: "refused (see the refused members)" };
  const size = member.entry.uncompressedSize;
  if (!a.collection.spend(size))
    return { ok: false, reason: "over the collection's expansion limit — refused (security)" };
  if (size > deps.maxMemberBytes) return importStreamed(deps, a, member, artifact, stem);
  let rows: Record<string, unknown>[];
  try {
    rows = parseResultRows(
      decodeImportedText(await readZipMember(a.collection.zip, member.entry, deps.maxMemberBytes)),
    );
  } catch (err) {
    return { ok: false, reason: `could not be parsed (${msg(err)}) — skipped` };
  }
  if (!rows.length) return { ok: true, counts: { added: 0, highCritical: 0 }, warning: "no rows" };
  const debug = createImportDebugRecorder();
  try {
    const hostPart = (a.host || "unknown-host").replace(/[^\w.-]+/g, "_").slice(0, 64);
    const label = `velo-offline_${hostPart}_${stem}.json`;
    const mapJson = JSON.stringify({ [artifact]: rows });
    const retry = deps.store ? memberRetry(a.ledger, path) : undefined;
    const resume = deps.store
      ? await resumeDropCopy({ store: deps.store }, a.caseId, label, retry, () => sha256OfText(mapJson))
      : {};
    const r = await deps.ingestVeloArtifactMap(a.caseId, mapJson, {
      label,
      ...(resume.record ? { onEvidenceStored: resume.record } : {}),
      ...(resume.reuse ? { reuse: resume.reuse } : {}),
      idBase: `${a.idBase}-${stem}`,
      superOnly: a.link.superTimelineOnly,
      ...(a.host ? { hostFallback: a.host } : {}),
      rows: rows.length,
      debug,
    });
    return { ok: true, ...(r.counts ? { counts: r.counts } : {}) };
  } catch (err) {
    deps.recordImportFailure?.(a.caseId, "velociraptor-offline", path, err, debug);
    return { ok: false, reason: msg(err) };
  }
}

/** A result file over the in-memory cap: staged outside the case, streamed, always removed (#3356). */
async function importStreamed(
  deps: CollectionRowsDeps,
  a: CollectionRowsArgs,
  member: ZipMember,
  artifact: string,
  stem: string,
): Promise<MemberOutcome> {
  const mb = Math.round(deps.maxMemberBytes / 1048576);
  const over = `over the ${mb} MB in-memory cap (DFIR_DROP_MAX_BYTES)`;
  if (!deps.ingestVeloArtifactFile || !deps.stagingRoot)
    return { ok: false, reason: `${over} — not imported` };
  const dir = await createStagingDir(deps.stagingRoot, "collection-result-");
  const staged = join(dir, "result.jsonl");
  const debug = createImportDebugRecorder();
  try {
    try {
      const out = await open(staged, "wx", 0o600);
      try {
        await writeZipMember(a.collection.zip, member.entry, out);
      } finally {
        await out.close();
      }
    } catch (err) {
      return { ok: false, reason: `could not be read from the zip (${msg(err)}) — skipped` };
    }
    try {
      await assertStagedRows(staged);
    } catch (err) {
      return { ok: false, reason: `could not be parsed (${msg(err)}) — skipped` };
    }
    const r = await deps.ingestVeloArtifactFile(a.caseId, staged, {
      label: `${basename(a.source ?? "offline-collection.zip")}:${member.name}`,
      idBase: `${a.idBase}-${stem}`,
      artifact,
      superOnly: a.link.superTimelineOnly,
      ...(a.host ? { hostFallback: a.host } : {}),
      debug,
    });
    if (r.refused !== undefined) return { ok: false, reason: `${over}: ${r.refused} — not imported` };
    return { ok: true, ...(r.counts ? { counts: r.counts } : {}) };
  } catch (err) {
    deps.recordImportFailure?.(a.caseId, "velociraptor-offline", member.name, err, debug);
    return { ok: false, reason: msg(err) };
  } finally {
    await rm(dir, { recursive: true, force: true }).catch(() => undefined);
  }
}

/** Import every result file the ledger has not recorded; see the file header. */
export async function importCollectionResults(
  deps: CollectionRowsDeps,
  a: CollectionRowsArgs,
): Promise<CollectionRowsResult> {
  const results = a.collection.plan.results;
  // Only what was COMMITTED is recorded: a retry re-attempts a file that failed, never one that imported.
  const done = new Map(a.ledger.done);
  let handled = results.filter((r) => done.has(r.path)).length;
  a.onProgress?.(handled, results.length);
  for (const r of results) {
    if (done.has(r.path)) continue;
    a.onProgress?.(handled, results.length, r.artifact);
    const outcome = await importOne(deps, a, r.path, r.artifact, r.stem);
    done.set(r.path, outcome);
    a.onProgress?.(++handled, results.length);
    if (!outcome.ok) continue;
    try {
      await a.ledger.record(r.path, outcome);
    } catch (e) {
      return { done, interrupted: `could not record progress (${msg(e)}); the rest resumes later` };
    }
  }
  return { done };
}

export interface CollectionSummary {
  ok: boolean;
  /** Imported result files. */
  imported: number;
  failed: { path: string; reason: string }[];
  counts?: ImportCounts;
  /** One line for the analyst: what was imported, skipped and why. */
  text: string;
}

/** The analyst-facing summary of a finished collection import. */
export function summarizeCollection(
  c: OpenCollection,
  done: ReadonlyMap<string, MemberOutcome>,
  extra: { host: string; link: CollectorLink },
): CollectionSummary {
  const results = c.plan.results;
  const imported = results.filter((r) => done.get(r.path)?.ok);
  const failed = [
    ...results
      .filter((r) => done.has(r.path) && !done.get(r.path)!.ok)
      .map((r) => ({ path: r.path, reason: done.get(r.path)!.reason ?? "failed" })),
    ...c.refused.map((r) => ({ path: r.name, reason: r.reason })),
  ];
  const zero: ImportCounts = { added: 0, highCritical: 0 };
  const counts = imported.some((r) => !done.get(r.path)?.counts)
    ? undefined
    : imported.reduce<ImportCounts>((s, r) => addCounts(s, done.get(r.path)?.counts) ?? s, zero);
  const parts = [
    `Velociraptor offline collection${c.encrypted ? " (encrypted)" : ""}: ${imported.length} of ${results.length} artifact result file(s) imported`,
    extra.host
      ? `host ${extra.host}`
      : "no host in the collection metadata — rows keep their own host fields",
    extra.link.build
      ? `made by collector build ${extra.link.build.buildId.slice(0, 8)} (bundle ${extra.link.build.bundleId})${extra.link.superTimelineOnly ? ", super-timeline only" : ""}`
      : extra.link.note,
    c.plan.uploads.length ? `${c.plan.uploads.length} uploaded file(s) skipped (uploads are not rows)` : "",
    c.plan.skipped.length ? `${c.plan.skipped.length} other file(s) skipped` : "",
    failed.length ? `skipped or failed: ${failed.map((f) => `${f.path} (${f.reason})`).join("; ")}` : "",
  ];
  return {
    ok: imported.length > 0 || (results.length === 0 && c.plan.uploads.length > 0),
    imported: imported.length,
    failed,
    ...(counts ? { counts } : {}),
    text: parts.filter(Boolean).join(" — "),
  };
}
