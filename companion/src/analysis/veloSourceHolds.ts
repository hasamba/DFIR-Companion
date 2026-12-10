import { rm } from "node:fs/promises";
import { join } from "node:path";
import { withCaseWrite } from "../storage/caseIncarnation.js";
import { parseAssetHost } from "./assetHost.js";
import {
  artifactRowHold,
  huntArtifactLimitsFromEnv,
  onePcHold,
  rowBytes,
  type HeldArtifactRows,
} from "./huntArtifactLimits.js";
import { huntHeldStoreFor, type HeldDecision } from "./huntHeldStore.js";
import { DROP_HELD } from "./dropScan.js";
import { writeHeldText } from "./dropHeldFiles.js";

/**
 * Size holds for data pulled from Velociraptor (#2753, #2755). Each downloaded artifact, and each
 * uploaded report file (THOR, Hayabusa…), is measured before it imports. One over a limit is held as
 * a whole, unless the analyst already decided for it:
 *
 * - undecided → saved as a drop-folder file under `drop/_held/` and not imported. Import anyway moves
 *   that file into drop/ and the drop sweep imports it: nothing is downloaded again. Skip moves it to
 *   `_skipped/`.
 * - import → imported now; skip → left out, whatever its size now.
 *
 * Callers: a bundle hunt's collect pass (rows and uploads), and the pasted hunt id, flow id or
 * Uploaded Files link of /import-external. A hunt remembers each decision for its later reads; a
 * flow does not (the held store keys decisions by hunt id), and the re-import ledger answers for it.
 *
 * Where a held file waits:
 * - a hunt's artifact: `_held/<hunt id>/<artifact>.json` (Velociraptor JSON Lines, one row per line);
 * - a flow's artifact: `_held/asset=<host>/<flow id>/<artifact>.json`. A flow's rows name no PC, so
 *   the `asset=` folder carries its host back in when the file imports from drop/;
 * - an uploaded file: the same folder as the source's artifacts, then `uploads/<client id>/<file>`.
 */

export type HoldSource =
  { kind: "hunt"; huntId: string } | { kind: "flow"; flowId: string; clientId: string; host: string };

/** An uploaded report file, as Velociraptor's uploads reader returns it. */
export interface HoldableUpload {
  name: string;
  clientId: string;
  content: string;
}

/** A downloaded artifact or uploaded file left out by these holds. */
export interface HeldRecord {
  name: string;
  error: string;
  notImported: "held";
}

export interface SourceHolds {
  /** Measure one downloaded artifact; how many of its rows to import (0 when held or skipped). */
  note(name: string, rows: readonly unknown[]): Promise<number>;
  /** The uploads to import now; the others are held or skipped. */
  uploads<T extends HoldableUpload>(list: readonly T[]): Promise<T[]>;
  /** `list` without the artifacts this pass does not import. */
  importable<T extends { name: string }>(list: readonly T[]): T[];
  /** Everything left out, artifacts and uploads, as skipped-artifact records. */
  skippedRecords(): HeldRecord[];
}

interface CasePaths {
  stateDir: (caseId: string) => string;
  caseDir: (caseId: string) => string;
}

const MB = 1024 * 1024;
const mb = (n: number): string => (n / MB).toFixed(n < 10 * MB ? 1 : 0);
const UNSAFE = /[\\/:*?"<>|\u0000-\u001f]/g;

function why(h: Pick<HeldArtifactRows, "reason" | "overBytes" | "limitMb">): string {
  return h.reason === "host"
    ? `${mb(h.overBytes)} MB from one PC (limit ${h.limitMb} MB per PC)`
    : `${mb(h.overBytes)} MB of rows with no PC (limit ${h.limitMb} MB for several PCs)`;
}

/** An artifact (or artifact/source) name as one safe file name: `/` as Velociraptor writes it, `%2F`. */
export function heldArtifactFileName(artifact: string): string {
  return `${artifact.replace(/\//g, "%2F").replace(/[\\:*?"<>|\u0000-\u001f]/g, "_")}.json`;
}

/** An uploaded file's name as one safe file name, extension kept (the drop sweep detects by it). */
export function heldUploadFileName(name: string): string {
  const safe = name.replace(UNSAFE, "_").replace(/^\.+/, "").slice(-200);
  return safe || "upload";
}

/** `name` with `_<n>` before its extension when it is the n-th file of that name (n > 1). */
function numbered(name: string, n: number): string {
  if (n < 2) return name;
  const dot = name.lastIndexOf(".");
  return dot > 0 ? `${name.slice(0, dot)}_${n}${name.slice(dot)}` : `${name}_${n}`;
}

/** The first `numbered(name, m)` (m >= n) under `dir` not yet in `used`, registered there (#3475). */
function freeRel(dir: string, name: string, n: number, used: Set<string>): string {
  let m = n;
  while (used.has(`${dir}/${numbered(name, m)}`)) m += 1;
  const rel = `${dir}/${numbered(name, m)}`;
  used.add(rel);
  return rel;
}

/** The folder under `_held/` that a source's held files go in. */
export function heldSourceFolder(source: HoldSource): string {
  if (source.kind === "hunt") return `${DROP_HELD}/${source.huntId}`;
  const parsed = parseAssetHost(source.host);
  const asset = parsed.ok && parsed.host ? `asset=${parsed.host}/` : "";
  return `${DROP_HELD}/${asset}${source.flowId}`;
}

/** Remove an earlier held copy of something this read imports (it is a copy; the evidence is kept). */
async function supersede(dropDir: string, rel: string): Promise<void> {
  await withCaseWrite(dropDir, () => rm(join(dropDir, ...rel.split("/")), { force: true })).catch(
    () => undefined,
  );
}

interface HoldItem {
  /** The decision key, and the name the dashboard shows. */
  key: string;
  rel: string;
  hold: HeldArtifactRows | undefined;
  text: () => string;
}

export async function loadSourceHolds(
  cases: CasePaths,
  caseId: string,
  source: HoldSource,
  superOnly = false,
): Promise<SourceHolds> {
  const store = huntHeldStoreFor(cases);
  const dropDir = join(cases.caseDir(caseId), "drop");
  const limits = huntArtifactLimitsFromEnv();
  const folder = heldSourceFolder(source);
  const host = source.kind === "flow" ? source.host || source.clientId : "";
  const left = new Map<string, string>(); // what is not imported → why
  const decisions = async (): Promise<Record<string, HeldDecision>> =>
    source.kind === "hunt" ? store.huntDecisions(caseId, source.huntId) : {};

  /** Whether to import `item` now; holds or skips it otherwise. */
  async function decide(item: HoldItem): Promise<boolean> {
    // A super-timeline-only read never reaches the forensic timeline and has its own cap: never held,
    // since a released held file would import through the normal drop path instead (§7).
    if (superOnly) return true;
    // Read per item: a decision made while this read downloads is followed.
    const decision = (await decisions())[item.key];
    const { hold } = item;
    if (decision === "skip") {
      const size = hold ? ` (${why(hold)})` : "";
      left.set(item.key, `over the hunt artifact size limit${size} — skipped by the analyst`);
      return false;
    }
    if (!hold || decision === "import") {
      await supersede(dropDir, item.rel); // imported by this read: an earlier held copy must not import again
      return true;
    }
    await writeHeldText(dropDir, item.rel, item.text());
    await store.putHeld(caseId, {
      ...{ rel: item.rel, origin: "hunt", artifact: item.key, host: hold.hosts.join(", ") },
      ...(source.kind === "hunt"
        ? { source: source.huntId, huntId: source.huntId }
        : { source: source.flowId }),
      ...{ bytes: hold.bytes, groupBytes: hold.overBytes, reason: hold.reason, limitMb: hold.limitMb },
    });
    left.set(
      item.key,
      `held over the hunt artifact size limit (${why(hold)}) — saved in ${item.rel}; Import anyway or Skip in the dashboard`,
    );
    return false;
  }

  return {
    async note(name, rows) {
      const hold =
        source.kind === "hunt"
          ? artifactRowHold(name, rows, limits)
          : onePcHold(name, rowBytes(rows), host, limits);
      const rel = `${folder}/${heldArtifactFileName(name)}`;
      const text = (): string => rows.map((r) => JSON.stringify(r)).join("\n") + "\n";
      return (await decide({ key: name, rel, hold, text })) ? rows.length : 0;
    },
    async uploads(list) {
      const keep: (typeof list)[number][] = [];
      const seen = new Map<string, number>(); // one PC can upload two files of one name (two flows, two folders)
      // Every upload's file, held or not: a numbered copy must never reuse a real file's name (#3475).
      const used = new Set<string>();
      for (const up of list) {
        const n = (seen.get(`${up.clientId}/${up.name}`) ?? 0) + 1;
        seen.set(`${up.clientId}/${up.name}`, n);
        const key = `${up.name}${n > 1 ? ` #${n}` : ""} (uploaded by ${up.clientId})`.slice(0, 256);
        const bytes = Buffer.byteLength(up.content, "utf8");
        const dir = `${folder}/uploads/${heldUploadFileName(up.clientId)}`;
        const rel = freeRel(dir, heldUploadFileName(up.name), n, used);
        const hold = onePcHold(key, bytes, host || up.clientId, limits);
        if (await decide({ key, rel, hold, text: () => up.content })) keep.push(up);
      }
      return keep;
    },
    importable: (list) => list.filter((f) => !left.has(f.name)),
    skippedRecords: () => [...left].map(([name, error]) => ({ name, error, notImported: "held" })),
  };
}

/** A bundle hunt's holds (#2753): the hunt id is the source. */
export function loadHuntHolds(
  cases: CasePaths,
  caseId: string,
  huntId: string,
  superOnly = false,
): Promise<SourceHolds> {
  return loadSourceHolds(cases, caseId, { kind: "hunt", huntId }, superOnly);
}
