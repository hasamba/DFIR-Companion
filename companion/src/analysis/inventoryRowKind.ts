// What one row means to the collection inventory: is its source a full collection, a detection feed or
// a snapshot, and which evidence classes does it speak for. Read from the row's evidence names (#4208),
// never from a computer name, a transcript's file name or a typed hunt title.
import { evidenceArtifactName, evidenceNames } from "./evidenceNames.js";
import {
  DETECTION_FEED_RE,
  eventEvidenceClasses,
  SNAPSHOT_SOURCE_RE,
  type EvidenceClass,
} from "./refutationGate.js";
import type { ForensicEvent } from "./stateTypes.js";

export type SourceKind = "detections" | "snapshot" | "raw";

const COMPANION_QUERY_RE = /^Custom\.(?:Collect|Hunt)\.Companion\./;
const norm = (s: string): string => s.toLowerCase().replace(/[\s_-]+/g, "");

/** The record types a raw EVTX row can vouch for. */
const CATEGORY_CLASS: Partial<Record<string, EvidenceClass>> = {
  process: "execution",
  file: "file-activity",
  network: "network",
  registry: "persistence",
  service: "persistence",
  task: "persistence",
};

export function sourceKind(name: string): SourceKind {
  const n = norm(name);
  if (DETECTION_FEED_RE.test(n)) return "detections";
  if (SNAPSHOT_SOURCE_RE.test(n)) return "snapshot";
  return "raw";
}

/** The kind of the source a row is listed under: its artifact name, or else its importer label. */
export function rowKind(e: ForensicEvent): SourceKind {
  return sourceKind((e.artifactName ? evidenceArtifactName(e) : e.sources?.[0]) ?? "");
}

/**
 * Classes one row speaks for: the name-based rules, plus a raw EVTX row's own record type. A row of a
 * filtered or hand-written Companion query gets no record-type class (#4208). Whether the read was
 * complete is the caller's question (#1651).
 */
export function rowClasses(e: ForensicEvent): EvidenceClass[] {
  const named = [...eventEvidenceClasses(e)];
  const name = e.artifactName ?? "";
  if (COMPANION_QUERY_RE.test(name) && evidenceArtifactName(e) === null) return named;
  const isFeed = evidenceNames(e).some((s) => s && sourceKind(s) !== "raw");
  if (isFeed || !e.sourceRecordId?.startsWith("evtx:")) return named;
  const byType = CATEGORY_CLASS[e.canonical?.event.category ?? ""];
  return byType && !named.includes(byType) ? [...named, byType] : named;
}
