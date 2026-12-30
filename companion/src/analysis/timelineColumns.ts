// The columns an analyst can show on a timeline (#4389): one definition for the server's sort and
// CSV, mirrored by public/js/dashboard-columns.js (a parity test runs both). A value comes from a
// structured field of the row, never from its description; a blank means the row has no such field.
import { fieldProvenanceAt } from "./canonicalProvenanceCompact.js";
import type { ForensicEvent } from "./stateTypes.js";

export type ColumnType = "text" | "number" | "ip" | "severity" | "time";

export interface TimelineColumn {
  id: string;
  type: ColumnType;
  envelope: readonly string[]; // canonical paths, read first
  flat: readonly string[]; // then the row's own fields
}

const column = (
  id: string,
  type: ColumnType,
  envelope: readonly string[] = [],
  flat: readonly string[] = [],
): TimelineColumn => ({ id, type, envelope, flat });

export const TIMELINE_COLUMNS: readonly TimelineColumn[] = [
  column("time", "time", [], ["timestamp"]),
  column("severity", "severity", [], ["severity"]),
  column("host", "text", [], ["asset"]),
  column("origin", "text", [], ["artifactName", "sources.0"]),
  column("sources", "text", [], ["sources"]),
  column("mitre", "text", [], ["mitreTechniques"]),
  column("source.ip", "ip", ["network.source.address"], ["srcIp", "viewFields.sourceAddress"]),
  column("source.port", "number", ["network.source.port"]),
  column("destination.ip", "ip", ["network.destination.address"], ["dstIp"]),
  column("destination.port", "number", ["network.destination.port"], ["port"]),
  column("protocol", "text", ["network.protocol"], ["viewFields.protocol"]),
  // Never the flat `action`: that one is lineage, not what the record said.
  column("action", "text", ["event.action"], ["viewFields.action"]),
  column("result", "text", ["event.outcome"]),
  column("user", "text", ["account.name", "actor.name"], ["viewFields.user"]),
  column("application", "text", [], ["viewFields.application"]),
  column("process", "text", ["process.name"], ["processName"]),
  column("command_line", "text", ["process.commandLine"], ["commandLine"]),
  column("parent", "text", ["process.parent.name"], ["parentName"]),
  column("pid", "number", ["process.pid"], ["pid"]),
  column("path", "text", ["file.path"], ["path"]),
  column("sha256", "text", ["file.sha256"], ["sha256"]),
  column("md5", "text", ["file.md5"], ["md5"]),
  column("description", "text", [], ["description"]),
];

// `action` takes the display value first, then the envelope's (the one column ordered that way).
export const FLAT_FIRST: ReadonlySet<string> = new Set(["action"]);

export const timelineColumn = (id: string): TimelineColumn | undefined =>
  TIMELINE_COLUMNS.find((c) => c.id === id);

/** The requested ids in order, or null when one of them is not a column. */
export function parseColumnIds(value: string): string[] | null {
  const ids = value
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return ids.length && ids.every((id) => timelineColumn(id)) ? [...new Set(ids)] : null;
}

/** The derivation prefix of a value the legacy upgrade read out of the row's text. */
export const LEGACY_DERIVATION = "legacy-event-to-canonical";

const at = (value: unknown, path: string): unknown =>
  path.split(".").reduce<unknown>((v, key) => (v as Record<string, unknown> | undefined)?.[key], value);

const text = (value: unknown): string =>
  Array.isArray(value) ? value.join("|") : value == null ? "" : String(value).trim();

function fromEnvelope(event: ForensicEvent, path: string): string {
  const canonical = event.canonical;
  if (!canonical || (path === "actor.name" && canonical.actor?.kind !== "account")) return "";
  // Per field, not per envelope: a merge can fill a real envelope's gap from a legacy one.
  if (fieldProvenanceAt(canonical, path)?.derivation?.startsWith(LEGACY_DERIVATION)) return "";
  return text(at(canonical, path));
}

/** One column's value on one row; "" when the row does not have the field. */
export function readColumn(event: ForensicEvent, id: string): string {
  const def = timelineColumn(id);
  if (!def) return "";
  const envelope = () => def.envelope.map((p) => () => fromEnvelope(event, p));
  const flat = () => def.flat.map((p) => () => text(at(event, p)));
  const readers = FLAT_FIRST.has(id) ? [...flat(), ...envelope()] : [...envelope(), ...flat()];
  for (const read of readers) {
    const value = read();
    if (value) return value;
  }
  return "";
}
