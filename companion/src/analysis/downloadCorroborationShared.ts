// Small primitives shared between downloadExecution.ts and downloadVisitOrigin.ts, split out so
// neither file needs to import the other (#985, file-size ledger #384).

import type { Severity } from "./stateTypes.js";
import { machineKeyer, shortHost } from "./correlateHost.js";

export interface TimelineEventShape {
  id?: string;
  description?: string;
  asset?: string;
  severity?: Severity;
  mitreTechniques?: string[];
  path?: string;
  sha256?: string;
  md5?: string;
  sources?: string[];
  timestamp?: string;
  commandLine?: string;
  canonical?: { event?: { category?: string; type?: string } };
}

/** A run inside this window of an anchor has no established order, in either join. */
export const ORDER_TOLERANCE_MS = 2000;
const EXCERPT_MAX = 200;

// C0 controls + DEL + C1 controls, as \u escapes — never raw bytes: a literal control byte here
// makes git treat this whole file as binary (no diff hunks, no blame, no plain grep), which is what
// happened before (#1200). Matches recordIdentity.ts's own CONTROL_CHARS exactly.
const CONTROL_CHARS = /[\u0000-\u001f\u007f-\u009f]/g;

/** Brackets to parentheses, control characters and hash runs neutralised (recordIdentity.ts). */
export const neutral = (t: string): string =>
  t
    .replace(/\[/g, "(")
    .replace(/\]/g, ")")
    .replace(CONTROL_CHARS, " ")
    .replace(/\s+/g, " ")
    .replace(/[a-f0-9]{32,}/gi, (m) => `${m.slice(0, 8)}…${m.slice(-4)}`)
    .trim();

export const excerpt = (s: string): string => neutral(s).slice(0, EXCERPT_MAX);

export const ms = (iso: string | undefined): number | null => {
  if (!iso) return null;
  const t = Date.parse(iso);
  return Number.isFinite(t) ? t : null;
};

export const hostOf = (e: TimelineEventShape): string => shortHost(e.asset);

/**
 * hostOf for a detector that PAIRS rows on one host (#3245), built once from the rows it reads: two
 * different FQDNs with one short name are two machines, and a bare name keys to the one FQDN of its
 * name (correlateHost.ts machineKeyer). With no FQDN in the rows it keys exactly as hostOf does.
 */
export function hostKeyerFor(
  events: readonly TimelineEventShape[],
  distinctBareHosts?: ReadonlySet<string>, // dismissed bare names (#3250)
): (e: TimelineEventShape) => string {
  const keyOf = machineKeyer(
    events.map((e) => e.asset),
    distinctBareHosts,
  );
  return (e) => keyOf(e.asset);
}

// Velociraptor's `actionEvent()` writes `Velociraptor [<artifact>]: <action>: <subject>…` — the
// artifact/action segment is fixed text the importer itself wrote, never the row's own (attacker-
// influenced) data. Gated on `sources` actually naming Velociraptor: the bounded capture alone
// only protects the SUBJECT half of the string; without this gate a row from any importer whose
// description happened to start with the literal prefix (e.g. a copied/relayed description) would
// still be read (#985 code review).
const VELO_ACTION = /^Velociraptor \[[^\]]*\]: ([^:]*):/;
export const veloAction = (e: TimelineEventShape): string =>
  (e.sources ?? []).includes("Velociraptor") ? (VELO_ACTION.exec(e.description ?? "")?.[1] ?? "") : "";

// Time words for a corroboration note (moved from downloadExecution.ts, file-size ledger #384).

function gapWords(gapMs: number): string {
  const s = Math.round(Math.abs(gapMs) / 1000);
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.round(s / 60)} min`;
  if (s < 86_400) return `${Math.round(s / 3600)} h`;
  return `${Math.round(s / 86_400)} d`;
}

/** What the anchor of a mark row's time IS: a stream's creation (Sysmon 15), or the host file's recorded creation (MFT). */
export function anchorWords(mark: TimelineEventShape): string {
  return (mark.sources ?? []).some((s) => /MFT/i.test(s))
    ? "the host file's recorded creation time"
    : "the mark's creation time";
}

/** The order against the anchor named in the note's preface: a gap, or why none is established. */
export function orderWords(run: number | null, anchor: number | null): string {
  if (run === null || anchor === null) return "order not established (no readable time)";
  const gap = run - anchor;
  if (Math.abs(gap) <= ORDER_TOLERANCE_MS)
    return `order not established (within ${ORDER_TOLERANCE_MS / 1000} s)`;
  return gap > 0 ? `${gapWords(gap)} after` : `${gapWords(gap)} before`;
}
