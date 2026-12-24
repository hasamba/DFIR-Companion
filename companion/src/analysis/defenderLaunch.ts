import type { ForensicEvent } from "./stateTypes.js";

// A process start read from a Defender XDR advanced-hunting export (#4112).
//
// Correlation joins rows on a file hash with no time limit, and spares a process start by its pid: the
// hash names the program, not the run. A Defender row carries no pid, so every run of one program with
// the same arguments became one row, hours apart and under one user. It is not given a pid to pass that
// test: the pid and command steps then join it to another tool's row up to two minutes away, and a
// saved row that holds both tools would take in the next run of the same command.
//
// The row's own text says what it is: mdeHuntingImport.ts opens it with Defender's ActionType. Rows a
// case stored before this rule are recognised the same way.

// mdeHuntingFields.ts's MDE_HUNTING_SOURCE, spelled out: correlation may not import ingest. A test
// holds the two equal.
export const DEFENDER_HUNTING_SOURCE = "Microsoft Defender XDR (advanced hunting)";
const LAUNCH_TEXT = /^ProcessCreated(?:UsingWmiQuery)?(?=\s|$)/i;

export function isDefenderLaunch(e: Pick<ForensicEvent, "description" | "sources">): boolean {
  return LAUNCH_TEXT.test(e.description) && !!e.sources?.includes(DEFENDER_HUNTING_SOURCE);
}

/**
 * True for a launch as Defender alone reported it. Two of them are two launches, so no third row may
 * tie them together. A row that also holds another tool's reading takes the earliest time and the best
 * text of both, so it no longer names one Defender record and must still take that record's re-import.
 */
export function isOwnDefenderLaunch(e: Pick<ForensicEvent, "description" | "sources">): boolean {
  return e.sources?.length === 1 && isDefenderLaunch(e);
}
