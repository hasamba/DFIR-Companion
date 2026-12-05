/**
 * May a temporary artifact be deleted from the Velociraptor server? (#3334). PURE: no I/O.
 *
 * A name is eligible only when every rule holds (spec §2): it was recorded on the server the set talks
 * to now (and that config is readable), it is tracked and saved, its retention has elapsed after the
 * last launch and after every hunt's expiry, every recorded hunt and flow is done, no hunt on the server
 * from any install could still schedule it, and every lookup succeeded. Anything unproven keeps it.
 *
 * Split in two so the server is queried only for names that could still be eligible: `screen` applies
 * the rules that need no hunt/flow lookup, `judge` the ones that do.
 */
import { isTempArtifactName } from "../../analysis/veloTempArtifactName.js";
import type { TempArtifactRecord, TempLaunch } from "./tempArtifactRegistry.js";

export type KeptReason =
  | "running-hunt"
  | "waiting-flow"
  | "retention"
  | "foreign-hunt"
  | "other-server"
  | "unsaved"
  | "check-failed"
  | "not-tracked";

export type Verdict =
  | { status: "eligible" }
  | { status: "kept"; reason: KeptReason; text: string }
  | { status: "already-removed"; text: string };

export interface HuntRow {
  huntId: string;
  state: string;
  expires: unknown; // microseconds since the epoch, as hunts() reports it
}
export interface FlowRow {
  clientId: string;
  flowId: string;
  state: string;
}
export type LookupResult =
  | { ok: true; recordedHunts: HuntRow[]; recordedFlows: FlowRow[]; huntsByName: HuntRow[] }
  | { ok: false; message: string };

export type Presence = "present" | "absent" | { failed: string };

export interface ScreenInput {
  record: TempArtifactRecord;
  unsaved: boolean;
  identity: { id: string; readable: boolean };
  presence: Presence;
  /** Launches of the same name the set's sibling registries recorded on the same server. */
  siblingLaunches?: readonly TempLaunch[];
  now: number;
  retentionDays: number;
}

const DAY_MS = 86_400_000;
const DONE_HUNT = new Set(["STOPPED", "ARCHIVED"]);
const DONE_FLOW = new Set(["FINISHED", "ERROR", "CANCELLED"]);

export const keptText = {
  runningHunt: (huntId: string) => `hunt ${huntId} is still running`,
  waitingFlow: (flowId: string, clientId: string) => `flow ${flowId} on ${clientId} has not finished`,
  retention: (until: number) => `kept until ${new Date(until).toISOString().slice(0, 10)}`,
  foreignHunt: "another hunt on this server uses it",
  otherServer: "recorded on a different server connection",
  unsaved: "its launch record could not be saved",
  checkFailed: (message: string) => `could not check: ${message}`,
  notTracked: "not launched by this install",
  removed: "already removed from the server",
};

const kept = (reason: KeptReason, text: string): Verdict => ({ status: "kept", reason, text });
const checkFailed = (message: string): Verdict => kept("check-failed", keptText.checkFailed(message));

/** Every launch the decision covers: this set's and its siblings' on the same server. */
export function launchesOf(input: Pick<ScreenInput, "record" | "siblingLaunches">): TempLaunch[] {
  return [...input.record.launches, ...(input.siblingLaunches ?? [])];
}

/** The last moment the retention keeps the name: after the last launch and after every hunt's expiry. */
export function keepUntil(record: TempArtifactRecord, launches: readonly TempLaunch[], days: number): number {
  const ms = days * DAY_MS;
  let until = Date.parse(record.lastLaunchedAt) + ms;
  for (const l of launches) {
    until = Math.max(until, Date.parse(l.launchedAt) + ms);
    if (l.kind === "hunt") until = Math.max(until, Date.parse(l.expiresAt) + ms);
  }
  return Number.isFinite(until) ? until : Number.POSITIVE_INFINITY;
}

/** The rules that need no hunt/flow lookup. null = the name may be eligible: run the lookups. */
export function screen(input: ScreenInput): Verdict | null {
  const { record, identity, presence } = input;
  if (record.deletedAt) return { status: "already-removed", text: keptText.removed };
  if (input.unsaved) return kept("unsaved", keptText.unsaved);
  if (!identity.readable) return checkFailed("the Velociraptor API config cannot be read");
  if (identity.id !== record.serverIdentity) return kept("other-server", keptText.otherServer);
  if (!isTempArtifactName(record.name)) return checkFailed("not a temporary artifact name");
  if (typeof presence === "object") return checkFailed(presence.failed);
  if (presence === "absent") return { status: "already-removed", text: keptText.removed };
  const until = keepUntil(record, launchesOf(input), input.retentionDays);
  if (!(input.now >= until)) return kept("retention", keptText.retention(until));
  return null;
}

const upper = (s: string): string =>
  String(s ?? "")
    .trim()
    .toUpperCase();

/** A numeric expiry in the past. A missing, zero or non-numeric expiry is never "expired". */
function expired(expires: unknown, now: number): boolean {
  const micros = typeof expires === "string" && expires.trim() === "" ? NaN : Number(expires);
  return Number.isFinite(micros) && micros > 0 && micros / 1000 <= now;
}

const huntDone = (row: HuntRow, now: number): boolean =>
  DONE_HUNT.has(upper(row.state)) || expired(row.expires, now);

/** The rules that need the server's hunts and flows (spec §2 rules 3–6). */
export function judge(launches: readonly TempLaunch[], lookups: LookupResult, now: number): Verdict {
  if (!lookups.ok) return checkFailed(lookups.message);
  const recordedHunts = new Set<string>();
  for (const l of launches) {
    if (l.kind !== "hunt") continue;
    recordedHunts.add(l.huntId);
    const row = lookups.recordedHunts.find((r) => r.huntId === l.huntId);
    if (row && !huntDone(row, now)) return kept("running-hunt", keptText.runningHunt(l.huntId));
  }
  for (const l of launches) {
    if (l.kind !== "flow") continue;
    const row = lookups.recordedFlows.find((r) => r.flowId === l.flowId && r.clientId === l.clientId);
    if (row && !DONE_FLOW.has(upper(row.state)))
      return kept("waiting-flow", keptText.waitingFlow(l.flowId, l.clientId));
  }
  for (const row of lookups.huntsByName) {
    if (recordedHunts.has(row.huntId)) continue; // judged above, against the recorded hunt's rule
    if (!huntDone(row, now)) return kept("foreign-hunt", keptText.foreignHunt);
  }
  return { status: "eligible" };
}
