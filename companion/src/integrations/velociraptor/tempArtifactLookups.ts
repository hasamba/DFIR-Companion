/**
 * The Velociraptor reads behind the temporary-artifact cleanup (#3334): is a definition on the server,
 * what state are the hunts and flows that used it in, and the delete itself.
 *
 * "MISSING" MUST BE PROVEN. A hunt or flow counts as missing only when the query ran cleanly: no throw
 * (non-zero exit, timeout), no error in its log, and every output line parsed into a row of the
 * expected shape. Anything else is a failed check, which keeps the artifact. The runner's own parser
 * silently drops a line it cannot parse, so the raw output's line count is checked against the rows.
 *
 * Every name and id is validated before it goes into a VQL literal.
 */
import { isTempArtifactName } from "../../analysis/veloTempArtifactName.js";
import { CLIENT_RE, FLOW_RE, HUNT_RE } from "./clientInventory.js";
import type { FlowRow, HuntRow, LookupResult, Presence } from "./tempArtifactEligibility.js";
import type { TempLaunch } from "./tempArtifactRegistry.js";

export interface ProgramRun {
  rows: unknown[];
  reason: string;
  raw?: string;
}
export type RunProgram = (program: string) => Promise<ProgramRun>;

const MAX_SUBQUERIES = 40; // per program: keeps one program well inside any argv / file limit
// The one log line an absent name produces; every other logged line is a real failure.
const NOT_KNOWN_RE = /^artifact_definitions: artifact \S+ not known$/;

const message = (e: unknown): string => (e instanceof Error ? e.message : String(e));

/** Rows only when the output is complete: every non-empty output line became one row. */
function completeRows(run: ProgramRun): unknown[] | null {
  if (run.raw === undefined) return run.rows;
  const lines = run.raw.split(/\r?\n/).filter((l) => l.trim()).length;
  return lines === run.rows.length ? run.rows : null;
}

/** Is `name` defined on the server now? One small query; an absent name is a clean zero-row answer. */
export async function presenceOf(run: RunProgram, name: string): Promise<Presence> {
  if (!isTempArtifactName(name)) return { failed: "not a temporary artifact name" };
  let res: ProgramRun;
  try {
    res = await run(`SELECT name FROM artifact_definitions(names='${name}')`);
  } catch (e) {
    return { failed: message(e) };
  }
  if (res.rows.some((r) => (r as { name?: unknown })?.name === name)) return "present";
  const other = res.reason
    .split("; ")
    .filter(Boolean)
    .filter((part) => !NOT_KNOWN_RE.test(part));
  return other.length ? { failed: other.join("; ") } : "absent";
}

/** Every Companion temporary artifact defined on the server (one read for a whole preview). */
export async function presenceBatch(
  run: RunProgram,
): Promise<{ ok: true; names: Set<string> } | { ok: false; message: string }> {
  try {
    const res = await run(
      "SELECT name FROM artifact_definitions() WHERE name =~ '^Custom.(Hunt|Collect).Companion.'",
    );
    if (res.reason) return { ok: false, message: res.reason };
    const rows = completeRows(res);
    if (!rows) return { ok: false, message: "the server's answer could not be read in full" };
    const names = rows.map((r) => (r as { name?: unknown })?.name);
    if (names.some((n) => typeof n !== "string")) return { ok: false, message: "unexpected answer shape" };
    return { ok: true, names: new Set(names as string[]) };
  } catch (e) {
    return { ok: false, message: message(e) };
  }
}

const huntSub = (tag: string, where: string): string =>
  `SELECT '${tag}' AS Q, hunt_id, state, expires FROM hunts() WHERE ${where}`;
const flowSub = (clientId: string, flowId: string): string =>
  `SELECT 'flow' AS Q, '${clientId}' AS client_id, session_id, state FROM flows(client_id='${clientId}') WHERE session_id='${flowId}'`;

/** The sub-queries for one name: hunts naming it, then each recorded hunt and flow by its own id. */
function subQueries(name: string, launches: readonly TempLaunch[]): string[] | string {
  const subs = [huntSub("name", `'${name}' IN start_request.artifacts`)];
  const seen = new Set<string>();
  for (const l of launches) {
    const key = l.kind === "hunt" ? l.huntId : `${l.clientId}/${l.flowId}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (l.kind === "hunt") {
      if (!HUNT_RE.test(l.huntId)) return `invalid recorded hunt id ${JSON.stringify(l.huntId)}`;
      subs.push(huntSub("hunt", `hunt_id='${l.huntId}'`));
    } else {
      if (!CLIENT_RE.test(l.clientId) || !FLOW_RE.test(l.flowId))
        return `invalid recorded flow ${JSON.stringify(key)}`;
      subs.push(flowSub(l.clientId, l.flowId));
    }
  }
  return subs;
}

const chainProgram = (subs: readonly string[]): string =>
  `SELECT * FROM chain(${subs.map((q, i) => `q${i}={ ${q} }`).join(", ")})`;

type Tagged = { kind: "name" | "hunt"; row: HuntRow } | { kind: "flow"; row: FlowRow };

function parseRow(row: unknown): Tagged | null {
  if (!row || typeof row !== "object" || Array.isArray(row)) return null;
  const r = row as Record<string, unknown>;
  const state = r.state === undefined || r.state === null ? "" : String(r.state);
  if ((r.Q === "name" || r.Q === "hunt") && typeof r.hunt_id === "string" && HUNT_RE.test(r.hunt_id))
    return { kind: r.Q, row: { huntId: r.hunt_id, state, expires: r.expires } };
  if (r.Q === "flow" && typeof r.client_id === "string" && typeof r.session_id === "string")
    return { kind: "flow", row: { clientId: r.client_id, flowId: r.session_id, state } };
  return null;
}

async function runChunk(run: RunProgram, subs: readonly string[]): Promise<Tagged[] | string> {
  let res: ProgramRun;
  try {
    res = await run(chainProgram(subs));
  } catch (e) {
    return message(e);
  }
  if (res.reason) return res.reason;
  const rows = completeRows(res);
  if (!rows) return "the server's answer could not be read in full";
  const parsed = rows.map(parseRow);
  return parsed.every((p): p is Tagged => p !== null) ? parsed : "unexpected answer shape";
}

/** The hunts and flows rules 3–5 judge, or why they could not be read. */
export async function lookupLaunches(
  run: RunProgram,
  name: string,
  launches: readonly TempLaunch[],
): Promise<LookupResult> {
  if (!isTempArtifactName(name)) return { ok: false, message: "not a temporary artifact name" };
  const subs = subQueries(name, launches);
  if (typeof subs === "string") return { ok: false, message: subs };
  const out = {
    recordedHunts: [] as HuntRow[],
    recordedFlows: [] as FlowRow[],
    huntsByName: [] as HuntRow[],
  };
  for (let i = 0; i < subs.length; i += MAX_SUBQUERIES) {
    const got = await runChunk(run, subs.slice(i, i + MAX_SUBQUERIES));
    if (typeof got === "string") return { ok: false, message: got };
    for (const t of got) {
      if (t.kind === "flow") out.recordedFlows.push(t.row);
      else (t.kind === "name" ? out.huntsByName : out.recordedHunts).push(t.row);
    }
  }
  return { ok: true, ...out };
}

/** Delete the definition. Succeeds only when Velociraptor answers with the deleted name. */
export async function deleteDefinition(
  run: RunProgram,
  name: string,
): Promise<{ ok: true } | { ok: false; error: string }> {
  if (!isTempArtifactName(name)) return { ok: false, error: "not a temporary artifact name" };
  try {
    const res = await run(`SELECT artifact_delete(name='${name}') AS D FROM scope()`);
    if ((res.rows[0] as { D?: unknown } | undefined)?.D === name) return { ok: true };
    return { ok: false, error: res.reason || "Velociraptor did not confirm the delete" };
  } catch (e) {
    return { ok: false, error: message(e) };
  }
}
