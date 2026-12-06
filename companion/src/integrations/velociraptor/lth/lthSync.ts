// Bring the Velociraptor server's LTH.* artifacts in line with the upstream snapshot: add the ones the
// server lacks and replace the ones whose text differs. Velociraptor artifacts carry no version, so
// "older" means "not the same text as upstream" — the analyst chose to overwrite (local edits to an
// LTH.* artifact on the server are replaced; the run log names every one).

import { importOrder, LTH_PREFIX, type LthArtifactFile } from "./lthRepo.js";

/** What a sync did, for the run log, the launch note and the hunt record. */
export interface LthSyncResult {
  commit: string;
  added: string[];
  updated: string[];
  unchanged: number;
  failed: { name: string; reason: string }[];
}

/** The slice of the Velociraptor client a sync needs. */
export interface LthSyncClient {
  runProgram(
    program: string,
    maxOutputBytes?: number,
    quiet?: boolean,
    timeoutMs?: number,
  ): Promise<{ rows: unknown[]; reason: string }>;
}

const SAFE_NAME = /^[A-Za-z0-9_.]+$/;
const SET_TIMEOUT_MS = 120_000;
// The set runs without -v (its program goes as a file), so a refusal usually comes back with no reason.
export const NOT_ACCEPTED =
  "the server did not accept the definition (the API user needs permission to add artifacts, ARTIFACT_WRITER)";

// The server's LTH.* definitions, by name. `[.]` rather than an escaped dot: no backslash to survive.
export const LTH_SERVER_DEFS_VQL = "SELECT name, raw FROM artifact_definitions() WHERE name =~ '^LTH[.]'";

const normalize = (s: string) => s.replace(/\r\n?/g, "\n").trim();

/** Which upstream files to push, in push order, and whether each is new or a replacement. */
export function planLthSync(
  upstream: readonly LthArtifactFile[],
  server: ReadonlyMap<string, string>,
): { push: (LthArtifactFile & { change: "added" | "updated" })[]; unchanged: number } {
  const push: (LthArtifactFile & { change: "added" | "updated" })[] = [];
  let unchanged = 0;
  for (const f of importOrder(upstream)) {
    const current = server.get(f.name);
    if (current === undefined) push.push({ ...f, change: "added" });
    else if (normalize(current) !== normalize(f.yaml)) push.push({ ...f, change: "updated" });
    else unchanged++;
  }
  return { push, unchanged };
}

/** The server's LTH.* definitions from an artifact_definitions() read. */
export function serverDefsFromRows(rows: readonly unknown[]): Map<string, string> {
  const out = new Map<string, string>();
  for (const row of rows) {
    const r = row as { name?: unknown; raw?: unknown };
    if (typeof r?.name === "string" && r.name.startsWith(LTH_PREFIX) && typeof r.raw === "string")
      out.set(r.name, r.raw);
  }
  return out;
}

/**
 * One program that sets each definition in order and reports every one: chain() runs its queries in
 * sequence, so a sub-artifact is on the server before the main artifact that calls it. The YAML goes
 * base64-encoded, so nothing in it can end the string it sits in.
 */
export function lthSetProgram(files: readonly Pick<LthArtifactFile, "name" | "yaml">[]): string {
  const parts = files.map((f, i) => {
    if (!SAFE_NAME.test(f.name)) throw new Error(`unsafe artifact name: ${f.name}`);
    const def = Buffer.from(f.yaml, "utf8").toString("base64");
    return `a${i}={ SELECT '${f.name}' AS Name, if(condition=artifact_set(definition=base64decode(string='${def}')), then=TRUE, else=FALSE) AS Ok FROM scope() }`;
  });
  return `SELECT * FROM chain(${parts.join(",\n")})`;
}

function okNames(rows: readonly unknown[]): Set<string> {
  const ok = new Set<string>();
  for (const row of rows) {
    const r = row as { Name?: unknown; Ok?: unknown };
    if (typeof r?.Name === "string" && r.Ok === true) ok.add(r.Name);
  }
  return ok;
}

/** Push what differs, one program per upstream folder (each well under Velociraptor's 4 MB request cap). */
export async function syncLthArtifacts(
  client: LthSyncClient,
  snapshot: { commit: string; artifacts: readonly LthArtifactFile[] },
): Promise<LthSyncResult> {
  const read = await client.runProgram(LTH_SERVER_DEFS_VQL, undefined, false, SET_TIMEOUT_MS);
  const plan = planLthSync(snapshot.artifacts, serverDefsFromRows(read.rows));
  const result: LthSyncResult = {
    commit: snapshot.commit,
    added: [],
    updated: [],
    unchanged: plan.unchanged,
    failed: [],
  };
  const folders = [...new Set(plan.push.map((f) => f.folder))];
  for (const folder of folders) {
    const files = plan.push.filter((f) => f.folder === folder);
    let ok = new Set<string>();
    let reason = "";
    try {
      // quiet: the program is passed as a file, not a command-line argument (the YAML can be long).
      const res = await client.runProgram(lthSetProgram(files), undefined, true, SET_TIMEOUT_MS);
      ok = okNames(res.rows);
      reason = res.reason;
    } catch (e) {
      reason = (e as Error).message;
    }
    for (const f of files) {
      if (ok.has(f.name)) result[f.change].push(f.name);
      else result.failed.push({ name: f.name, reason: reason || NOT_ACCEPTED });
    }
  }
  return result;
}
