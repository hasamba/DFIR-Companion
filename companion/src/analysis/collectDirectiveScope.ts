// Bound a single-host collect-directive launch (#3312) by the collect request's UTC window, AT THE
// SOURCE, through the one resolved artifact's own date parameters. PURE — no I/O.
//
// The parameter mapping is the bundle time scope's (buildTimeScopePlan), so a collect request and a
// bundle run read the same artifact the same way. What this adds is the disclosure the single-host
// path needs: `effective` names only the bounds actually passed to the artifact. An artifact that
// takes just `DateBefore` is `partial` — it can still return evidence from before the window's start,
// so the caller must never present it as the whole interval.

import type { ResolvedCollection } from "./collectDirectiveResolve.js";
import { buildTimeScopePlan, type TimeScopeArtifactDef } from "./veloTimeScope.js";
import { vqlString } from "./sigmaVqlValues.js";

export interface CollectWindowBounds {
  start: string; // ISO-8601 UTC
  end: string; // ISO-8601 UTC
}

export interface ScopedCollect {
  kind: "full" | "partial" | "none";
  vql: string; // the VQL to launch — the input VQL unchanged when kind is "none"
  effective: { start?: string; end?: string }; // the bounds actually passed to the artifact
  reason?: string; // why nothing was applied (kind "none")
}

// Only the plain parameterless call every resolveCollectVql result has today is rewritten. Any other
// shape (a hand-written query, existing arguments) is left alone rather than spliced into.
const PLAIN_CALL = /^SELECT \* FROM Artifact\.([A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z0-9]+)+)\(\)$/;
const IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;

// The shared name matcher reads "StartTimeout" as a start bound ("start" + "time"). A launch that
// claims to be bounded must not rest on that, so a bound here is only a parameter the server DECLARES
// as a timestamp, or one named for a date — and never a timeout.
function isDateBound(definitions: TimeScopeArtifactDef[], artifact: string, param: string): boolean {
  const declared = definitions.find((d) => d.name === artifact)?.parameters?.find((p) => p.name === param);
  if (!declared || /timeout/i.test(param)) return false;
  return declared.type === "timestamp" || /date/i.test(param);
}

export function scopeCollectVql(
  resolved: ResolvedCollection,
  window: CollectWindowBounds,
  definitions: TimeScopeArtifactDef[],
): ScopedCollect {
  const none = (reason: string): ScopedCollect => ({
    kind: "none",
    vql: resolved.vql,
    effective: {},
    reason,
  });
  const call = PLAIN_CALL.exec(resolved.vql.trim());
  if (!call || call[1] !== resolved.artifact)
    return none(`${resolved.artifact} is collected by a custom query that takes no time range`);

  const plan = buildTimeScopePlan({ artifacts: [resolved.artifact], definitions, scope: window });
  const mapping = plan.scoped[0];
  const values = plan.params[resolved.artifact] ?? {};
  const args: string[] = [];
  const effective: ScopedCollect["effective"] = {};
  const take = (param: string | undefined, bound: "start" | "end"): void => {
    if (!param || !IDENT.test(param) || values[param] !== window[bound]) return;
    if (!isDateBound(definitions, resolved.artifact, param)) return;
    args.push(`${param}=${vqlString(window[bound])}`);
    effective[bound] = window[bound];
  };
  take(mapping?.startParam, "start");
  take(mapping?.endParam, "end");
  if (!args.length) return none(`${resolved.artifact} takes no time range`);
  return {
    kind: effective.start && effective.end ? "full" : "partial",
    vql: `SELECT * FROM Artifact.${resolved.artifact}(${args.join(", ")})`,
    effective,
  };
}
