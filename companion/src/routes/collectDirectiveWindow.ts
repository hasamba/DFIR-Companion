// The collect-directive route's window step (#3312): turn the analyst's confirmed UTC window into the
// VQL to launch, or refuse BEFORE anything reaches the endpoint.
//
// Contract (body fields on POST /cases/:id/velociraptor/collect-directive):
//   - no `timeScope` (or null)       → the directive's VQL unchanged: no time filter, as before.
//   - `timeScope: { start, end }`    → both bounds required, read as UTC, start before end; else 400.
//     The window is applied through the artifact's own date parameters. When it cannot be applied in
//     full, NOTHING launches: 409 with `fallback` "partial" (the artifact takes one bound — resend with
//     `acceptScope` set to the `effective` bound offered; any other bound is refused again) or "full"
//     (no bound can be applied — resend without `timeScope`). A
//     collection is never broadened past the request without the analyst agreeing first.

import { resolveCollectVql, type ResolvedCollection } from "../analysis/collectDirectiveResolve.js";
import { scopeCollectVql } from "../analysis/collectDirectiveScope.js";
import { cleanCollectWindow, formatUtcRange } from "../analysis/collectWindow.js";
import type { TimeScopeArtifactDef } from "../analysis/veloTimeScope.js";

export interface DirectiveWindow {
  kind: "full" | "partial";
  start?: string;
  end?: string;
  label: string; // "2026-11-02 08:00–18:00 UTC", "from 2026-11-02 08:00 UTC", "until …"
}

export type DirectiveLaunch =
  | { ok: true; resolved: ResolvedCollection; vql: string; window?: DirectiveWindow }
  | { ok: false; status: 400 | 409; body: Record<string, unknown> };

interface ArtifactCatalog {
  listClientArtifacts(type: "client"): Promise<TimeScopeArtifactDef[]>;
}

// Seconds are shown when present, so a confirmed cutoff is the exact one the server will apply.
const instant = (iso: string): string => {
  const sec = iso.slice(16, 19) === ":00" && /^(\.0*)?Z?$/.test(iso.slice(19)) ? "" : iso.slice(16, 19);
  return `${iso.slice(0, 10)} ${iso.slice(11, 16)}${sec} UTC`;
};

// A complete calendar date-time (no shorthand like "8", no 31 November), zone optional (= UTC).
const STRICT_DATE_TIME =
  /^(\d{4})-(\d{2})-(\d{2})[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?(?:Z|[+-]\d{2}:?\d{2})?$/i;
function isCalendarDateTime(v: string | undefined): boolean {
  const m = STRICT_DATE_TIME.exec((v ?? "").trim());
  if (!m) return false;
  const d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3]));
  return d.getUTCFullYear() === +m[1] && d.getUTCMonth() === +m[2] - 1 && d.getUTCDate() === +m[3];
}

const sameBounds = (a: unknown, b: { start?: string; end?: string }): boolean => {
  const r = a && typeof a === "object" ? (a as Record<string, unknown>) : null;
  return !!r && r.start === b.start && r.end === b.end;
};

function labelOf(effective: { start?: string; end?: string }): string {
  if (effective.start && effective.end) return formatUtcRange(effective.start, effective.end);
  return effective.start ? `from ${instant(effective.start)}` : `until ${instant(effective.end ?? "")}`;
}

const str = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);

// Resolve the directive to its artifact VQL (400 when nothing maps — the UI then offers a manual
// checklist), then fold in the window.
export async function planDirectiveLaunch(
  catalog: ArtifactCatalog,
  directive: { artifact: string; logSource: string },
  body: Record<string, unknown> | undefined,
): Promise<DirectiveLaunch> {
  const { artifact, logSource } = directive;
  const resolved = resolveCollectVql({ artifact: artifact || undefined, logSource: logSource || undefined });
  if (!resolved) {
    const error = `could not map "${artifact || logSource}" to a Velociraptor artifact — collect it manually`;
    return { ok: false, status: 400, body: { error } };
  }
  const raw = body?.timeScope;
  if (raw === undefined || raw === null) return { ok: true, resolved, vql: resolved.vql };
  const rec = typeof raw === "object" ? (raw as Record<string, unknown>) : {};
  const ok = isCalendarDateTime(str(rec.start)) && isCalendarDateTime(str(rec.end));
  const w = ok ? cleanCollectWindow(str(rec.start), str(rec.end)) : {};
  if (!w.windowStart || !w.windowEnd)
    return {
      ok: false,
      status: 400,
      body: { error: "the collection window needs a UTC start before its end" },
    };
  const window = { start: w.windowStart, end: w.windowEnd };
  const refuse = (error: string, extra: Record<string, unknown>): DirectiveLaunch => ({
    ok: false,
    status: 409,
    body: { error, artifact: resolved.artifact, ...extra },
  });

  let definitions: TimeScopeArtifactDef[];
  try {
    definitions = await catalog.listClientArtifacts("client");
  } catch (err) {
    return refuse(
      `could not read ${resolved.artifact}'s parameters from Velociraptor (${(err as Error).message}), so the window cannot be applied`,
      { fallback: "full" },
    );
  }
  const scoped = scopeCollectVql(resolved, window, definitions);
  if (scoped.kind === "none")
    return refuse(`${scoped.reason}, so the window cannot be applied`, { fallback: "full" });
  const label = labelOf(scoped.effective);
  if (scoped.kind === "partial" && !sameBounds(body?.acceptScope, scoped.effective))
    return refuse(`${resolved.artifact} takes only one time bound, so it can collect only ${label}`, {
      fallback: "partial",
      effective: scoped.effective,
      label,
    });
  return { ok: true, resolved, vql: scoped.vql, window: { kind: scoped.kind, ...scoped.effective, label } };
}
