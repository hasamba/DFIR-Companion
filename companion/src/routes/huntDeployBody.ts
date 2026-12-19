// The body of POST /cases/:id/velociraptor/deploy-hunt, parsed once (#157, #14, #803). Extracted from
// routes/velociraptor.ts, which sits at its file-size cap. Pure: no I/O, no request object.

import { unsafeVqlCharProblem } from "../analysis/vqlStatements.js";
import type { HuntCoverage, HuntOutcomeSource } from "../analysis/huntOutcomes.js";
import { vqlSizeProblem } from "../analysis/vqlInput.js";
import { bodyTextList } from "./bodyTextList.js";

export interface DeployHuntBody {
  vql: string;
  title: string;
  description: string;
  source: HuntOutcomeSource;
  mitreTechniques: string[];
  mode: "hunt" | "collection";
  hostname: string;
  relatedHypothesisId?: string;
  coverage?: HuntCoverage;
}

// "bundle" and "watson" are server-set, never client-supplied (deploy-hunt refuses "watson": veloDeploy.ts).
const ALLOWED_SOURCES: readonly HuntOutcomeSource[] = ["fleet", "playbook", "technique"];

const str = (v: unknown): string => (typeof v === "string" ? v.trim() : "");

// A comma list or an array of text becomes trimmed non-empty strings. A non-text entry is never
// String()-coerced into a technique ("1", "null", "[object Object]", #3907): deployHuntListProblem
// refuses it with a 400 before the parse, and the parse itself keeps no junk.
const techniqueList = (v: unknown): string[] => {
  const parsed = bodyTextList(v, "mitreTechniques", { comma: true });
  return "list" in parsed ? parsed.list : [];
};

/** The 400 a non-text mitreTechniques earns (#3907), or null. Checked on the raw body. */
export function deployHuntListProblem(raw: unknown): string | null {
  const parsed = bodyTextList((raw as Record<string, unknown> | null)?.mitreTechniques, "mitreTechniques", {
    comma: true,
  });
  return "problem" in parsed ? parsed.problem : null;
}

export function parseDeployHuntBody(raw: unknown): DeployHuntBody {
  const body = (raw ?? {}) as Record<string, unknown>;
  const vql = str(body.vql);
  const title = str(body.title);
  const description = str(body.description) ? String(body.description) : title;
  const rawSource = String(body.source ?? "");
  const source = ALLOWED_SOURCES.includes(rawSource as HuntOutcomeSource)
    ? (rawSource as HuntOutcomeSource)
    : "fleet";
  // #803: a hunt whose VQL reads live state (a compiled Sigma rule over pslist()/netstat()/glob())
  // says so with coverage "snapshot". Its empty result is not negative evidence, so it is never
  // linked to a hypothesis — an empty snapshot must not count toward exhausting one.
  const coverage: HuntCoverage | undefined = body.coverage === "snapshot" ? "snapshot" : undefined;
  // ACH hunt→hypothesis link (investigation-guidance #14): when the analyst deploys a hunt to TEST a
  // specific hypothesis, carry its id so an empty result counts as a MISS against that exact
  // hypothesis (→ eventual `exhausted`), not just a technique-overlap match.
  const relatedHypothesisId =
    !coverage && str(body.relatedHypothesisId) ? str(body.relatedHypothesisId) : undefined;
  return {
    vql,
    title,
    description,
    source,
    mitreTechniques: techniqueList(body.mitreTechniques),
    mode: body.mode === "collection" ? "collection" : "hunt",
    hostname: str(body.hostname),
    ...(relatedHypothesisId ? { relatedHypothesisId } : {}),
    ...(coverage ? { coverage } : {}),
  };
}

/**
 * The 400 this body earns, or null when it is usable.
 *
 * Lives here rather than in the route because routes/velociraptor.ts is at its file-size cap, and
 * because the size check belongs with the parse: deploy-hunt was the one VQL-carrying route that
 * never got `vqlSizeProblem` (#871), so an oversized program was packaged into a generated
 * artifact — embedded into the outer program, so duplicated several times over — and only failed
 * at the spawn, as an E2BIG the analyst could do nothing with.
 */
export function deployHuntBodyProblem(
  body: Pick<DeployHuntBody, "vql" | "title" | "mode" | "hostname">,
): string | null {
  if (!body.vql) return "vql is required";
  if (!body.title) return "title is required";
  if (body.mode === "collection" && !body.hostname) return "hostname is required for a collection";
  // The launch wraps the generated artifact in a raw ''' literal on the server; a ''' in the VQL
  // would end it and run the rest as server-side VQL (final review G2).
  if (body.vql.includes("'''")) return "the VQL may not contain ''' (a triple-quoted string)";
  return unsafeVqlCharProblem(body.vql) ?? vqlSizeProblem(body.vql);
}
