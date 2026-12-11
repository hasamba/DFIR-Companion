// "Copy as VQL": a bundle's hunt or offline collector as a program the analyst pastes into a
// Velociraptor notebook, for a companion that cannot reach the server. Pure.
//
// THE PROGRAM DOES ITS OWN PRE-FLIGHT. A connected Run drops artifacts the server does not have
// before it launches (bundlePreflight.ts). A pasted program has no companion behind it, and both
// failures are silent (lab, 0.77.3): hunt() returns null for an unknown artifact, and ALSO for a
// spec= that names an artifact outside the hunt. So the program asks the server which artifacts it
// has, launches only those, keeps only their parameters, and prints the names it left out.
import { CREATE_COLLECTOR_ARTIFACT } from "./collectorSpec.js";
import type { BundleHuntParts } from "./huntProgram.js";

const LEFT_OUT_HUNT = "Not on this Velociraptor server, left out of the hunt";
const LEFT_OUT_COLLECTOR = "Not on this Velociraptor server, left out of the collector";
const NONE_KNOWN = "None of the bundle artifacts is on this Velociraptor server: nothing was started";

/** The checks every pasted program starts with: which of `wantedExpr` the server has. */
function preflightLines(wantedExpr: string, leftOut: string): string[] {
  return [
    `LET wanted <= ${wantedExpr}`,
    "LET known <= SELECT name FROM artifact_definitions(names=wanted)",
    "LET missing <= SELECT _value AS Name FROM foreach(row=wanted) WHERE NOT _value IN known.name",
    `SELECT '${leftOut}' AS Problem, missing.Name AS Artifacts FROM scope() WHERE missing`,
    `SELECT '${NONE_KNOWN}' AS Problem FROM scope() WHERE NOT known`,
  ];
}

/** Keep only the entries of a dict variable whose key is an artifact the server has. */
const keepKnown = (dictExpr: string) =>
  `to_dict(item={ SELECT _key, _value FROM items(item=${dictExpr}) WHERE _key IN known.name })`;

/** The hunt Run would start, as a notebook program. */
export function manualHuntProgram(parts: BundleHuntParts): string {
  const [description, ...rest] = parts.clauses;
  const clauses = [
    description,
    "artifacts=known.name",
    ...rest,
    ...(parts.specDict ? ["spec=kept_spec"] : []),
  ];
  return [
    "// DFIR Companion: start this bundle's hunt. Paste into a Velociraptor notebook cell (VQL) and run it.",
    // A tuple with a trailing comma: a `[...]` literal in a LET silently yields nothing (lab, 0.77.3).
    ...preflightLines(`(${parts.names.map((n) => `'${n}', `).join("")})`, LEFT_OUT_HUNT),
    ...(parts.specDict
      ? [`LET full_spec <= ${parts.specDict}`, `LET kept_spec <= ${keepKnown("full_spec")}`]
      : []),
    `LET launched <= SELECT hunt(${clauses.join(", ")}) AS Hunt FROM scope() WHERE known`,
    "SELECT Hunt.HuntId AS HuntId, if(condition=Hunt, " +
      "then='Hunt started: when it is done, open it under Hunts and download its results', " +
      "else='Velociraptor did not start the hunt: read this cell log for the reason') AS Result FROM launched",
  ].join("\n");
}

/**
 * The offline collector Create collector would build, as a notebook program. `env` is exactly what
 * buildCollectorEnv makes; it travels as one base64 JSON literal, so only [A-Za-z0-9+/=] reach the
 * VQL text. The server's own CreateCollector then builds the collector as a server collection.
 */
export function manualCollectorProgram(env: Readonly<Record<string, string>>): string {
  const b64 = Buffer.from(JSON.stringify(env), "utf8").toString("base64");
  return [
    "// DFIR Companion: build this bundle's offline collector. Paste into a Velociraptor notebook cell (VQL) and run it.",
    `LET spec <= parse_json(data=base64decode(string='${b64}'))`,
    ...preflightLines("parse_json_array(data=spec.artifacts)", LEFT_OUT_COLLECTOR),
    `LET kept <= ${keepKnown("parse_json(data=spec.parameters)")}`,
    "LET env <= spec + dict(artifacts=serialize(item=known.name, format='json'), parameters=serialize(item=kept, format='json'))",
    `LET launched <= SELECT collect_client(client_id='server', artifacts='${CREATE_COLLECTOR_ARTIFACT}', env=env) AS Flow FROM scope() WHERE known`,
    "SELECT Flow.request.flow_id AS FlowId, if(condition=Flow, " +
      `then='Collector build started: open Server Artifacts, select this flow (${CREATE_COLLECTOR_ARTIFACT}) and download the collector from Uploaded Files', ` +
      "else='Velociraptor did not start the build: read this cell log for the reason') AS Result FROM launched",
  ].join("\n");
}
