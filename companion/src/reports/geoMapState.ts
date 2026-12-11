import type { InvestigationState } from "../analysis/stateTypes.js";
import type { ScopeWindow } from "../analysis/scope.js";
import { projectScope } from "../analysis/scopeProject.js";
import {
  applyFalsePositive,
  filterFalsePositiveEvents,
  type FalsePositiveMarker,
} from "../analysis/falsePositive.js";
import { buildGeoMap, geoMapEnvOptions, type GeoMapData } from "../analysis/geoMap.js";

// The geo map's own projection of the RAW case state (#133), moved out of reportWriter.ts (#3548).
// Scope filter + false-positive-EVENT + false-positive-FINDING filters applied, but false-positive
// IOCs are KEPT and rendered gray (so whitelisted infra still shows). This prevents a false-positive
// Critical/High finding from inflating a whitelisted IP's severity label on the map. `loaded` may be
// shared with other readers and is never modified.
export function geoMapFromState(
  loaded: InvestigationState,
  scope: ScopeWindow,
  markers: FalsePositiveMarker[],
): GeoMapData {
  const scoped = projectScope(loaded, scope);
  const falsePositiveValues = markers.filter((m) => m.kind === "ioc").map((m) => m.ref);
  // applyFalsePositive drops false-positive events (via the timeline we pass) + findings + IOCs.
  // We then RESTORE the scoped IOCs so whitelisted IPs still appear — rendered gray by
  // `falsePositiveValues` — instead of vanishing. (Their severity no longer reflects a
  // false-positive finding.)
  const filtered = applyFalsePositive(
    { ...scoped, forensicTimeline: filterFalsePositiveEvents(scoped.forensicTimeline, markers) },
    markers,
  );
  const state: InvestigationState = { ...filtered, iocs: scoped.iocs };
  return buildGeoMap(state, { ...geoMapEnvOptions(), falsePositiveValues });
}
