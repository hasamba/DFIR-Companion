/**
 * Which kept case copy each case-open panel read builds on (#3625), for the heavy-read budget's WARM
 * charge (composition/heavyReadMemoryBudget.ts).
 *
 * THE COPIES. "open" is the case-open panels' shared whole-case state (routes/caseOpenState.ts);
 * "full" is ReportWriter's full report projection kept over it (reports/filteredStateCache.ts); "slim"
 * is ReportWriter's slim report state (reports/reportLiteCache.ts), its own load. While a copy is kept
 * at the case's current revision, a read listed here only builds its answer on top of it.
 *
 * WHO IS LISTED. Only a route whose handler reads that copy plus small side files, whose answer is
 * not one entry per event, and whose read on a held copy was measured (on a synthetic 210,000-event
 * case: host-ranking 106 MB, every other one under 75 MB). Left out on purpose, so they keep the flat
 * per-event charge: cockpit and host-scope (they also read the super-timeline), ioc-risk (its scoring
 * may load the NSRL hash list cold), swimlane, sessions, evidence-graph, ioc-sources and geo-map (each
 * builds a per-event answer or projection of its own), tls-graph, known-unknowns, second-look,
 * playbook, state, every export and report. A route added here must be measured first.
 */
export type KeptCaseCopy = "open" | "full" | "slim";

export const HEAVY_READ_WARM_ROUTES: ReadonlyMap<string, KeptCaseCopy> = new Map<string, KeptCaseCopy>([
  ["/customer-exposure", "open"],
  ["/collect-requests", "open"],
  ["/campaign-scope", "open"],
  ["/kerberoast-chain", "open"],
  ["/playbook-match", "open"],
  ["/served-exposure", "open"],
  ["/sensitive-access", "open"],
  ["/hypotheses", "open"],
  ["/main-source", "open"],
  ["/host-ranking", "full"],
  ["/anomalies", "full"],
  ["/asset-graph", "full"],
  ["/lateral-paths", "full"],
  ["/phases", "full"],
  ["/beacon-candidates", "full"],
  ["/d3fend-countermeasures", "full"],
  ["/attack-mitigations", "full"],
  ["/adversary-hints", "full"],
  ["/timeline-gaps", "slim"],
]);
