import type { InvestigationState, Severity } from "./stateTypes.js";
import { filterTimeline, type TimeWindow } from "./assetGraph.js";
import type { IrisTactic } from "./mitreTactics.js";
import { upgradeForensicEvent } from "./canonicalEvent.js";
import { timeOf, type Confidence } from "./evidenceFields.js";
import { directedLateralHops, type LateralHop } from "./lateralDirection.js";
import { createEvidenceGraphBuilder } from "./evidenceGraphBuild.js";

export type { Confidence } from "./evidenceFields.js";
export type { LateralHop } from "./lateralDirection.js";

// Derives the EVIDENCE CHAIN GRAPH — the *causal* view of an incident, complementing the
// chronological forensic timeline and the (associative) asset↔IoC graph. Where the asset
// graph answers "which IoCs touched which host", this answers "how it happened": which
// process spawned which, and which artifact/account moved between hosts. Pure + deterministic,
// derived on read from fields the importers already populate — NO AI call, NO persisted store.
//
// Five edge types, all grounded in existing structured fields:
//   • spawned       — parent→child from an event's own processName/parentName pair (same asset).
//                     Process nodes are keyed by (asset, name) so excel→powershell + powershell→cmd
//                     chain into one tree through the shared powershell node — no PID guessing.
//   • lateral_move  — DIRECTED host→host hops from what the target recorded about an inbound
//                     connection (remote-service install / network logon naming its source,
//                     lateralDirection.ts, #3085). Plus two UNDIRECTED links (`undirected: true`): the
//                     same binary HASH on ≥2 hosts (high) or the same ACCOUNT on ≥2 hosts (medium) —
//                     hosts that share something, never a proven move.
//   • ran_on        — host → the ROOT of each process tree. The host is the BRIDGE: with each tree
//                     hung off its host node, the lateral_move host↔host edges stitch per-host trees
//                     into ONE cross-host attack graph (binary runs on A → moves to B → spawns there)
//                     instead of disconnected islands. Certain from the process's own asset → high.
//   • file_lineage  — wrote→executed: a file written (action="write") then executed (action="execute")
//                     with the same hash. A `file` node sits in the middle, with write-context→file
//                     and file→execute-context edges so the artifact itself is visible in the graph.
//   • network_flow  — src→dst: a connection from srcIp (or host asset) to dstIp:port. `network`
//                     nodes represent IP endpoints; port is folded into the destination node label.
//
// Every edge carries `confidence` + the `rule` that produced it + `basis` (human one-liner) +
// the backing `eventIds`, so a causal claim is auditable: a wrong causal edge misleads in a way
// a wrong association edge does not.

export type EvidenceEdgeType = "spawned" | "lateral_move" | "ran_on" | "file_lineage" | "network_flow";
export type EvidenceNodeKind = "process" | "host" | "account" | "file" | "network";

export interface EvidenceNode {
  id: string; // "proc:<asset>:<name>" | "host:<name>" | "account:<name>" | "file:<hash>" | "net:<ip>[:<port>]"
  kind: EvidenceNodeKind;
  label: string; // display name
  asset?: string; // owning host, for process nodes
  ip?: string; // IP address, for network nodes
  maxSeverity: Severity; // worst severity among the events backing this node
  tactic?: IrisTactic; // dominant ATT&CK tactic across backing events — the kill-chain phase
  // this node sits in. Undefined when no backing event maps to a tactic
  // (powers the dashboard's optional color-by-kill-chain overlay, #93).
  eventIds: string[]; // forensic events that produced this node (provenance)
  // LOLBIN-chains view (#2113): "hit" = a LOLBIN under an unusual launcher or graded Medium+;
  // "context" = a hit's ancestors and direct children. Absent on every other node.
  lolbin?: "hit" | "context";
}

export interface EvidenceEdge {
  id: string;
  type: EvidenceEdgeType;
  source: string; // node id
  target: string; // node id
  confidence: Confidence;
  rule: string; // derivation rule, e.g. "process-parent-child" | "shared-hash" | "shared-account" | "process-on-host"
  basis: string; // human one-liner, e.g. "excel.exe → powershell.exe on ALCLIENT07"
  eventIds: string[]; // backing events (provenance)
  launcher?: true; // spawned edge from an unusual launcher (Office, browser, ...) into a LOLBIN (#2113)
  undirected?: true; // shared-hash / shared-account link: hosts share something, no direction (#3085)
}

export interface EvidenceGraph {
  nodes: EvidenceNode[];
  edges: EvidenceEdge[];
}

export function buildEvidenceGraph(state: InvestigationState, window?: TimeWindow): EvidenceGraph {
  // The passes live in evidenceGraphBuild.ts (#3667), shared with buildEvidenceGraphYielding.
  const builder = createEvidenceGraphBuilder(state, window);
  for (const pass of builder.passes) for (const item of pass.items()) pass.step(item);
  return builder.finish();
}

// ── Lateral-movement PATH inference (#92, #3085) ──────────────────────────────────────────
// Hops are DIRECTED: each says which host connected to which, read from what the target recorded
// (lateralDirection.ts). Shared-hash / shared-account links have no direction and are never hops —
// chaining them in time order drew fan-out (SRC→A, SRC→B) as A→B — so they are reported apart, as
// hosts that share something (sharedHostLinks.ts). buildLateralPaths stitches the directed hops into
// ordered entry → pivot → ... → target chains by real timestamp. Pure, derived on read, no AI.
//
// COMPLETENESS GUARANTEE (a forensics correctness requirement, not just enumeration): every
// derived hop appears in at least one returned path, so a host the attacker actually reached is
// NEVER dropped. The primary narratives are built greedily from entry points (longest-tail at each
// fork) for readability, then a PATH COVER seeds an additional chain from every hop still uncovered
// — including the onward branch(es) a fork's longest-tail walk discarded. This is bounded (total
// paths ≤ number of hops, no combinatorial blow-up) and identical full chains are de-duplicated.

export interface LateralPath {
  id: string;
  hostIds: string[]; // ordered host node ids: entry host → pivot(s) → target
  hops: LateralHop[]; // per-hop evidence; length = hostIds.length - 1
  confidence: Confidence; // weakest-link confidence across the chain's hops
  startTime: string;
  endTime: string;
}

const CONF_RANK: Record<Confidence, number> = { high: 0, medium: 1, low: 2 };
const weakerConf = (a: Confidence, b: Confidence): Confidence => (CONF_RANK[b] > CONF_RANK[a] ? b : a);

export function buildLateralPaths(state: InvestigationState, window?: TimeWindow): LateralPath[] {
  const fullTimeline = state.forensicTimeline.map(upgradeForensicEvent);
  const hops: LateralHop[] = directedLateralHops(filterTimeline(fullTimeline, window), fullTimeline).map(
    ({ fromHost: _f, toHost: _t, severity: _s, ...hop }) => hop,
  );
  if (hops.length === 0) return [];

  // ── stitch hops into ordered chains ───────────────────────────────────────────────────
  // A chain is a sequence of hops where each hop's target feeds the next hop's source AND time
  // only moves forward (the next hop's arrival ≥ this hop's). At each step the longest available
  // continuation is taken — a fork picks ONE branch for the PRIMARY narrative. The onward branch a
  // fork discards is NOT lost: the path-cover pass below re-seeds it as its own path so its
  // destination host still appears in the output.
  //
  // COST: real cases run many parallel hops between the same hosts (one per shared account/hash),
  // so the hop graph is dense — a 12-host case produced ~1.2k hops. Picking the longest
  // continuation by RECURSIVELY COMPARING EVERY BRANCH is a full simple-path enumeration:
  // exponential, and it pegged a core indefinitely, blocking the event loop and hanging the whole
  // server on that case. Instead, the longest tail reachable from each hop is computed ONCE
  // (memoized, O(hops + edges)) and the chain is then walked greedily using those precomputed
  // lengths — polynomial, with the same "take the longest continuation" intent.
  const hopTime = (h: LateralHop) => timeOf(h.toTimestamp);
  const outByHost = new Map<string, LateralHop[]>();
  for (const hop of hops) {
    const arr = outByHost.get(hop.from) ?? [];
    arr.push(hop);
    outByHost.set(hop.from, arr);
  }
  for (const arr of outByHost.values()) arr.sort((a, b) => hopTime(a) - hopTime(b));

  // Longest tail reachable from each hop, ignoring the per-chain visited set (that constraint is
  // applied during the walk below). Hops sharing a timestamp can point at each other, so an
  // in-progress hop re-entered mid-computation is treated as a dead end rather than recursed into.
  // That makes this a lower bound on such cycles — it ranks candidate branches, it is not itself
  // the emitted chain, so an underestimate can only cost branch preference, never correctness.
  const tailLen = new Map<LateralHop, number>();
  const inProgress = new Set<LateralHop>();
  function bestTailLen(hop: LateralHop): number {
    const memo = tailLen.get(hop);
    if (memo !== undefined) return memo;
    if (inProgress.has(hop)) return 0;
    inProgress.add(hop);
    let best = 0;
    for (const next of outByHost.get(hop.to) ?? []) {
      if (hopTime(next) < hopTime(hop)) continue;
      const len = bestTailLen(next);
      if (len > best) best = len;
    }
    inProgress.delete(hop);
    tailLen.set(hop, 1 + best);
    return 1 + best;
  }

  // Greedy walk: at each step take the time-forward, not-yet-visited continuation with the longest
  // precomputed tail. Successors are pre-sorted by arrival, and the comparison is strict, so ties
  // keep the earliest hop — the same branch the old exhaustive version preferred.
  function extend(hop: LateralHop, visited: Set<string>): LateralHop[] {
    const chain = [hop];
    let current = hop;
    for (;;) {
      let best: LateralHop | undefined;
      let bestLen = -1;
      for (const next of outByHost.get(current.to) ?? []) {
        if (hopTime(next) < hopTime(current)) continue; // must not move backward in time
        if (visited.has(next.to)) continue; // cycle guard — no host twice in one chain
        const len = bestTailLen(next);
        if (len > bestLen) {
          best = next;
          bestLen = len;
        }
      }
      if (!best) return chain;
      chain.push(best);
      visited.add(best.to);
      current = best;
    }
  }

  // A hop is a chain ROOT when no other hop lands on its `from` host at/before this hop's own
  // start — i.e. this host wasn't already reached as a mid-chain pivot, so the chain genuinely
  // begins here rather than being a tail that a root's walk will already cover.
  const arrivalsByHost = new Map<string, number[]>();
  for (const hop of hops) {
    const arr = arrivalsByHost.get(hop.to) ?? [];
    arr.push(hopTime(hop));
    arrivalsByHost.set(hop.to, arr);
  }
  function isRoot(hop: LateralHop): boolean {
    const t = timeOf(hop.fromTimestamp);
    return !(arrivalsByHost.get(hop.from) ?? []).some((arrival) => arrival <= t);
  }

  const paths: LateralPath[] = [];
  const coveredHops = new Set<LateralHop>(); // hop identity — same objects flow through extend()
  const seenChains = new Set<string>(); // de-dup identical full chains (never emitted twice)
  let idx = 0;
  // A chain's identity is its ordered (from→to, rule, backing events) sequence — two chains that
  // trace the same hosts via different evidence are legitimately distinct and both kept.
  const chainKey = (chain: readonly LateralHop[]): string =>
    chain.map((h) => `${h.from}>${h.to}|${h.rule}|${h.eventIds.join(",")}`).join("::");
  function emit(chain: LateralHop[]): void {
    const key = chainKey(chain);
    if (seenChains.has(key)) return;
    seenChains.add(key);
    for (const h of chain) coveredHops.add(h);
    let confidence: Confidence = "high";
    for (const h of chain) confidence = weakerConf(confidence, h.confidence);
    paths.push({
      id: `lateral-path:${idx++}`,
      hostIds: [chain[0].from, ...chain.map((h) => h.to)],
      hops: chain,
      confidence,
      startTime: chain[0].fromTimestamp,
      endTime: chain[chain.length - 1].toTimestamp,
    });
  }

  // 1) Primary narratives: greedy longest-tail chains from each entry point (unchanged).
  for (const hop of hops) {
    if (!isRoot(hop)) continue;
    emit(extend(hop, new Set([hop.from, hop.to])));
  }

  // 2) Path cover: any hop not yet covered — e.g. the onward branch a fork's longest-tail walk
  // discarded, or a hop whose root was suppressed — seeds an ADDITIONAL chain, extended forward
  // with the SAME greedy logic. Each seed marks itself covered, so a single pass covers every hop;
  // total paths stay ≤ number of hops (no exponential blow-up). This is what guarantees no reached
  // host ever disappears from the output.
  for (const hop of hops) {
    if (coveredHops.has(hop)) continue;
    emit(extend(hop, new Set([hop.from, hop.to])));
  }

  // Longest chains first (the most complete reconstructed pivot sequence), then earliest-starting.
  paths.sort((a, b) => b.hops.length - a.hops.length || timeOf(a.startTime) - timeOf(b.startTime));
  return paths;
}

// One connected component of the evidence graph (rabbit-hole detection #13). `nodeIds`/`eventIds` are
// the nodes and their backing forensic events; `critHighCount` is how many of its nodes carry a
// Critical/High max-severity — the signal used to pick the MAIN component (the corroborated attack mass).
export interface GraphComponent {
  nodeIds: Set<string>;
  eventIds: Set<string>;
  nodeCount: number;
  critHighCount: number;
}

// Undirected connected components over the evidence graph's edges. A node with no edge is its own
// singleton component. Pure + deterministic. Union-find, so it's near-linear even on large graphs.
export function connectedComponents(graph: EvidenceGraph): GraphComponent[] {
  const parent = new Map<string, string>();
  const find = (x: string): string => {
    let r = x;
    while (parent.get(r) !== r) r = parent.get(r)!;
    // path-compress
    let c = x;
    while (parent.get(c) !== r) {
      const n = parent.get(c)!;
      parent.set(c, r);
      c = n;
    }
    return r;
  };
  const nodeById = new Map(graph.nodes.map((n) => [n.id, n] as const));
  for (const n of graph.nodes) parent.set(n.id, n.id);
  const union = (a: string, b: string): void => {
    if (!parent.has(a) || !parent.has(b)) return; // ignore an edge to a node that wasn't emitted
    const ra = find(a),
      rb = find(b);
    if (ra !== rb) parent.set(ra, rb);
  };
  for (const e of graph.edges) union(e.source, e.target);

  const byRoot = new Map<string, GraphComponent>();
  for (const n of graph.nodes) {
    const root = find(n.id);
    let comp = byRoot.get(root);
    if (!comp) {
      comp = { nodeIds: new Set(), eventIds: new Set(), nodeCount: 0, critHighCount: 0 };
      byRoot.set(root, comp);
    }
    comp.nodeIds.add(n.id);
    comp.nodeCount += 1;
    const sev = nodeById.get(n.id)!.maxSeverity;
    if (sev === "Critical" || sev === "High") comp.critHighCount += 1;
    for (const eid of n.eventIds) comp.eventIds.add(eid);
  }
  return [...byRoot.values()];
}

// The MAIN component (rabbit-hole detection #13): the connected component that holds the corroborated
// Critical/High attack mass — the most Crit/High nodes, tie-broken by most backing events then most
// nodes. This is the "known attack path"; a finding with zero linkage to it is a rabbit-hole candidate.
// Returns null when the graph has no edges/nodes (nothing to anchor relevance against).
export function mainComponent(graph: EvidenceGraph): GraphComponent | null {
  const comps = connectedComponents(graph);
  if (!comps.length) return null;
  return comps
    .slice()
    .sort(
      (a, b) =>
        b.critHighCount - a.critHighCount || b.eventIds.size - a.eventIds.size || b.nodeCount - a.nodeCount,
    )[0];
}

// The host labels in a component, for the "to link it, look for:" discriminator on a disconnected
// finding — the entities that, if they appeared in the finding's evidence, would tie it to the attack.
export function componentHostLabels(graph: EvidenceGraph, comp: GraphComponent, max = 4): string[] {
  const labels = graph.nodes.filter((n) => n.kind === "host" && comp.nodeIds.has(n.id)).map((n) => n.label);
  return [...new Set(labels)].sort().slice(0, max);
}
