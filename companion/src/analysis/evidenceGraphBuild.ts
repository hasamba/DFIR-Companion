import { worstSeverity, type InvestigationState, type ForensicEvent, type Severity } from "./stateTypes.js";
import { filterTimeline, type TimeWindow } from "./assetGraph.js";
import { KILL_CHAIN_ORDER, tacticForTechniques, type IrisTactic } from "./mitreTactics.js";
import {
  canonicalAccounts,
  canonicalNetwork,
  canonicalProcess,
  upgradeForensicEvent,
} from "./canonicalEvent.js";
import { markLolbinChains } from "./lolbinChains.js";
import {
  eventAsset,
  eventHash,
  eventPath,
  hostNodeId,
  isPseudoAccount,
  shortHash,
} from "./evidenceFields.js";
import { directedLateralHops, directedLateralPairs } from "./lateralDirection.js";
import type { EvidenceEdge, EvidenceGraph, EvidenceNode, EvidenceNodeKind } from "./evidenceGraph.js";

// The evidence graph's builder, split into its ORDERED PASSES (#3667) so one build can run them back
// to back (buildEvidenceGraph) or a slice at a time (buildEvidenceGraphYielding). The output depends
// on pass order — a node's label/asset come from the pass that creates it, eventIds append in pass
// order, ran_on reads eventIds[0] — so the passes are never folded into one per-event step. Each pass
// is the loop body it always was; see evidenceGraph.ts for what each edge type means.

/** One pass: `items()` is read when the pass starts (it may depend on the passes before it). */
export interface EvidenceGraphPass {
  items(): readonly unknown[];
  step(item: unknown): void;
  /**
   * The items are groups of events (a hash's hosts, a node's eventIds), a few hundred of them costing
   * up to a few hundred ms each: a sliced build reads the clock after every one of them.
   */
  groups?: true;
}

export interface EvidenceGraphBuilder {
  passes: readonly EvidenceGraphPass[];
  /** Sorts and marks LOLBIN chains, once every pass has run. */
  finish(): EvidenceGraph;
}

function pass<T>(items: () => readonly T[], step: (item: T) => void): EvidenceGraphPass {
  return { items, step };
}

function groupPass<T>(items: () => readonly T[], step: (item: T) => void): EvidenceGraphPass {
  return { items, step, groups: true };
}

// Kill-chain order — used only to tie-break the dominant-tactic vote deterministically (the
// earliest stage represented wins a tie, so a node reads as the stage it leads with). Shared with
// burstDetect.ts and sessionSegmentation.ts through mitreTactics.ts.
const CHAIN_ORDER = KILL_CHAIN_ORDER;

// The dominant ATT&CK tactic across a node's backing events: each event resolves to a tactic via
// the canonical technique/keyword mapping (reused from the kill-chain view + IRIS export), the most
// frequent tactic wins, and ties break toward the earliest kill-chain stage. Undefined when no
// backing event maps to any tactic — so a node with no ATT&CK signal degrades cleanly (no overlay
// color). Pure; the eventIds → event lookup is passed in so the whole graph shares one map.
function dominantTactic(
  eventIds: readonly string[],
  eventById: Map<string, ForensicEvent>,
): IrisTactic | undefined {
  const counts = new Map<IrisTactic, number>();
  for (const id of eventIds) {
    const e = eventById.get(id);
    if (!e) continue;
    const tac = tacticForTechniques(e.mitreTechniques, e.description);
    if (tac) counts.set(tac, (counts.get(tac) ?? 0) + 1);
  }
  let best: IrisTactic | undefined;
  let bestCount = 0;
  for (const tac of CHAIN_ORDER) {
    // iterate in chain order so the earliest stage wins ties
    const c = counts.get(tac) ?? 0;
    if (c > bestCount) {
      best = tac;
      bestCount = c;
    }
  }
  return best;
}

const procNodeId = (asset: string, name: string) => `proc:${asset.toLowerCase()}:${name.toLowerCase()}`;
const accountNodeId = (name: string) => `account:${name.toLowerCase()}`;
const fileNodeId = (hash: string) => `file:${hash.toLowerCase()}`;
const netNodeId = (ip: string, port?: number) => `net:${ip.toLowerCase()}${port ? `:${port}` : ""}`;

function eventAction(event: ForensicEvent): string {
  return event.canonical?.event.action ?? event.action ?? "";
}

type EdgeInput = Omit<EvidenceEdge, "eventIds"> & { eventId: string };

// The node and edge maps every pass writes to. Each node and edge keeps a Set of its event ids beside
// its eventIds array (#3667): the duplicate check was `eventIds.includes`, linear in the list, so a
// host with thousands of events made the build quadratic. Same order, same entries, no repeats.
function createGraphMaps() {
  const nodeMap = new Map<string, EvidenceNode>();
  const nodeSeen = new Map<string, Set<string>>();
  const edgeMap = new Map<string, EvidenceEdge>();
  const edgeSeen = new Map<string, Set<string>>();
  function mergeNode(
    id: string,
    kind: EvidenceNodeKind,
    label: string,
    asset: string | undefined,
    eventIds: readonly string[],
    sev: Severity,
  ): EvidenceNode {
    let n = nodeMap.get(id);
    let seen = nodeSeen.get(id);
    if (!n || !seen) {
      n = { id, kind, label, asset, maxSeverity: "Info", eventIds: [] };
      seen = new Set();
      nodeMap.set(id, n);
      nodeSeen.set(id, seen);
    }
    n.maxSeverity = worstSeverity(n.maxSeverity, sev);
    for (const eid of eventIds) {
      if (seen.has(eid)) continue;
      seen.add(eid);
      n.eventIds.push(eid);
    }
    return n;
  }
  const ensureNode = (
    id: string,
    kind: EvidenceNodeKind,
    label: string,
    asset: string | undefined,
    e: ForensicEvent,
  ) => mergeNode(id, kind, label, asset, [e.id], e.severity);
  function addEdge(edge: EdgeInput): void {
    const existing = edgeMap.get(edge.id);
    const seen = edgeSeen.get(edge.id);
    if (existing && seen) {
      if (!seen.has(edge.eventId)) {
        seen.add(edge.eventId);
        existing.eventIds.push(edge.eventId);
      }
      return;
    }
    const { eventId, ...rest } = edge;
    edgeMap.set(edge.id, { ...rest, eventIds: [eventId] });
    edgeSeen.set(edge.id, new Set([eventId]));
  }
  return { nodeMap, edgeMap, mergeNode, ensureNode, addEdge };
}
type GraphMaps = ReturnType<typeof createGraphMaps>;

// ── spawned: parent→child from each event's own process pair ──────────────────────────
function spawnedStep({ ensureNode, addEdge }: GraphMaps) {
  return (e: ForensicEvent): void => {
    const process = canonicalProcess(e);
    if (!process?.parent?.name || !process.name) return;
    const parent = process.parent.name.trim(),
      child = process.name.trim();
    if (!parent || !child || parent.toLowerCase() === child.toLowerCase()) return; // skip self-spawn
    const asset = eventAsset(e);
    const pId = procNodeId(asset, parent),
      cId = procNodeId(asset, child);
    ensureNode(pId, "process", parent, asset || undefined, e);
    ensureNode(cId, "process", child, asset || undefined, e);
    addEdge({
      id: `spawned|${pId}|${cId}`,
      type: "spawned",
      source: pId,
      target: cId,
      confidence: "high",
      rule: "process-parent-child",
      basis: `${parent} → ${child}${asset ? ` on ${asset}` : ""}`,
      eventId: e.id,
    });
  };
}

// ── lateral_move (hash): same binary on ≥2 distinct hosts ─────────────────────────────
function sharedHashPasses({ ensureNode, addEdge }: GraphMaps, timeline: readonly ForensicEvent[]) {
  const byHash = new Map<string, Map<string, ForensicEvent>>(); // hash -> assetLower -> a backing event
  const accumulate = (e: ForensicEvent): void => {
    const h = eventHash(e);
    const asset = eventAsset(e);
    if (!h || !asset) return;
    const hosts = byHash.get(h) ?? new Map();
    if (!hosts.has(asset.toLowerCase())) hosts.set(asset.toLowerCase(), e);
    byHash.set(h, hosts);
  };
  const emit = ([h, hosts]: [string, Map<string, ForensicEvent>]): void => {
    if (hosts.size < 2) return;
    const entries = [...hosts.entries()].sort((a, b) => a[0].localeCompare(b[0])); // [assetLower, event]
    for (let i = 1; i < entries.length; i++) {
      const [, ea] = entries[i - 1],
        [, eb] = entries[i]; // chain consecutive hosts → k-1 edges
      const aAsset = eventAsset(ea),
        bAsset = eventAsset(eb);
      const aNode = ensureNode(hostNodeId(aAsset), "host", aAsset, undefined, ea);
      const bNode = ensureNode(hostNodeId(bAsset), "host", bAsset, undefined, eb);
      addEdge({
        id: `lateral|hash:${h}|${aNode.id}|${bNode.id}`,
        type: "lateral_move",
        source: aNode.id,
        target: bNode.id,
        confidence: "high",
        rule: "shared-hash",
        basis: `same binary ${shortHash(h)} on ${aAsset} + ${bAsset}`,
        eventId: eb.id,
        undirected: true,
      });
    }
  };
  return [pass(() => timeline, accumulate), groupPass(() => [...byHash], emit)];
}

// ── lateral_move (account): same account active on ≥2 distinct hosts (account → host star) ──
function sharedAccountPasses({ ensureNode, addEdge }: GraphMaps, timeline: readonly ForensicEvent[]) {
  const byAccount = new Map<string, Map<string, ForensicEvent>>(); // account -> assetLower -> event
  const accumulate = (e: ForensicEvent): void => {
    const asset = eventAsset(e);
    if (!asset) return;
    for (const acct of canonicalAccounts(e)) {
      if (isPseudoAccount(acct)) continue; // skip DWM/UMFD/MSI… virtual principals — not users
      const hosts = byAccount.get(acct) ?? new Map();
      if (!hosts.has(asset.toLowerCase())) hosts.set(asset.toLowerCase(), e);
      byAccount.set(acct, hosts);
    }
  };
  const emit = ([acct, hosts]: [string, Map<string, ForensicEvent>]): void => {
    if (hosts.size < 2) return;
    const acctId = accountNodeId(acct);
    for (const [, e] of [...hosts.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
      const asset = eventAsset(e);
      ensureNode(acctId, "account", acct, undefined, e);
      const hNode = ensureNode(hostNodeId(asset), "host", asset, undefined, e);
      addEdge({
        id: `lateral|acct:${acct}|${hNode.id}`,
        type: "lateral_move",
        source: acctId,
        target: hNode.id,
        confidence: "medium",
        rule: "shared-account",
        basis: `${acct} active on ${asset}`,
        eventId: e.id,
        undirected: true,
      });
    }
  };
  return [pass(() => timeline, accumulate), groupPass(() => [...byAccount], emit)];
}

// ── lateral_move (directed): who connected to whom, one edge per ordered host pair (#3085) ──
// The hop derivation itself (lateralDirection.ts) runs in one go when this pass starts.
function directedHopPass(
  { mergeNode, addEdge }: GraphMaps,
  timeline: readonly ForensicEvent[],
  fullTimeline: readonly ForensicEvent[],
) {
  type Hop = ReturnType<typeof directedLateralPairs>[number];
  return pass(
    () => directedLateralPairs(directedLateralHops(timeline, fullTimeline)),
    (hop: Hop): void => {
      mergeNode(hop.from, "host", hop.fromHost, undefined, hop.eventIds, hop.severity);
      mergeNode(hop.to, "host", hop.toHost, undefined, hop.eventIds, hop.severity);
      for (const eventId of hop.eventIds) {
        const { from, to, rule, confidence, basis } = hop;
        addEdge({
          id: `lateral|dir:${from}|${to}`,
          type: "lateral_move",
          source: from,
          target: to,
          rule,
          confidence,
          basis,
          eventId,
        });
      }
    },
  );
}

// ── file_lineage: wrote→executed (same hash, action="write" + action="execute") ─────────
// The file node sits in the middle: write-context→file and file→execute-context. This keeps
// the artifact visible in the graph and lets multiple writers/executors all connect through it.
function fileLineagePasses(
  { mergeNode, ensureNode, addEdge }: GraphMaps,
  timeline: readonly ForensicEvent[],
) {
  const writesByHash = new Map<string, ForensicEvent[]>();
  const execsByHash = new Map<string, ForensicEvent[]>();
  const accumulate = (e: ForensicEvent): void => {
    const action = eventAction(e);
    if (!action) return;
    const h = eventHash(e);
    if (!h) return;
    const byHash = action === "write" ? writesByHash : action === "execute" ? execsByHash : undefined;
    if (!byHash) return;
    const arr = byHash.get(h) ?? [];
    arr.push(e);
    byHash.set(h, arr);
  };
  const emit = ([h, writes]: [string, ForensicEvent[]]): void => {
    const execs = execsByHash.get(h);
    if (!execs?.length) return;
    const samplePath = writes.map(eventPath).find(Boolean) ?? execs.map(eventPath).find(Boolean);
    const fileName = samplePath?.split(/[/\\]/).pop() ?? shortHash(h);
    const fId = fileNodeId(h);
    // mergeNode is only called when an edge is about to be created so the file node never
    // ends up in the graph without at least one edge referencing it.
    for (const we of writes) {
      const wAsset = eventAsset(we);
      if (!wAsset) continue;
      mergeNode(fId, "file", fileName, undefined, [we.id], we.severity);
      const wHId = hostNodeId(wAsset);
      ensureNode(wHId, "host", wAsset, undefined, we);
      addEdge({
        id: `file_lineage|wrote|${wHId}|${fId}`,
        type: "file_lineage",
        source: wHId,
        target: fId,
        confidence: "high",
        rule: "wrote-file",
        basis: `${wAsset} wrote ${fileName} (${shortHash(h)})`,
        eventId: we.id,
      });
    }
    for (const xe of execs) {
      const xAsset = eventAsset(xe);
      if (!xAsset) continue;
      mergeNode(fId, "file", fileName, undefined, [xe.id], xe.severity);
      let xNodeId: string;
      const processName = canonicalProcess(xe)?.name?.trim();
      if (processName) {
        xNodeId = procNodeId(xAsset, processName);
        ensureNode(xNodeId, "process", processName, xAsset, xe);
      } else {
        xNodeId = hostNodeId(xAsset);
        ensureNode(xNodeId, "host", xAsset, undefined, xe);
      }
      addEdge({
        id: `file_lineage|exec|${fId}|${xNodeId}`,
        type: "file_lineage",
        source: fId,
        target: xNodeId,
        confidence: "high",
        rule: "executed-file",
        basis: `${fileName} (${shortHash(h)}) executed on ${xAsset}`,
        eventId: xe.id,
      });
    }
  };
  return [pass(() => timeline, accumulate), groupPass(() => [...writesByHash], emit)];
}

// ── network_flow: srcIp → dstIp:port ──────────────────────────────────────────────────
// Requires dstIp. Source is srcIp (network node) when present, otherwise the event's asset
// (host node — the host that made the connection). Skips if source cannot be determined.
function networkFlowStep({ nodeMap, mergeNode, ensureNode, addEdge }: GraphMaps) {
  return (e: ForensicEvent): void => {
    const network = canonicalNetwork(e);
    const dst = (network?.destination?.address ?? "").trim();
    if (!dst) return;
    const srcIp = (network?.source?.address ?? "").trim();
    const srcAsset = eventAsset(e);
    const src = srcIp || srcAsset;
    if (!src || src === dst) return;
    // Source: use a network node for an explicit srcIp, host node for the event's asset.
    const srcId = srcIp ? netNodeId(srcIp) : hostNodeId(srcAsset);
    if (srcIp) {
      mergeNode(srcId, "network", srcIp, undefined, [e.id], e.severity);
      nodeMap.get(srcId)!.ip = srcIp;
    } else {
      ensureNode(srcId, "host", srcAsset, undefined, e);
    }
    const port = network?.destination?.port;
    const dstId = netNodeId(dst, port);
    const dstLabel = dst + (port ? `:${port}` : "");
    mergeNode(dstId, "network", dstLabel, undefined, [e.id], e.severity);
    nodeMap.get(dstId)!.ip = dst;
    addEdge({
      id: `network_flow|${srcId}|${dstId}`,
      type: "network_flow",
      source: srcId,
      target: dstId,
      confidence: "high",
      rule: "network-connection",
      basis: `${src} → ${dstLabel}`,
      eventId: e.id,
    });
  };
}

// ── ran_on: anchor each process tree to its host (host → root process) ────────────────
// Run AFTER spawned (need the child set) + lateral (host nodes may already exist; mergeNode
// dedups). Only tree ROOTS (process nodes that are nobody's spawned child) anchor, so the host
// gets one edge per tree, not one per process. This is what connects the two halves: a tree on
// HOST-A and a tree on HOST-B both hang off their host nodes, which lateral_move already links.
function ranOnPass({ nodeMap, edgeMap, mergeNode, addEdge }: GraphMaps) {
  const spawnedChildIds = new Set<string>();
  const items = (): EvidenceNode[] => {
    for (const e of edgeMap.values()) if (e.type === "spawned") spawnedChildIds.add(e.target);
    return [...nodeMap.values()]; // snapshot: mergeNode may add host nodes
  };
  return groupPass(items, (n: EvidenceNode): void => {
    if (n.kind !== "process" || spawnedChildIds.has(n.id)) return;
    const host = (n.asset ?? "").trim();
    if (!host) return; // can't anchor a process with no host
    const hId = hostNodeId(host);
    mergeNode(hId, "host", host, undefined, n.eventIds, n.maxSeverity);
    addEdge({
      id: `ran_on|${hId}|${n.id}`,
      type: "ran_on",
      source: hId,
      target: n.id,
      confidence: "high",
      rule: "process-on-host",
      basis: `${n.label} ran on ${host}`,
      eventId: n.eventIds[0],
    });
  });
}

// ── kill-chain phase: tag each node with the dominant tactic of its backing events (#93) ──
// Derived last, once every node's eventIds are final. Enables the dashboard's optional
// color-by-kill-chain overlay without a second pass over the timeline per node.
function killChainPass({ nodeMap }: GraphMaps, timeline: readonly ForensicEvent[]) {
  let eventById = new Map<string, ForensicEvent>();
  const items = (): EvidenceNode[] => {
    eventById = new Map<string, ForensicEvent>(timeline.map((e) => [e.id, e]));
    return [...nodeMap.values()];
  };
  return groupPass(items, (n: EvidenceNode): void => {
    const tac = dominantTactic(n.eventIds, eventById);
    if (tac) n.tactic = tac;
  });
}

export function createEvidenceGraphBuilder(
  state: InvestigationState,
  window?: TimeWindow,
): EvidenceGraphBuilder {
  // Scope the timeline to the requested window (#83) once, up front; every derivation pass below
  // reads `timeline` instead of state.forensicTimeline, so edges/nodes only form from in-window events.
  const fullTimeline = state.forensicTimeline.map(upgradeForensicEvent);
  const timeline = filterTimeline(fullTimeline, window);
  // Nodes are materialized lazily so only those that participate in ≥1 edge are emitted.
  const maps = createGraphMaps();
  const passes = [
    pass(() => timeline, spawnedStep(maps)),
    ...sharedHashPasses(maps, timeline),
    ...sharedAccountPasses(maps, timeline),
    directedHopPass(maps, timeline, fullTimeline),
    ...fileLineagePasses(maps, timeline),
    pass(() => timeline, networkFlowStep(maps)),
    ranOnPass(maps),
    killChainPass(maps, timeline),
  ];
  const finish = (): EvidenceGraph => {
    const nodes = [...maps.nodeMap.values()].sort(
      (a, b) => a.kind.localeCompare(b.kind) || a.id.localeCompare(b.id),
    );
    const edges = [...maps.edgeMap.values()].sort((a, b) => a.id.localeCompare(b.id));
    return markLolbinChains(nodes, edges);
  };
  return { passes, finish };
}
