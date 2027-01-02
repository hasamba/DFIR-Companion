import { preserveUnlessRead } from "../storage/preserveUnlessRead.js";
import { randomUUID } from "node:crypto";
import { join } from "node:path";
import type { HostAliasIndex } from "./hostAlias.js";
import { z } from "zod";
import { lenientMap, lenientRows } from "../storage/lenientRows.js";
import type { CaseStore } from "../storage/caseStore.js";
import { readStateJson } from "../storage/stateFileCorrupt.js";
import { StateLock } from "./stateLock.js";
import { ASSET_TYPES, isAssetType } from "./assetGraph.js";
import type { AssetType, AssetGraph, GraphAsset, GraphIoc, AssetGraphEdge } from "./assetGraph.js";
import { SEVERITY_RANK, worstSeverity } from "./stateTypes.js";
import { replaceStateFile, isPlainObject } from "../storage/lenientRows.js";

// Manual analyst edits to the asset ↔ IoC graph: renames, additions, suppressions, and link
// overrides. Kept in `state/asset-overrides.json` — NOT in InvestigationState, so synthesis
// never wipes them (same pattern as comments.json / tags.json). Applied after buildAssetGraph
// so the deterministic derivation is always the baseline.

const manualAssetSchema = z.object({
  id: z.string(),
  name: z.string(),
  type: z.enum(ASSET_TYPES),
});
export type ManualAsset = z.infer<typeof manualAssetSchema>;

// Every list and map is read entry by entry: one bad entry (a hand edit, a sync conflict) must not
// empty every rename, merge and added asset, which the next write would then save.
const textRows = lenientRows(z.string());
const linkRows = lenientRows(z.object({ asset: z.string(), ioc: z.string() }));

export const assetOverridesSchema = z
  .object({
    renames: lenientMap(z.string()),
    added: lenientRows(manualAssetSchema),
    removed: textRows, // suppressed auto-derived asset ids
    addedLinks: linkRows,
    removedLinks: linkRows,
    // Entity merging (#82): duplicate asset id -> canonical asset id it was folded into
    // (e.g. "HOST01" merged into "host01.corp"). Applied after renames/suppressions, before the
    // edge set is built, so the duplicate's IOC/finding/event links land on the canonical node.
    merges: lenientMap(z.string()),
  })
  .catch({ renames: {}, added: [], removed: [], addedLinks: [], removedLinks: [], merges: {} });

export type AssetOverrides = z.infer<typeof assetOverridesSchema>;

export function emptyOverrides(): AssetOverrides {
  return { renames: {}, added: [], removed: [], addedLinks: [], removedLinks: [], merges: {} };
}

// Resolve a merge chain (A->B->C) to its final canonical id. Breaks on a cycle (returns the
// original id unresolved) so a bad edit can never infinite-loop the graph build.
function resolveCanonical(id: string, merges: Record<string, string>): string {
  let cur = id;
  const seen = new Set<string>([cur]);
  while (merges[cur] !== undefined) {
    cur = merges[cur];
    if (seen.has(cur)) return id; // cycle — bail out to the original id
    seen.add(cur);
  }
  return cur;
}

function uniqStrings(values: string[]): string[] {
  return [...new Set(values)];
}

// Apply manual overrides to an auto-derived asset graph. Pure — mutates neither argument.
export function applyAssetOverrides(graph: AssetGraph, overrides: AssetOverrides): AssetGraph {
  // 1. Build asset map: start from auto-derived, apply suppressions and renames.
  const assetMap = new Map<string, GraphAsset>();
  for (const a of graph.assets) {
    if (overrides.removed.includes(a.id)) continue;
    const name = overrides.renames[a.id] ?? a.name;
    assetMap.set(a.id, { ...a, name, iocIds: [] });
  }

  // 2. Add manual assets (skip if id already in map from auto-derivation). A manual asset can
  // itself be renamed (overrides.renames keyed by the manual: id), same as an auto-derived one.
  for (const ma of overrides.added) {
    if (!assetMap.has(ma.id)) {
      const name = overrides.renames[ma.id] ?? ma.name;
      assetMap.set(ma.id, {
        id: ma.id,
        name,
        type: ma.type,
        compromised: false,
        iocIds: [],
        findingIds: [],
        eventCount: 0,
        maxSeverity: "Info",
      });
    }
  }

  // 2b. Entity merging (#82): fold each duplicate node onto its resolved canonical node — union
  // findingIds/eventCount/maxSeverity, then drop the duplicate. A merge target that doesn't exist
  // (already suppressed, or a stale id) is skipped, leaving the duplicate as its own node.
  for (const [dupId] of Object.entries(overrides.merges)) {
    const dup = assetMap.get(dupId);
    if (!dup) continue;
    const canonicalId = resolveCanonical(dupId, overrides.merges);
    if (canonicalId === dupId) continue;
    const canonical = assetMap.get(canonicalId);
    if (!canonical) continue;
    canonical.findingIds = uniqStrings([...canonical.findingIds, ...dup.findingIds]);
    canonical.eventCount += dup.eventCount;
    canonical.maxSeverity = worstSeverity(canonical.maxSeverity, dup.maxSeverity);
    assetMap.delete(dupId);
  }
  const redirect = (assetId: string): string => {
    const canonical = resolveCanonical(assetId, overrides.merges);
    return assetMap.has(canonical) ? canonical : assetId;
  };

  // 3. Build final edge set: suppress removedLinks, append addedLinks, redirecting merged
  // duplicates' edges onto their canonical asset.
  const iocById = new Map<string, GraphIoc>(graph.iocs.map((i) => [i.id, i]));
  const removedSet = new Set(overrides.removedLinks.map((r) => `${r.asset}|${r.ioc}`));
  const edgeSet = new Set<string>();
  const edges: AssetGraphEdge[] = [];
  // #1461: an edge from a mentioned IoC is a reference, whoever drew it — the rebuilt edge keeps
  // the flag, and an analyst link to such an IoC gets it too.
  const referenced = (iocId: string): Pick<AssetGraphEdge, "referenced"> =>
    iocById.get(iocId)?.mentioned ? { referenced: true } : {};

  for (const e of graph.edges) {
    const asset = redirect(e.asset);
    const key = `${e.asset}|${e.ioc}`;
    if (!removedSet.has(key) && assetMap.has(asset) && !edgeSet.has(`${asset}|${e.ioc}`)) {
      edgeSet.add(`${asset}|${e.ioc}`);
      edges.push({ asset, ioc: e.ioc, ...referenced(e.ioc) });
    }
  }
  for (const link of overrides.addedLinks) {
    const asset = redirect(link.asset);
    const key = `${asset}|${link.ioc}`;
    if (!edgeSet.has(key) && assetMap.has(asset) && iocById.has(link.ioc)) {
      edgeSet.add(key);
      edges.push({ asset, ioc: link.ioc, ...referenced(link.ioc) });
    }
  }

  // 4. Re-derive iocIds on assets and assetIds on iocs from the final edge set.
  const iocAssets = new Map<string, string[]>();
  for (const e of edges) {
    const a = assetMap.get(e.asset);
    if (a && !a.iocIds.includes(e.ioc)) a.iocIds.push(e.ioc);
    const arr = iocAssets.get(e.ioc) ?? [];
    arr.push(e.asset);
    iocAssets.set(e.ioc, arr);
  }

  // 5. Rebuild the connected-IoC list (only IoCs that still have ≥1 asset after overrides).
  const iocs: GraphIoc[] = [];
  for (const [iocId, assetIds] of iocAssets) {
    const base = iocById.get(iocId);
    if (base) iocs.push({ ...base, assetIds });
  }

  // 6. Recompute the compromised flag (manual assets start clean; renamed/re-linked ones keep theirs).
  const assets = [...assetMap.values()].map((a) => ({
    ...a,
    compromised: a.findingIds.length > 0 || a.maxSeverity === "Critical" || a.maxSeverity === "High",
  }));

  assets.sort(
    (a, b) =>
      Number(b.compromised) - Number(a.compromised) ||
      SEVERITY_RANK[a.maxSeverity] - SEVERITY_RANK[b.maxSeverity] ||
      a.name.localeCompare(b.name),
  );
  iocs.sort((a, b) => a.value.localeCompare(b.value));

  return { assets, iocs, edges };
}

/** The alias index as loaded for a case: it carries the asset edits, for the host lists. */
export type EditedAliasIndex = HostAliasIndex & { assetEdits?: AssetOverrides };

export function assetEditsOf(index: HostAliasIndex | undefined): AssetOverrides | undefined {
  const edited: EditedAliasIndex | undefined = index;
  return edited?.assetEdits;
}

/** A host ranking as the analyst's asset edits name it: removed assets out, renames applied. */
export function applyEditsToRanking<
  T extends { ranks: readonly { name: string; type: string }[]; topHosts: readonly string[] },
>(result: T, index: HostAliasIndex | undefined): T {
  const edits = assetEditsOf(index);
  if (!edits) return result;
  const named = (type: string, name: string): string[] => {
    const id = `${type}:${name.toLowerCase()}`;
    return edits.removed.includes(id) ? [] : [edits.renames[id] ?? name];
  };
  return {
    ...result,
    ranks: result.ranks.flatMap((r) => named(r.type, r.name).map((name) => ({ ...r, name }))),
    topHosts: result.topHosts.flatMap((host) => named("host", host)),
  };
}

// Serializes a case's load->modify->save section on asset-overrides.json (follow-up to #682). Every
// method here rewrites the WHOLE override document — renames, manual assets, suppressions, link
// edits and merges all live in one object — so two analysts tidying two different corners of the
// asset graph at the same time discard each other's work wholesale, not just the field they touched.
// MODULE-level: the app builds this store twice (runtimeStores.ts and aiProviders.ts).
const assetOverridesLock = new StateLock();

// #3479: a per-case count of completed writes, so the Host Scope view memo can tell a merge-then-undo
// (same content, two writes) apart from no write at all. In-process, like the memo it serves; MODULE-
// level for the same reason as the lock above.
const assetOverridesWrites = new Map<string, number>();

export class AssetOverridesStore {
  constructor(private readonly cases: CaseStore) {}

  private path(caseId: string): string {
    return join(this.cases.stateDir(caseId), "asset-overrides.json");
  }

  async load(caseId: string): Promise<AssetOverrides> {
    const raw = await readStateJson(this.path(caseId), {
      caseId,
      file: "asset-overrides.json",
      consequence: "Restore it from a backup; until then this case's asset edits cannot be read.",
    });
    return raw === undefined ? emptyOverrides() : assetOverridesSchema.parse(raw);
  }

  // Every mutation runs through here, so no method can forget the lock.
  private mutate<T>(caseId: string, fn: () => Promise<T>): Promise<T> {
    return assetOverridesLock.runExclusive(caseId, fn);
  }

  private async save(caseId: string, overrides: AssetOverrides): Promise<void> {
    assetOverridesWrites.set(caseId, this.writeCount(caseId) + 1);
    try {
      await preserveUnlessRead(this.path(caseId), await this.load(caseId));
      await replaceStateFile(this.path(caseId), JSON.stringify(overrides, null, 2), isPlainObject);
    } finally {
      assetOverridesWrites.set(caseId, this.writeCount(caseId) + 1);
    }
  }

  /** How many writes this process has started or finished on the case's overrides (#3479). */
  writeCount(caseId: string): number {
    return assetOverridesWrites.get(caseId) ?? 0;
  }

  // Set (or clear) a display-name override for an asset. An empty name clears the rename.
  rename(caseId: string, assetId: string, name: string): Promise<AssetOverrides> {
    return this.mutate(caseId, async () => {
      const ov = await this.load(caseId);
      const trimmed = name.trim();
      const renames = { ...ov.renames };
      if (trimmed) renames[assetId] = trimmed;
      else delete renames[assetId];
      const next = { ...ov, renames };
      await this.save(caseId, next);
      return next;
    });
  }

  // Add a manually created asset. Returns the created asset + updated overrides.
  // Assigns a stable UUID-based id prefixed "manual:" to distinguish from auto-derived ones.
  async addAsset(
    caseId: string,
    input: { name: string; type: AssetType },
  ): Promise<{ overrides: AssetOverrides; asset: ManualAsset }> {
    const name = input.name.trim();
    if (!name) throw new Error("name is required");
    // An unknown type would fail manualAssetSchema on the next load(), and the document-level
    // .catch would then replace every analyst edit in the case with empty overrides (#3795).
    if (!isAssetType(input.type)) throw new Error(`type must be one of ${ASSET_TYPES.join(", ")}`);
    return this.mutate(caseId, async () => {
      const ov = await this.load(caseId);
      const asset: ManualAsset = { id: `manual:${randomUUID()}`, name, type: input.type };
      const next = { ...ov, added: [...ov.added, asset] };
      await this.save(caseId, next);
      return { overrides: next, asset };
    });
  }

  // Remove an asset: deletes from `added` if manual (also pruning any now-orphaned rename entry
  // for it — a deleted manual asset's id can never come back, so the rename would sit dead in
  // storage forever otherwise); pushes to `removed` if auto-derived (its rename is kept — an
  // auto-derived id can reappear on a later synthesis, and the analyst's rename should still apply).
  removeAsset(caseId: string, assetId: string): Promise<AssetOverrides> {
    return this.mutate(caseId, async () => {
      const ov = await this.load(caseId);
      if (assetId.startsWith("manual:")) {
        const renames = { ...ov.renames };
        delete renames[assetId];
        const next = { ...ov, added: ov.added.filter((a) => a.id !== assetId), renames };
        await this.save(caseId, next);
        return next;
      }
      const next = { ...ov, removed: [...new Set([...ov.removed, assetId])] };
      await this.save(caseId, next);
      return next;
    });
  }

  // Restore a suppressed auto-derived asset (remove it from the `removed` list).
  restoreAsset(caseId: string, assetId: string): Promise<AssetOverrides> {
    return this.mutate(caseId, async () => {
      const ov = await this.load(caseId);
      const next = { ...ov, removed: ov.removed.filter((id) => id !== assetId) };
      await this.save(caseId, next);
      return next;
    });
  }

  // Add a manual link between an asset and an IoC. Idempotent; also un-suppresses the pair.
  addLink(caseId: string, asset: string, ioc: string): Promise<AssetOverrides> {
    return this.mutate(caseId, async () => {
      const ov = await this.load(caseId);
      const alreadyAdded = ov.addedLinks.some((l) => l.asset === asset && l.ioc === ioc);
      const addedLinks = alreadyAdded ? ov.addedLinks : [...ov.addedLinks, { asset, ioc }];
      const removedLinks = ov.removedLinks.filter((l) => !(l.asset === asset && l.ioc === ioc));
      const next = { ...ov, addedLinks, removedLinks };
      await this.save(caseId, next);
      return next;
    });
  }

  // Suppress (or delete) a link. If it was a manual addition, removes from addedLinks;
  // otherwise adds to removedLinks so the auto-derived edge is hidden. Idempotent.
  removeLink(caseId: string, asset: string, ioc: string): Promise<AssetOverrides> {
    return this.mutate(caseId, async () => {
      const ov = await this.load(caseId);
      const wasManual = ov.addedLinks.some((l) => l.asset === asset && l.ioc === ioc);
      const addedLinks = ov.addedLinks.filter((l) => !(l.asset === asset && l.ioc === ioc));
      const alreadyRemoved = ov.removedLinks.some((l) => l.asset === asset && l.ioc === ioc);
      const removedLinks =
        wasManual || alreadyRemoved ? ov.removedLinks : [...ov.removedLinks, { asset, ioc }];
      const next = { ...ov, addedLinks, removedLinks };
      await this.save(caseId, next);
      return next;
    });
  }

  // Restore a suppressed auto-derived link (remove it from removedLinks).
  restoreLink(caseId: string, asset: string, ioc: string): Promise<AssetOverrides> {
    return this.mutate(caseId, async () => {
      const ov = await this.load(caseId);
      const next = {
        ...ov,
        removedLinks: ov.removedLinks.filter((l) => !(l.asset === asset && l.ioc === ioc)),
      };
      await this.save(caseId, next);
      return next;
    });
  }

  // Merge a duplicate asset onto a canonical one (#82): folds its IOC/finding/event links onto
  // `intoId` on the next graph build (applyAssetOverrides). Rejects merging an asset into itself
  // or creating a cycle (A merged into B, then B merged into A) — both would leave the graph
  // undefined, so the store refuses rather than silently corrupting it.
  async mergeAsset(caseId: string, fromId: string, intoId: string): Promise<AssetOverrides> {
    if (fromId === intoId) throw new Error("cannot merge an asset into itself");
    return this.mutate(caseId, async () => {
      const ov = await this.load(caseId);
      if (resolveCanonical(intoId, ov.merges) === fromId) throw new Error("merge would create a cycle");
      const next = { ...ov, merges: { ...ov.merges, [fromId]: intoId } };
      await this.save(caseId, next);
      return next;
    });
  }

  // Un-merge: remove a duplicate id from the merge map so it reappears as its own node.
  unmergeAsset(caseId: string, fromId: string): Promise<AssetOverrides> {
    return this.mutate(caseId, async () => {
      const ov = await this.load(caseId);
      const merges = { ...ov.merges };
      delete merges[fromId];
      const next = { ...ov, merges };
      await this.save(caseId, next);
      return next;
    });
  }
}
