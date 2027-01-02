import { readFile, readdir, mkdir, unlink } from "node:fs/promises";
import { StateLock } from "./stateLock.js";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { atomicWrite } from "../storage/atomicWrite.js";
import { storeFilePath } from "../storage/safeStoreId.js";
import { containedWhereOrThrow } from "./vqlInput.js";
import { BUILT_IN_BUNDLES } from "./builtInBundles.js";
import { inferBundleOs, isBundleOs, type BundleOs } from "./bundleOs.js";
import type { BundleUpstreamId } from "./bundleUpstream.js";
import { sanitizeCollectorSettings, type BundleCollectorSettings } from "./bundleCollectorSettings.js";
import { normalizeCpuLimitPercent } from "./huntCpuLimit.js";

// The shipped bundles live in builtInBundles.ts; re-exported here, their long-standing import path.
export { BUILT_IN_BUNDLES } from "./builtInBundles.js";

// A "triage bundle" (a.k.a. blueprint / triage pack) is a named, reusable selection of Velociraptor
// CLIENT artifacts. The analyst picks one, runs it as a hunt, and the collected results auto-import +
// synthesize. Bundles are GLOBAL (shared across cases, like case templates), not per-case: built-ins
// ship with the app and custom ones are saved as JSON in a global bundles dir. Mirrors TemplateStore.

export interface ArtifactBundle {
  id: string;
  name: string; // e.g. "Fast Triage"
  description: string;
  builtIn: boolean;
  artifacts: string[]; // Velociraptor CLIENT artifact names
  defaultWaitMinutes?: number; // optional per-bundle default collect delay
  timeoutSeconds?: number; // optional per-collection timeout override (Velociraptor default 600s) — some artifacts run longer
  expirySeconds?: number; // optional per-bundle hunt expiry (relative, seconds); unset → the one-hour default
  // Hunt CPU limit, percent (1..100) — the GUI's "CPU Limit Percent" on Create Hunt. Unset → no limit.
  // Distinct from collector.cpuLimit, which only applies to an offline collector build.
  cpuLimitPercent?: number;
  // Per-artifact parameter overrides passed to the hunt's `spec`, so a heavy artifact emits less at the
  // source (e.g. {"Windows.Hayabusa.Rules": {"RuleLevel": "Critical, High, and Medium"}} narrows Hayabusa).
  // Only the params you set are sent; everything else uses the artifact's own defaults.
  params?: Record<string, Record<string, string>>;
  // Per-artifact VQL WHERE filter applied to that artifact's hunt_results BEFORE the row cap, so noisy
  // rows are dropped at the source (e.g. {"DetectRaptor.Generic.Detection.YaraFile": "NOT OSPath =~ 'pagefile'"}).
  // Analyst-authored VQL boolean expression (no "WHERE" keyword).
  filters?: Record<string, string>;
  // Analyst corrections for the run-time TIME SCOPE: which parameter NAME of each artifact takes the
  // lower and upper bound, when auto-detection from the server got it wrong (e.g.
  // {"Windows.EventLogs.Evtx": {"start": "EarliestTime", "end": "LatestTime"}}). Unlike `params` above,
  // this holds only NAMES, never values — the window itself is chosen per run, never stored here.
  timeScopeParamNames?: Record<string, { start?: string; end?: string }>;
  customized?: boolean; // a built-in that has a saved override on disk (so the UI can offer "reset to default"); derived, not persisted
  // When true, this bundle's collected results go to the SUPER-TIMELINE ONLY (never the forensic
  // timeline) — for raw host-triage artifacts (MFT/USN/Prefetch) that would otherwise flood the
  // forensic timeline + IOC list. The analyst promotes individual events up when they matter.
  superTimelineOnly?: boolean;
  // The one OS this bundle is for (#3336). A built-in's is fixed; a custom bundle saved before bundles
  // had an OS gets one GUESSED from its artifact names on load (osConfirmed false) until the analyst
  // saves it in the editor. Undefined = "OS not set" (mixed or no OS-specific artifacts).
  os?: BundleOs;
  osConfirmed?: boolean;
  // How an offline collector built from this bundle writes its output (never a password).
  collector?: BundleCollectorSettings;
  // A built-in whose artifacts come from a repository (bundleUpstream.ts). Taken from the shipped
  // definition on every read, so neither an override nor a custom bundle can set it.
  upstream?: BundleUpstreamId;
}

// Built-in ids added after analysts could already save custom bundles under any id (#3336). A custom
// bundle saved earlier under one of these ids is NOT turned into an override: it stays the analyst's
// own bundle and the new built-in is not offered.
const LATER_BUILT_IN_IDS = new Set(["best-practice-linux", "best-practice-macos", "lth-linux"]);

// The OS fields as the dashboard and the run path see them: a built-in's own OS (an override cannot
// change it), a custom bundle's saved OS, or a guess from its artifact names.
function withOs(saved: ArtifactBundle, builtin: ArtifactBundle | undefined): ArtifactBundle {
  const { upstream: _never, ...b } = saved; // only a shipped built-in has an upstream (bundleUpstream.ts)
  if (builtin) {
    return {
      ...b,
      os: builtin.os,
      osConfirmed: true,
      ...(builtin.upstream ? { upstream: builtin.upstream } : {}),
    };
  }
  if (isBundleOs(b.os)) return { ...b, osConfirmed: b.osConfirmed === true };
  const guess = inferBundleOs(Array.isArray(b.artifacts) ? b.artifacts : []);
  const { os: _drop, osConfirmed: _drop2, ...rest } = b;
  return guess ? { ...rest, os: guess, osConfirmed: false } : rest;
}

// Per-artifact VQL WHERE filters: keep string values, strip newlines/trailing ';', cap length, and
// refuse one that is not a single contained boolean expression — the Velociraptor client inlines it
// as `WHERE (${filter})`, so a filter able to close that parenthesis or carry a `;` would smuggle a
// second statement into the read (#843). Refused at save time so the analyst sees which filter,
// rather than at hunt-read time where the whole bundle would fail.
// Null-prototype accumulator: the keys are untrusted artifact names, and on a plain `{}` an
// `out["__proto__"] = …` assignment goes through the inherited Object.prototype setter instead of
// creating an own property — silently dropping the entry. Same reason in the two loops below.
/** A value of another kind is no text: never its "[object Object]". */
const textOf = (value: unknown): string => (typeof value === "string" ? value.trim() : "");

function sanitizeBundleFilters(raw: unknown): Record<string, string> | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const out: Record<string, string> = Object.create(null);
  for (const [artifact, where] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof where !== "string") continue;
    const w = containedWhereOrThrow(where, `invalid WHERE filter for ${artifact}`);
    if (w) out[artifact] = w;
  }
  return Object.keys(out).length ? out : undefined;
}

// Keep only object-of-string-ish params; drop nested objects/null. Returns undefined when empty.
function sanitizeBundleParams(raw: unknown): Record<string, Record<string, string>> | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const out: Record<string, Record<string, string>> = Object.create(null);
  for (const [artifact, params] of Object.entries(raw as Record<string, unknown>)) {
    if (!params || typeof params !== "object") continue;
    const inner: Record<string, string> = Object.create(null);
    for (const [k, v] of Object.entries(params as Record<string, unknown>)) {
      if (v == null || typeof v === "object") continue;
      inner[String(k)] = String(v);
    }
    if (Object.keys(inner).length) out[artifact] = inner;
  }
  return Object.keys(out).length ? out : undefined;
}

// Per-artifact time-scope parameter NAMES (not values — see the doc comment on the field). Keeps only
// string start/end names; an entry with neither is dropped. Returns undefined when empty, so a bundle
// without corrections stays clean on disk. Null-prototype accumulator for the same reason as above
// (`entry` needs none — its keys are the fixed literals start/end, not untrusted input).
function sanitizeTimeScopeParamNames(
  raw: unknown,
): Record<string, { start?: string; end?: string }> | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const out: Record<string, { start?: string; end?: string }> = Object.create(null);
  for (const [artifact, pair] of Object.entries(raw as Record<string, unknown>)) {
    if (!pair || typeof pair !== "object") continue;
    const p = pair as { start?: unknown; end?: unknown };
    const entry: { start?: string; end?: string } = {};
    if (typeof p.start === "string" && p.start.trim()) entry.start = p.start.trim().slice(0, 100);
    if (typeof p.end === "string" && p.end.trim()) entry.end = p.end.trim().slice(0, 100);
    if (entry.start || entry.end) out[artifact] = entry;
  }
  return Object.keys(out).length ? out : undefined;
}

export class ArtifactBundleStore {
  constructor(private readonly root: string) {}

  // Validates the id and guarantees containment beneath root (#213).
  private path(id: string): string {
    return storeFilePath(this.root, id);
  }

  private readonly lock = new StateLock();

  // True when an id belongs to a shipped built-in (vs. a purely custom bundle). Built-ins are
  // editable: an edit saves an override file under the same id; deleting it resets to the default.
  isBuiltIn(id: string): boolean {
    return BUILT_IN_BUNDLES.some((b) => b.id === id);
  }

  // The built-in an id names, unless a custom bundle saved before that built-in existed holds the id.
  private builtInFor(id: string, saved: ArtifactBundle | null | undefined): ArtifactBundle | undefined {
    if (LATER_BUILT_IN_IDS.has(id) && saved && saved.builtIn !== true) return undefined;
    return BUILT_IN_BUNDLES.find((b) => b.id === id);
  }

  // Read one saved bundle file (an override for a built-in, or a custom bundle), or null.
  private async readSaved(id: string): Promise<ArtifactBundle | null> {
    try {
      return JSON.parse(await readFile(this.path(id), "utf8")) as ArtifactBundle;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw err;
    }
  }

  // All saved bundle files keyed by id (overrides + custom). Malformed files are skipped.
  private async loadSavedMap(): Promise<Map<string, ArtifactBundle>> {
    const map = new Map<string, ArtifactBundle>();
    let entries: string[];
    try {
      entries = await readdir(this.root);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return map;
      throw err;
    }
    for (const entry of entries) {
      if (!entry.endsWith(".json")) continue;
      try {
        const raw = JSON.parse(await readFile(join(this.root, entry), "utf8")) as ArtifactBundle;
        if (raw && typeof raw.id === "string" && raw.id) map.set(raw.id, raw);
      } catch {
        // skip malformed files
      }
    }
    return map;
  }

  // Built-ins first (a saved override replaces the shipped default, flagged `customized`), then
  // purely custom bundles.
  async list(): Promise<ArtifactBundle[]> {
    const saved = await this.loadSavedMap();
    const out: ArtifactBundle[] = [];
    const shown = new Set<string>();
    for (const b of BUILT_IN_BUNDLES) {
      const override = saved.get(b.id);
      if (!this.builtInFor(b.id, override)) continue; // a custom bundle holds this id; listed below
      shown.add(b.id);
      out.push(
        withOs(
          override ? { ...override, id: b.id, builtIn: true, customized: true } : { ...b, customized: false },
          b,
        ),
      );
    }
    for (const [id, b] of saved) {
      if (shown.has(id)) continue; // already merged above as an override
      out.push(withOs({ ...b, builtIn: false, customized: false }, undefined));
    }
    return out;
  }

  async get(id: string): Promise<ArtifactBundle | null> {
    const saved = await this.readSaved(id);
    const builtin = this.builtInFor(id, saved);
    if (builtin) {
      return withOs(
        saved ? { ...saved, id, builtIn: true, customized: true } : { ...builtin, customized: false },
        builtin,
      );
    }
    return saved ? withOs({ ...saved, builtIn: false, customized: false }, undefined) : null;
  }

  // Save a bundle. A built-in id writes an OVERRIDE (the built-in becomes editable in place);
  // any other id creates/updates a custom bundle. `customized`/`builtIn` are derived from the id,
  // not trusted from input.
  async save(
    input: Omit<ArtifactBundle, "id" | "builtIn" | "customized"> & { id?: string },
  ): Promise<ArtifactBundle> {
    return this.lock.runExclusive(this.root, () => this.saveUnlocked(input));
  }

  /**
   * Replace a bundle's time-scope corrections and keep every other field as stored. Read and written
   * under the save lock, so an edit saved at the same moment is not overwritten. Null: no such bundle.
   */
  async setTimeScopeParamNames(
    id: string,
    timeScopeParamNames: ArtifactBundle["timeScopeParamNames"],
  ): Promise<ArtifactBundle | null> {
    return this.lock.runExclusive(this.root, async () => {
      const bundle = await this.get(id);
      return bundle ? this.saveUnlocked({ ...bundle, timeScopeParamNames }) : null;
    });
  }

  private async saveUnlocked(
    input: Omit<ArtifactBundle, "id" | "builtIn" | "customized"> & { id?: string },
  ): Promise<ArtifactBundle> {
    const id = input.id && String(input.id).trim() ? String(input.id).trim() : randomUUID();
    const builtinDef = this.isBuiltIn(id) ? this.builtInFor(id, await this.readSaved(id)) : undefined;
    const builtIn = !!builtinDef;
    // A built-in's OS is fixed. A custom bundle keeps the OS it is given; it is CONFIRMED only when the
    // caller says so (the bundle editor's save) — a read-modify-write that spreads a guessed OS back in
    // (the time-scope corrections route) must not turn the guess into the analyst's choice.
    const os = builtinDef ? builtinDef.os : isBundleOs(input.os) ? input.os : undefined;
    const bundle: ArtifactBundle = {
      id,
      name: textOf(input.name),
      description: textOf(input.description),
      builtIn,
      artifacts: Array.isArray(input.artifacts) ? input.artifacts.map(textOf).filter(Boolean) : [],
      defaultWaitMinutes: typeof input.defaultWaitMinutes === "number" ? input.defaultWaitMinutes : undefined,
      // Per-collection timeout (seconds), clamped to the same 60s..24h band the run-time override uses
      // (POST /cases/:id/velociraptor/run-bundle) so a saved default and a run override can't disagree.
      // 0/negative/NaN drop the field rather than persisting a value that would disable or corrupt the timeout.
      timeoutSeconds:
        Number.isFinite(input.timeoutSeconds) && (input.timeoutSeconds as number) > 0
          ? Math.min(86_400, Math.max(60, Math.floor(input.timeoutSeconds as number)))
          : undefined,
      // Relative hunt expiry (seconds); the API layer clamps/defaults, so here we just persist a positive int.
      expirySeconds:
        typeof input.expirySeconds === "number" && input.expirySeconds > 0
          ? Math.floor(input.expirySeconds)
          : undefined,
      cpuLimitPercent: normalizeCpuLimitPercent(input.cpuLimitPercent),
      params: sanitizeBundleParams(input.params),
      filters: sanitizeBundleFilters(input.filters),
      timeScopeParamNames: sanitizeTimeScopeParamNames(input.timeScopeParamNames),
      // Carry the super-timeline routing flag through an edit/override; only `true` persists (a missing
      // field stays undefined, not `false` noise) — mirrors the other optionals above.
      superTimelineOnly: input.superTimelineOnly === true ? true : undefined,
      os,
      osConfirmed: !builtIn && os && input.osConfirmed === true ? true : undefined,
      collector: sanitizeCollectorSettings(input.collector),
    };
    await mkdir(this.root, { recursive: true });
    await atomicWrite(this.path(id), JSON.stringify(bundle, null, 2));
    return withOs({ ...bundle, customized: builtIn }, builtinDef);
  }

  // Remove the saved file: a custom bundle is deleted; a built-in's override is reset to the shipped
  // default. Returns true when a file was removed, false when there was nothing on disk (ENOENT).
  async delete(id: string): Promise<boolean> {
    try {
      await unlink(this.path(id));
      return true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return false;
      throw err;
    }
  }
}
