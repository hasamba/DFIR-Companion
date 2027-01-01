// Orchestrates IOC enrichment across providers: maps each IOC to an enrichable kind,
// queries the providers that support it (throttled to respect rate limits), and attaches
// the normalized results to the IOC. Pure-ish and testable — sleep + now are injectable.

import type { IOC, IocEnrichment } from "../analysis/stateTypes.js";
import {
  iocKind,
  withRateLimitRetry,
  ProviderPausedError,
  type EnrichmentProvider,
  type IocKind,
  type RetryPolicy,
} from "./provider.js";
import { isInternalTarget } from "../analysis/iocValue.js";
import { INTERNAL_NAME_CHECK, INTERNAL_NAME_DETAIL, internalNameCheck } from "./internalName.js";
import { redactTextSecrets } from "../analysis/destinationFacts.js";
import type { ProviderHealthCache } from "./providerHealth.js";
import {
  assertionIdFor,
  foldCheck,
  mergeIntelState,
  statusAtCheck,
  type ProviderCheck,
} from "../analysis/intelHistory.js";

// Emitted once per outbound provider call so callers can log exactly which threat-intel
// API was hit, for which indicator, and how it resolved (hit / miss / error). Lets the
// server print a `[enrich]` audit line per call without the pure service touching console.
export interface EnrichLookupEvent {
  provider: string; // provider name (e.g. "MISP", "YETI")
  kind: IocKind; // the looked-up IOC kind
  value: string; // the indicator value
  outcome: "hit" | "miss" | "error" | "skipped"; // "skipped" = provider was probed down, no request sent
  detail?: string; // verdict on a hit, or the error/unreachable message
  ms: number; // call duration in milliseconds
}

export type InternalNameTest = (ioc: Pick<IOC, "type" | "value">) => boolean;
const INTERNAL_BY_ITSELF: InternalNameTest = internalNameCheck();

/** The providers that may see this IOC: an internal name never leaves for an external service. */
const allowedFor = (
  ioc: IOC,
  kind: IocKind,
  providers: readonly EnrichmentProvider[],
  isInternalName: InternalNameTest,
): EnrichmentProvider[] => {
  const supporting = providers.filter((p) => p.supports(kind));
  return supporting.some((p) => p.scope === "external") && isInternalName(ioc)
    ? supporting.filter((p) => p.scope !== "external")
    : supporting;
};

export interface EnrichOptions {
  providers: EnrichmentProvider[];
  delayMs?: number; // throttle between external lookups (default 1500)
  perProviderDelayMs?: Record<string, number>; // per-provider throttle; overrides delayMs for named providers
  // ± random jitter added to every inter-call wait (default 0 = none), so aligned/parallel runs
  // against the same provider don't all land on the same rate-limit window. E.g. jitterMs: 300
  // on a 1500ms delay waits somewhere in [1200, 1800].
  jitterMs?: number;
  random?: () => number; // injected jitter source (default Math.random), returns [0, 1)
  // Retry policy for a provider call that throws RateLimitError (HTTP 429): retried with
  // exponential backoff honouring the server's Retry-After when it sent one, instead of
  // aborting the lookup on the first rate-limit hit. Other errors are not retried here.
  retry?: RetryPolicy;
  maxIocs?: number; // cap IOCs queried per run (default 100)
  // IOC values an earlier batch of the SAME chain already took responsibility for. Excluded from
  // the candidate list so a chained run advances instead of re-paying a rate-limited provider for
  // indicators the batch before it just covered. `enrichedBy` alone cannot do this: under `force`
  // it is deliberately ignored, and an IOC whose only provider ERRORED never gets stamped at all.
  skipValues?: ReadonlySet<string>;
  force?: boolean; // re-query IOCs already enriched
  // Whether an IOC names the customer's own machine or domain (internalNameCheck over the case's hosts).
  // Such an IOC goes to no external provider. Absent: only names that are internal by themselves.
  isInternalName?: InternalNameTest;
  now?: () => string; // injected timestamp
  sleep?: (ms: number) => Promise<void>; // injected delay (tests pass a no-op)
  monotonic?: () => number; // injected ms clock for call timing (default Date.now)
  onProgress?: (done: number, total: number) => void;
  onLookup?: (event: EnrichLookupEvent) => void; // fired per provider call (for logging)
  // External cancellation (#225). Checked between IOCs so a long throttled run (up to maxIocs ×
  // delayMs) can be stopped by the analyst; already-enriched IOCs from this run are still returned
  // (enrichment is additive, so a partial result is safe to persist).
  signal?: AbortSignal;
  // Reachability gate. When provided, each provider is health-checked (cached ~60s) before we
  // send it any indicator; a provider probed DOWN is skipped — not queried, not recorded as
  // "checked" — so a dead MISP/YETI isn't hit once per IOC, and recovers retry on a later run.
  health?: ProviderHealthCache;
}

// A failed request can echo its URL (e.g. "Failed to parse URL from …?key=…"); redact any
// sign-in and token-bearing parameter before it reaches a log, case state or a report (#2208, #4030).
function errorMessage(err: unknown): string {
  return redactTextSecrets(err instanceof Error ? err.message : String(err));
}

export interface EnrichSummary {
  enrichable: number; // IOCs that have an enrichable kind
  queried: number; // IOCs actually looked up this run (≥1 real provider call)
  withHits: number; // IOCs that got ≥1 non-empty result
  skipped: number; // already-enriched (cached) or beyond the cap
  // ONLY the IOCs the cap cut — real, unqueried work that a follow-up batch still owes. `skipped`
  // folds these together with already-enriched ones, so it cannot tell a finished case from one
  // with 150 indicators still waiting; the engine reads THIS to decide whether to chain a batch.
  capped: number;
  // Every IOC value this run took on (queried or attempted). A chained batch passes these back as
  // `skipValues`, so the chain's cursor is what was ATTEMPTED, not only what succeeded.
  attemptedValues: string[];
  errors: number; // provider call failures
  unavailable: string[]; // providers probed DOWN and skipped this run (no requests sent)
}

// Most-valuable kinds first so the per-run cap spends lookups where they matter.
const KIND_PRIORITY: Record<IocKind, number> = { hash: 0, ip: 1, process: 2, domain: 3, url: 4 };

// The per-IOC form of enrichIocs' candidate filter: would a run query THIS IOC right now? False for
// an IOC whose type maps to no enrichable kind (file/sid/other — no provider ever supports them), for
// one held back by the SSRF guard below, and for one that every enabled provider has already checked.
// Shared by both pre-checks below so they can't drift from each other, or from enrichIocs' own list.
function needsEnrichment(
  ioc: IOC,
  providers: readonly EnrichmentProvider[],
  isInternalName: InternalNameTest,
): boolean {
  const kind = iocKind(ioc.type);
  if (!kind) return false;
  if (isInternalTarget(ioc.value, ioc.type)) return false; // SSRF guard
  return allowedFor(ioc, kind, providers, isInternalName).some(
    (p) => !providerChecked(ioc, p.name, Date.now(), p.refreshOnValidityEnd === true),
  );
}

// A hit that was live when it was checked and whose stated validity has ended since: the provider's
// claim is no longer actionable (intelViews.statusAt), so the IOC is due for a fresh check of it.
function validityEnded(ioc: IOC, provider: string, atMs: number): boolean {
  return (ioc.enrichments ?? []).some((e) => {
    if ((e.provider ?? e.source) !== provider || e.status !== "live") return false;
    const until = Date.parse(e.validity?.until ?? "");
    return Number.isFinite(until) && until <= atMs;
  });
}

// A provider counts as CHECKED for an IOC only when it is in `enrichedBy` AND none of its backends'
// last outcomes is an error (#1024): a fan-out provider whose ThreatFox timed out on a hash it had
// never seen must be retried, even though its other backends answered.
// For a provider that asks for it (refreshOnValidityEnd: NetAPI's daily feeds), a live hit whose stated
// validity has ended since its check is due again, so the provider is re-checked within that bound.
export function providerChecked(
  ioc: IOC,
  provider: string,
  atMs: number = Date.now(),
  refreshOnValidityEnd = false,
): boolean {
  if (!(ioc.enrichedBy ?? []).includes(provider)) return false;
  if (refreshOnValidityEnd && validityEnded(ioc, provider, atMs)) return false;
  // A hit recorded before assertion tracking is not actionable until re-checked: offer the re-check.
  if ((ioc.enrichments ?? []).some((e) => (e.provider ?? e.source) === provider && e.status === undefined))
    return false;
  const own = Object.entries(ioc.intelChecks ?? {}).filter(
    ([k]) => k === provider || k.startsWith(`${provider}|`),
  );
  // No check record at all (an IOC enriched before the records existed): not checked.
  if (own.length === 0) return false;
  // Every record must be terminal (hit / miss) and complete.
  return own.every(([, v]) => (v.outcome === "hit" || v.outcome === "miss") && !v.incomplete);
}

// Cheap pre-check mirroring enrichIocs' candidate filter, WITHOUT doing any lookups: is there at
// least one IOC that some enabled provider hasn't checked yet? Lets a caller skip the whole
// enrich dance (job, "analyzing" status, state save/broadcast) when a run would be a pure no-op —
// e.g. re-synthesis after marking an event/finding false-positive doesn't touch IOCs, so every
// enabled provider has already seen them.
export function hasEnrichableWork(
  iocs: readonly IOC[],
  providers: readonly EnrichmentProvider[],
  isInternalName: InternalNameTest = INTERNAL_BY_ITSELF,
): boolean {
  return iocs.some((ioc) => needsEnrichment(ioc, providers, isInternalName));
}

/** An internal name whose row does not yet say why no external service was asked: one run writes it. */
export function hasUnmarkedInternalName(
  iocs: readonly IOC[],
  providers: readonly EnrichmentProvider[],
  isInternalName: InternalNameTest = INTERNAL_BY_ITSELF,
): boolean {
  return iocs.some(
    (ioc) => heldBack(ioc, providers, isInternalName) && !ioc.intelChecks?.[INTERNAL_NAME_CHECK],
  );
}

function heldBack(
  ioc: IOC,
  providers: readonly EnrichmentProvider[],
  isInternalName: InternalNameTest,
): boolean {
  const kind = iocKind(ioc.type);
  if (!kind || isInternalTarget(ioc.value, ioc.type)) return false;
  return providers.some((p) => p.scope === "external" && p.supports(kind)) && isInternalName(ioc);
}

/** The IOC with the note about a held-back name added, or removed when it no longer applies. */
function withInternalNameNote(ioc: IOC, held: boolean, at: string): IOC {
  const noted = ioc.intelChecks?.[INTERNAL_NAME_CHECK] !== undefined;
  if (held === noted) return ioc;
  const { [INTERNAL_NAME_CHECK]: _old, ...others } = ioc.intelChecks ?? {};
  const note = { outcome: "not-queried" as const, at, detail: INTERNAL_NAME_DETAIL };
  return { ...ioc, intelChecks: held ? { ...others, [INTERNAL_NAME_CHECK]: note } : others };
}

// The COUNT behind hasEnrichableWork: how many IOCs a run would actually query right now. The
// next-action coach labels its card with it ("Enrich 7 IOCs"), so it has to be the engine's own
// candidate filter and not a lookalike — counting "IOCs with no enrichments yet" instead advertises
// runs that would query nothing (an unsupported IOC type, an internal target held back by the SSRF
// guard, or no providers enabled at all), and a count that never reaches zero also never lets the
// case reach its "ready to report" state.
export function countEnrichableWork(
  iocs: readonly IOC[],
  providers: readonly EnrichmentProvider[],
  isInternalName: InternalNameTest = INTERNAL_BY_ITSELF,
): number {
  return iocs.reduce((n, ioc) => n + (needsEnrichment(ioc, providers, isInternalName) ? 1 : 0), 0);
}

export async function enrichIocs(
  given: readonly IOC[],
  opts: EnrichOptions,
): Promise<{ iocs: IOC[]; summary: EnrichSummary }> {
  const now = opts.now ?? (() => new Date().toISOString());
  const isInternalName = opts.isInternalName ?? INTERNAL_BY_ITSELF;
  const iocs = given.map((ioc) =>
    withInternalNameNote(ioc, heldBack(ioc, opts.providers, isInternalName), now()),
  );
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const monotonic = opts.monotonic ?? (() => Date.now());
  const delayMs = opts.delayMs ?? 1500;
  const jitterMs = opts.jitterMs ?? 0;
  const random = opts.random ?? Math.random;
  const maxIocs = opts.maxIocs ?? 100;

  // A provider paused before the run starts (a spent daily quota) sends nothing this run. It is left
  // out of the work that decides which IOCs fill the cap, so a paused provider can never take the
  // cap's slots from IOCs other providers still have to check; its "not checked" record is still
  // written (below), without a request.
  const pausedAtStart = new Set(opts.providers.filter((p) => p.pausedReason?.()).map((p) => p.name));

  // For each enrichable IOC, work out which of the given providers still need to query it:
  // the supporting providers NOT already in `enrichedBy` (or ALL of them when force). So a
  // newly-enabled provider re-checks every IOC, while already-checked providers are skipped —
  // even ones that returned no hit (tracked via enrichedBy, not just the enrichments hits).
  const due = iocs
    .map((ioc, idx) => ({ ioc, idx, kind: iocKind(ioc.type) }))
    .filter((c): c is { ioc: IOC; idx: number; kind: IocKind } => c.kind !== undefined)
    // SSRF guard: never enrich an IOC whose value points at a private/internal target
    // (169.254.169.254 cloud metadata, RFC1918, loopback, link-local IPv6). A crafted log line
    // or prompt-injected AI response can plant such a value as an IOC. Literal-only on purpose: no
    // DNS resolution (it would leak the probe to the attacker's nameserver); "an IOC value never
    // becomes a connection host" is enforced by tests/enrichment/providerHostInvariant.test.ts.
    .filter((c) => !isInternalTarget(c.ioc.value, c.ioc.type))
    // Already covered by an earlier batch of this chain — see EnrichOptions.skipValues.
    .filter((c) => !opts.skipValues?.has(c.ioc.value))
    .map((c) => {
      const supporting = allowedFor(c.ioc, c.kind, opts.providers, isInternalName);
      const todo = opts.force
        ? supporting
        : supporting.filter(
            (p) =>
              !providerChecked(
                c.ioc,
                p.name,
                Date.parse(now()) || Date.now(),
                p.refreshOnValidityEnd === true,
              ),
          );
      return { ...c, todo, active: todo.filter((p) => !pausedAtStart.has(p.name)) };
    })
    .filter((c) => c.todo.length > 0);
  const candidates = due
    .filter((c) => c.active.length > 0)
    .sort((a, b) => KIND_PRIORITY[a.kind] - KIND_PRIORITY[b.kind]);
  // IOCs whose only due providers are paused: no request, only the "not checked" record, outside the cap.
  const pausedOnly = due.filter((c) => c.active.length === 0);

  const enrichable = iocs.filter((i) => iocKind(i.type) !== undefined).length;
  const toQuery = candidates.slice(0, maxIocs);
  const summary: EnrichSummary = {
    enrichable,
    queried: 0,
    withHits: 0,
    skipped: enrichable - toQuery.length - pausedOnly.length, // record-only IOCs are taken on too
    capped: candidates.length - toQuery.length,
    attemptedValues: [...toQuery, ...pausedOnly].map((c) => c.ioc.value),
    errors: 0,
    unavailable: [],
  };

  // Map of IOC index → the intel fields to rebuild the list immutably.
  const updates = new Map<
    number,
    Pick<IOC, "enrichments" | "intelHistory" | "intelChecks"> & { enrichedBy: string[] }
  >();
  const lastCallAt = new Map<string, number>(); // provider name → monotonic timestamp of last call start
  const downReported = new Set<string>(); // providers we've already logged as unreachable this run

  // A provider that paused itself (its daily quota is spent): listed as unavailable once per run, and
  // its health re-probed so the cache holds it DOWN — the case then waits in `pending` and the health
  // poller resumes it when probe() resolves again (the quota reset). Other providers keep running.
  const notePaused = async (provider: EnrichmentProvider, kind: IocKind, value: string, reason: string) => {
    if (downReported.has(provider.name)) return;
    downReported.add(provider.name);
    summary.unavailable.push(provider.name);
    opts.onLookup?.({ provider: provider.name, kind, value, outcome: "skipped", detail: reason, ms: 0 });
    if (opts.health) {
      opts.health.invalidate(provider.name);
      await opts.health.check(provider);
    }
  };

  const work = [
    ...toQuery.map((c) => ({ ...c, recordOnly: false })),
    ...pausedOnly.map((c) => ({ ...c, recordOnly: true })),
  ];
  for (const { ioc, idx, kind, todo, recordOnly } of work) {
    if (opts.signal?.aborted) break; // #225: analyst cancelled — stop before the next IOC, keep what's done
    const succeeded = new Set<string>(); // providers whose call returned (hit OR miss) — NOT errors
    const fresh: IocEnrichment[] = [];
    const checks: ProviderCheck[] = []; // per provider / per backend outcomes of this run (#1024)
    let queriedThisIoc = false; // a real provider call was made for this IOC
    for (const provider of todo) {
      // A Cancel stops before the next PROVIDER, not only before the next IOC: one indicator across
      // a dozen providers, with their delays and rate-limit retries, took six minutes live — the
      // case slot had already gone to the next job while this kept running. What already answered
      // for this IOC is still kept below.
      if (opts.signal?.aborted) break;
      // Self-imposed pause (a spent daily quota): no request. The IOC records the provider as NOT
      // checked, with the reason and the time it resumes, so the analyst sees what is missing.
      const pause = provider.pausedReason?.();
      // A record-only IOC (beyond the cap's reach) never gets a request, even if the pause just ended.
      if (recordOnly && !pause) continue;
      if (pause) {
        await notePaused(provider, kind, ioc.value, pause);
        checks.push({
          provider: provider.name,
          outcome: "error",
          detail: redactTextSecrets(pause).slice(0, 200),
        });
        continue;
      }
      // Reachability gate (cached ~60s): skip a provider probed DOWN before spending a call.
      // It's NOT counted as an error and NOT added to enrichedBy, so a later run retries it
      // once the server is back. Logged once per provider per run (not once per IOC).
      if (opts.health) {
        const h = await opts.health.check(provider);
        if (!h.ok) {
          if (!downReported.has(provider.name)) {
            downReported.add(provider.name);
            summary.unavailable.push(provider.name);
            opts.onLookup?.({
              provider: provider.name,
              kind,
              value: ioc.value,
              outcome: "skipped",
              detail: h.detail,
              ms: 0,
            });
          }
          continue;
        }
      }
      queriedThisIoc = true;
      const provDelay = opts.perProviderDelayMs?.[provider.name] ?? delayMs;
      const lastAt = lastCallAt.get(provider.name);
      if (lastAt !== undefined) {
        // ± jitterMs so a fixed delay doesn't have every parallel/scheduled run land in the
        // exact same rate-limit window on the provider's side.
        const jitter = jitterMs > 0 ? Math.round((random() * 2 - 1) * jitterMs) : 0;
        const wait = provDelay + jitter - (monotonic() - lastAt);
        if (wait > 0) await sleep(wait);
      }
      const startedAt = monotonic();
      lastCallAt.set(provider.name, startedAt);
      try {
        // A single 429 doesn't abort the lookup: retry with backoff (honouring Retry-After)
        // before giving up and counting it as an error.
        // The per-backend form when the provider offers it (#1024): each backend's outcome is
        // recorded on its own, so an errored backend keeps its last-known assertions and is
        // retried, and an INCOMPLETE result concludes no absence.
        const detailed = provider.lookupDetailed
          ? await withRateLimitRetry(() => provider.lookupDetailed!(kind, ioc.value), {
              ...opts.retry,
              sleep,
              random,
            })
          : null;
        const r = detailed
          ? detailed.results
          : await withRateLimitRetry(() => provider.lookup(kind, ioc.value), {
              ...opts.retry,
              sleep,
              random,
            });
        // A provider may return a single result, several (a fan-out source like Hunting.ch),
        // or null/[] for a miss. When a result's displayed `source` differs from the provider
        // (a fan-out emits sub-sources like "MalwareBazaar"), stamp the OWNING provider so
        // re-checks/dedup key on it; single-source providers keep `source` as the key.
        const list = Array.isArray(r) ? r : r ? [r] : [];
        const checkedAt = now();
        for (const one of list) {
          const owned = one.source !== provider.name ? { provider: provider.name } : {};
          const hit: IocEnrichment = { ...one, ...owned, fetchedAt: checkedAt };
          fresh.push({
            ...hit,
            assertionId: assertionIdFor(hit, ioc.value),
            status: statusAtCheck(hit, checkedAt),
          });
        }
        if (detailed) {
          const singleSource = detailed.backends.length === 1 && detailed.backends[0].name === provider.name;
          for (const b of detailed.backends)
            checks.push({
              provider: provider.name,
              ...(singleSource ? {} : { backend: b.name }),
              outcome: b.outcome,
              ...(b.detail ? { detail: b.detail } : {}),
              ...(b.incomplete ? { incomplete: true } : {}),
            });
          if (detailed.backends.some((b) => b.outcome === "error")) summary.errors += 1;
          // The provider is "checked" only when no backend errored; an all-error result throws below.
          if (detailed.backends.every((b) => b.outcome === "error" || b.outcome === "not-queried"))
            throw new Error(
              detailed.backends.find((b) => b.detail)?.detail ?? `${provider.name}: every backend errored`,
            );
        } else checks.push({ provider: provider.name, outcome: list.length ? "hit" : "miss" });
        succeeded.add(provider.name);
        opts.onLookup?.({
          provider: provider.name,
          kind,
          value: ioc.value,
          outcome: list.length ? "hit" : "miss",
          // verdict per result; prefix the sub-source only when a fan-out makes it differ from the provider.
          detail: list.length
            ? list
                .map((x) => (x.source && x.source !== provider.name ? `${x.source}:${x.verdict}` : x.verdict))
                .join(", ")
            : undefined,
          ms: monotonic() - startedAt,
        });
      } catch (err) {
        summary.errors += 1;
        if (err instanceof ProviderPausedError)
          await notePaused(provider, kind, ioc.value, errorMessage(err));
        if (!checks.some((c) => c.provider === provider.name))
          checks.push({ provider: provider.name, outcome: "error", detail: errorMessage(err).slice(0, 200) });
        opts.onLookup?.({
          provider: provider.name,
          kind,
          value: ioc.value,
          outcome: "error",
          detail: errorMessage(err),
          ms: monotonic() - startedAt,
        });
      }
    }
    // An IOC whose every provider was skipped (all down) was never really queried — don't
    // count it, and fall through to leave it untouched so a later run picks it up.
    // A paused provider still leaves its "not checked" record on the IOC (`checks`), without a call.
    if (!queriedThisIoc && checks.length === 0) continue;
    if (queriedThisIoc) {
      summary.queried += 1;
      opts.onProgress?.(summary.queried, toQuery.length);
    }

    // Only record providers whose call SUCCEEDED. A provider that threw stays out of
    // `enrichedBy`, so a later run retries it — a transient outage (or a since-fixed URL)
    // never gets cached as "checked". If nothing succeeded and the IOC was never enriched,
    // leave it untouched (don't mark it "checked, no intel" when it actually errored) — but an
    // error on a never-enriched IOC is still remembered in `intelChecks` so the retry is visible.
    if (succeeded.size === 0 && ioc.enrichments === undefined && checks.length === 0) continue;
    // Assertion history (#1024): a fresh assertion supersedes the one with the same identity; an
    // assertion a successful, complete check did not return becomes "not-returned" (never a
    // withdrawal); an errored provider or backend keeps its last-known assertions; a stale hit
    // whose `source` a fresh result now owns (the retired standalone MalwareBazaar under
    // Hunting.ch's "MalwareBazaar") is superseded by identity like any other.
    const folded = foldCheck(ioc, fresh, checks, now());
    const enrichedBy = [...new Set([...(ioc.enrichedBy ?? []), ...succeeded])];
    updates.set(idx, { ...folded, enrichedBy });
    if (fresh.length) summary.withHits += 1;
  }

  const out = iocs.map((ioc, idx) => {
    const u = updates.get(idx);
    return u ? { ...ioc, ...u } : ioc;
  });
  return { iocs: out, summary };
}

/** The IOC fields enrichIocs writes; nothing else on an IOC is enrichment's to change. */
type EnrichmentFields = Pick<IOC, "enrichments" | "intelHistory" | "intelChecks" | "enrichedBy">;
const ENRICHMENT_FIELDS = ["enrichments", "intelHistory", "intelChecks", "enrichedBy"] as const;

/** One IOC an enrichIocs run changed: as the run read it, and as the run left it. */
export interface EnrichmentUpdate {
  before: IOC;
  after: IOC;
}

/**
 * Each IOC an enrichIocs run changed, by value. enrichIocs returns the input object for an IOC it
 * left alone, so identity tells the two apart.
 */
export function enrichmentUpdates(
  before: readonly IOC[],
  after: readonly IOC[],
): Map<string, EnrichmentUpdate> {
  const updates = new Map<string, EnrichmentUpdate>();
  after.forEach((ioc, idx) => {
    if (ioc !== before[idx]) updates.set(ioc.value, { before: before[idx], after: ioc });
  });
  return updates;
}

const intelFields = (ioc: IOC): string => JSON.stringify(ENRICHMENT_FIELDS.map((key) => ioc[key] ?? null));

function pickIntel(ioc: IOC): EnrichmentFields {
  const fields: EnrichmentFields = {};
  for (const key of ENRICHMENT_FIELDS) if (ioc[key] !== undefined) Object.assign(fields, { [key]: ioc[key] });
  return fields;
}

/**
 * Put a run's intel onto the case's LATEST IOCs, by value (#1887). Every other field of the latest
 * IOC (provenance, note, aliases) is kept, so a write that landed while the run was querying
 * providers survives it. When the latest IOC's intel is still what the run read, the run's intel
 * replaces it, as before; when another check (the bulk-enrich route) changed it meanwhile, the two
 * merge as mergeIntelState does for a stale completion, and the checked-provider lists union.
 */
export function applyEnrichmentUpdates(
  latest: readonly IOC[],
  updates: ReadonlyMap<string, EnrichmentUpdate>,
): IOC[] {
  return latest.map((ioc) => {
    const update = updates.get(ioc.value);
    if (!update) return ioc;
    const { before, after } = update;
    if (intelFields(ioc) === intelFields(before)) return { ...ioc, ...pickIntel(after) };
    return {
      ...ioc,
      ...mergeIntelState(ioc, after),
      enrichedBy: [...new Set([...(ioc.enrichedBy ?? []), ...(after.enrichedBy ?? [])])],
    };
  });
}
