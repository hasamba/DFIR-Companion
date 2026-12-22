// Threat-intel enrichment providers (VirusTotal, MalwareBazaar, AbuseIPDB…). Like the
// AI providers, each takes an injectable fetchFn so tests never hit the network, and is
// configured from env (DFIR_VT_KEY etc.). A provider looks up ONE indicator and returns
// a normalized verdict, or null when the indicator is unknown to that source.

import type { IocEnrichmentTemporal } from "../analysis/stateTypes.js";
import type { ServiceFingerprint } from "../analysis/serviceFingerprintTypes.js";

export type IocKind = "hash" | "ip" | "domain" | "url" | "process";
export type Verdict = "malicious" | "suspicious" | "harmless" | "unknown";

export interface EnrichmentResult {
  source: string;
  verdict: Verdict;
  score?: string;
  detections?: number;
  total?: number;
  tags?: string[];
  link?: string;
  // Geo context (set only by GeoIpProvider, #133). Optional so other providers are unaffected;
  // carried onto the stored IocEnrichment by enrichService's spread, then read by the geo map.
  lat?: number;
  lon?: number;
  country?: string;
  city?: string;
  // The provider's own dated facts (stateTypes.ts IocEnrichmentTemporal, #933 item 19) — carried
  // onto the stored IocEnrichment by enrichService's spread. Set only from a documented field in
  // its documented form; never guessed.
  temporal?: IocEnrichmentTemporal;
  // Lineage (#933 item 18) — every verdict-producing provider states how it holds the claim and whom
  // the record names as creator; see IocEnrichment for the vocabulary. A relay that finds no creator
  // sends `origins: []` (not recorded). Context-only providers send nothing.
  originKind?: OriginKind;
  origins?: string[];
  moreOrigins?: number;
  // Assertion identity and validity (#1024): the provider's own record id (a MISP attribute uuid,
  // an OpenCTI indicator id, a ThreatFox ioc id, a URLhaus url id); the validity the provider
  // states; whether the provider says the assertion is revoked / deleted; a reading rule the row
  // must carry (ThreatFox's six-month API expiry).
  providerRecordId?: string;
  validity?: { from?: string; until?: string };
  revoked?: boolean;
  note?: string;
  // The licence and attribution the provider's data requires (CC BY 4.0 asks for a credit with a
  // link): one line, shown in the badge's hover text with the provider's dated facts.
  licence?: string;
  // Service fingerprints (#3168): the Athar matches behind an "Athar (via Shodan)" row, one per
  // matched rule and service, each naming the rule author (Detection Rule License 1.1).
  fingerprints?: ServiceFingerprint[];
}

// One backend's outcome inside a fan-out provider's lookup (#1024): `hit` / `miss` are terminal;
// `error` keeps the backend's last-known assertions and retries it; `not-queried` says the backend
// does not serve this kind. `incomplete` marks a result cut by the backend's own limit — no
// absence may be concluded from it.
export interface BackendOutcome {
  name: string;
  outcome: "hit" | "miss" | "error" | "not-queried";
  detail?: string;
  incomplete?: boolean;
}

export interface DetailedLookup {
  results: EnrichmentResult[];
  backends: BackendOutcome[];
}

export type OriginKind = "first-party" | "aggregate" | "relay";

// "local" = the analyst's OWN self-hosted instance (MISP / YETI) — querying it does NOT
// leak indicators off-box, so it's OPSEC-safe and enabled by default. "external" = a
// third-party SaaS (VirusTotal, MalwareBazaar, AbuseIPDB, RockyRaccoon) — sending an
// indicator there can tip off an adversary, so it's opt-in per case.
export type ProviderScope = "local" | "external";

export interface EnrichmentProvider {
  readonly name: string;
  readonly scope: ProviderScope;
  supports(kind: IocKind): boolean;
  // Resolve to a result, or null if the indicator isn't found / no data. Throws only on
  // hard errors (auth, rate limit) so the service can react (skip / back off). A provider
  // that fans out across several back-ends (e.g. Hunting.ch → MalwareBazaar/ThreatFox/URLhaus/
  // YARAify) may return an ARRAY of results — one per back-end that has a hit — and they show
  // as separate badges. An empty array means "checked, nothing found" (same as null).
  lookup(kind: IocKind, value: string): Promise<EnrichmentResult | EnrichmentResult[] | null>;
  // OPTIONAL per-backend form (#1024): a fan-out provider reports every backend's outcome so an
  // errored backend is neither recorded as "no hit" nor cached as checked; a single-source
  // provider may use it to report an INCOMPLETE result (a pagination bound) so no absence is
  // concluded from it. The service prefers it when present.
  lookupDetailed?(kind: IocKind, value: string): Promise<DetailedLookup>;
  // OPTIONAL reachability check: a cheap request that verifies the server is up and auth
  // works WITHOUT sending a real indicator. Resolves when reachable; throws (like lookup)
  // when the server is unreachable / auth is broken. Used to gate sending hundreds of IOCs
  // at a dead self-hosted instance (MISP / YETI). A provider that omits it is treated as
  // always up — so external SaaS keep their existing per-call error handling.
  probe?(): Promise<void>;
  // OPTIONAL: true when probe() contacts nothing and only reports local state (a spent quota). The
  // status route and diagnostics then never claim the source was probed or is reachable.
  readonly probeSendsNoRequest?: boolean;
  // OPTIONAL self-imposed pause (a provider that reached its own daily quota): a reason naming when
  // it resumes, or undefined while it runs. A paused provider is not called; the service records the
  // IOC as not checked with this reason, keeps it unchecked, and the case waits for the health poller,
  // which resumes it once probe() resolves again. The other providers keep running.
  pausedReason?(): string | undefined;
  // OPTIONAL: re-check an IOC once a live hit's stated validity has ended (a feed that changes daily
  // and states a short validity on purpose). Off by default: a validity that ends otherwise only takes
  // the hit out of the actionable views, as before.
  readonly refreshOnValidityEnd?: boolean;
}

export type FetchFn = typeof fetch;

// Map our IOC.type union to an enrichable kind (or undefined when not enrichable —
// file paths, process names, "other" can't be looked up by value).
export function iocKind(type: string): IocKind | undefined {
  switch (type) {
    case "hash":
      return "hash";
    case "ip":
      return "ip";
    case "domain":
      return "domain";
    case "url":
      return "url";
    case "process":
      return "process";
    default:
      return undefined;
  }
}

// Thrown by a provider on HTTP 429 instead of a plain Error, so callers can distinguish
// "back off and retry" from a hard failure (auth, network) that should surface immediately.
// Carries the server's Retry-After (parsed to ms) when it sent one.
export class RateLimitError extends Error {
  readonly retryAfterMs?: number;
  constructor(message: string, retryAfterMs?: number) {
    super(message);
    this.name = "RateLimitError";
    this.retryAfterMs = retryAfterMs;
  }
}

// Thrown by a provider that has just paused itself (its daily quota is spent): not a rate limit to
// retry per IOC, so withRateLimitRetry lets it through. `resumeAt` is when it runs again (ISO UTC).
export class ProviderPausedError extends Error {
  readonly resumeAt: string;
  constructor(message: string, resumeAt: string) {
    super(message);
    this.name = "ProviderPausedError";
    this.resumeAt = resumeAt;
  }
}

// Retry-After is either a whole number of seconds, or an HTTP-date. Returns ms, or undefined
// when absent/unparseable (caller falls back to its own backoff schedule).
export function parseRetryAfterMs(header: string | null | undefined, nowMs = Date.now()): number | undefined {
  if (!header) return undefined;
  const seconds = Number(header);
  if (Number.isFinite(seconds)) return Math.max(0, seconds * 1000);
  const at = Date.parse(header);
  return Number.isNaN(at) ? undefined : Math.max(0, at - nowMs);
}

export interface RetryPolicy {
  retries?: number; // additional attempts after the first (default 2)
  backoffMs?: number; // base backoff before the first retry (default 1000, doubles each attempt)
  maxBackoffMs?: number; // cap on the computed backoff, before jitter (default 30_000)
}

export interface RetryRunOptions extends RetryPolicy {
  sleep?: (ms: number) => Promise<void>; // injectable delay (tests pass a no-op)
  random?: () => number; // injectable jitter source (default Math.random), returns [0, 1)
}

// Retries `fn` when it throws a RateLimitError, waiting the server's Retry-After if it gave
// one, else an exponential backoff — with a bit of jitter either way so parallel callers
// hitting the same limit don't all retry in lockstep. Any other error (auth, network, a
// provider's plain "not found") is NOT retried — it should surface to the caller immediately.
export async function withRateLimitRetry<T>(fn: () => Promise<T>, opts: RetryRunOptions = {}): Promise<T> {
  const retries = opts.retries ?? 2;
  const backoffMs = opts.backoffMs ?? 1000;
  const maxBackoffMs = opts.maxBackoffMs ?? 30_000;
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const random = opts.random ?? Math.random;

  let attempt = 0;
  for (;;) {
    try {
      return await fn();
    } catch (err) {
      if (!(err instanceof RateLimitError) || attempt >= retries) throw err;
      const base = err.retryAfterMs ?? Math.min(maxBackoffMs, backoffMs * 2 ** attempt);
      const jitter = base * 0.2 * random(); // 0–20% extra, never below the requested wait
      await sleep(Math.round(base + jitter));
      attempt++;
    }
  }
}
