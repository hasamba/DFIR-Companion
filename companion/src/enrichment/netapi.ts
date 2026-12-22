import { createHash } from "node:crypto";
import {
  ProviderPausedError,
  RateLimitError,
  parseRetryAfterMs,
  type EnrichmentProvider,
  type EnrichmentResult,
  type FetchFn,
  type IocKind,
} from "./provider.js";
import type { IocEnrichmentTemporal } from "../analysis/stateTypes.js";
import { readBoundedJson, RESPONSE_SIZE_LIMITS } from "../providers/boundedResponse.js";

// NetAPI compromised-check: a lookup of an IP or a domain against NetAPI's compromised feeds. The IP
// feed is built from NetAPI's own honeypot sensors (addresses that attacked them in the last 48 hours;
// the last 30 days count as "listed in the past"), the domain feed from its own detection (domains held
// by sinkhole name servers, phishing domains related to known phishing) plus CERT Polska's list.
//
// API: GET https://netapi.com/api-json/?method=compromised-check&value=<ip|domain>
//   200 → { value, listed_now, listed_ever, matched_value, first_seen, last_seen, block_reason,
//           threat_type, lists.page }; a domain is matched exactly or through a parent domain
//   400 → not a valid IP / domain; 429 → a per-minute or a daily limit (the body says which)
// Keyless: 30 requests a minute and 1,000 a day per IP address. An optional key (DFIR_NETAPI_KEY, sent
// as a Bearer token, never in the URL) raises them to the plan's limits. Data licence CC BY 4.0.
//
// What a result may claim (the verdict feeds the blocklist export and the AI's threat-intel anchors):
//   - IP: context only, verdict "unknown". The addresses are honeypot hits, often shared or dynamic.
//   - domain: "malicious" only for a CURRENT listing of the exact queried name; a parent-domain match
//     or a past-only listing is context ("unknown").
//   - not listed: null. A malformed answer or a spent quota is an error, never a verdict; so is a
//     contradictory one (listed now but never listed, or a listing without matched_value).
// Configuration errors (a key with a control character or other non-printable byte, a base URL that is
// not https:// outside loopback) send nothing: every lookup reports the setting by name, never its value.
// Every hit carries a validity (default 24 hours, DFIR_NETAPI_VALIDITY_HOURS), after which it is no
// longer actionable and the IOC is due for a fresh check.
export interface NetApiOptions {
  baseUrl?: string; // default https://netapi.com
  apiKey?: string; // optional NetAPI key
  validityHours?: number; // how long a hit stays actionable (default 24, 1..168)
  fetchFn?: FetchFn;
  timeoutMs?: number;
  now?: () => number; // injected ms clock
}

const DEFAULT_BASE = "https://netapi.com";
const DEFAULT_VALIDITY_HOURS = 24;
const LICENCE = "Data: NetAPI (https://netapi.com), CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/)";
// A Retry-After longer than this (seconds) on a 429 is the daily limit, not the per-minute one.
const DAILY_RETRY_AFTER_S = 120;
// An API key is a token: printable ASCII, no spaces. Anything else (a newline from a hand-edited .env)
// would make fetch reject the header and quote the whole "Bearer ..." value in its error.
const KEY_PATTERN = /^[\x21-\x7e]+$/;
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

// Pauses by (base URL, key fingerprint), kept at module level so a provider rebuilt by a settings
// reload does not forget that today's quota is spent. Only a hash of the key is held.
const pauses = new Map<string, number>();

function str(v: unknown): string {
  return typeof v === "string" ? v.trim() : "";
}

function obj(v: unknown): Record<string, unknown> {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

// "2026-12-19 13:55:24 UTC" / "2026-12-10" → ISO 8601; anything else is dropped, never guessed.
function isoDate(v: unknown): string | undefined {
  const s = str(v);
  const m = /^(\d{4}-\d{2}-\d{2})(?:[ T](\d{2}:\d{2}:\d{2}))?(?: UTC|Z)?$/.exec(s);
  if (!m) return undefined;
  return m[2] ? `${m[1]}T${m[2]}Z` : m[1];
}

function nextUtcMidnight(ms: number): number {
  const d = new Date(ms);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1);
}

function utcLabel(ms: number): string {
  return `${new Date(ms).toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

function pausedText(until: number): string {
  return `NetAPI daily limit reached: not checked, NetAPI resumes at ${utcLabel(until)}`;
}

export class NetApiProvider implements EnrichmentProvider {
  readonly name = "NetAPI";
  readonly scope = "external" as const;
  // The feeds change daily: a hit is re-checked once its validity has ended.
  readonly refreshOnValidityEnd = true;
  readonly probeSendsNoRequest = true;
  private readonly base: string;
  private readonly apiKey: string;
  private readonly fetchFn: FetchFn;
  private readonly validityMs: number;
  private readonly now: () => number;
  private readonly pauseKey: string;
  // Set when DFIR_NETAPI_KEY or DFIR_NETAPI_URL is unusable: no request is sent, every lookup fails with it.
  private readonly configError: string | undefined;

  constructor(private readonly opts: NetApiOptions = {}) {
    this.base = (opts.baseUrl?.trim() || DEFAULT_BASE).replace(/\/+$/, "");
    const key = opts.apiKey?.trim() ?? "";
    // An unusable key is dropped at once (never sent, never quoted) and named in the error instead.
    const keyOk = key === "" || KEY_PATTERN.test(key);
    this.apiKey = keyOk ? key : "";
    this.configError = keyOk ? NetApiProvider.urlProblem(this.base) : "DFIR_NETAPI_KEY is not valid";
    this.fetchFn = opts.fetchFn ?? fetch;
    const hours = Number(opts.validityHours);
    this.validityMs =
      (Number.isFinite(hours) && hours >= 1 && hours <= 168 ? hours : DEFAULT_VALIDITY_HOURS) * 3_600_000;
    this.now = opts.now ?? (() => Date.now());
    const who = this.apiKey ? createHash("sha256").update(this.apiKey).digest("hex").slice(0, 16) : "anon";
    this.pauseKey = `${this.base}|${who}`;
  }

  // The key travels in a header, so the base must be https:// unless it is this machine (a local mock).
  private static urlProblem(base: string): string | undefined {
    let u: URL;
    try {
      u = new URL(base);
    } catch {
      return "DFIR_NETAPI_URL is not a valid URL";
    }
    if (u.protocol === "https:") return undefined;
    if (u.protocol === "http:" && LOOPBACK_HOSTS.has(u.hostname)) return undefined;
    return "DFIR_NETAPI_URL must use https:// (http:// only for localhost)";
  }

  /** Forget every pause (tests). */
  static clearPauses(): void {
    pauses.clear();
  }

  supports(kind: IocKind): boolean {
    return kind === "ip" || kind === "domain";
  }

  // When the daily quota is spent: until when. Undefined while NetAPI runs.
  private pausedUntil(): number | undefined {
    const until = pauses.get(this.pauseKey);
    if (until === undefined) return undefined;
    if (this.now() >= until) {
      pauses.delete(this.pauseKey);
      return undefined;
    }
    return until;
  }

  pausedReason(): string | undefined {
    const until = this.pausedUntil();
    return until === undefined ? undefined : pausedText(until);
  }

  // No request: reports DOWN while the daily quota is spent, so the health poller resumes the
  // waiting cases once it has reset. Otherwise up — per-call errors are handled per lookup.
  async probe(): Promise<void> {
    const until = this.pausedUntil();
    if (until !== undefined) throw new ProviderPausedError(pausedText(until), new Date(until).toISOString());
  }

  async lookup(kind: IocKind, value: string): Promise<EnrichmentResult | null> {
    if (!this.supports(kind)) return null;
    const v = value.trim();
    if (!v) return null;
    if (this.configError) throw new Error(`NetAPI not checked: ${this.configError}`);
    const pausedUntil = this.pausedUntil();
    if (pausedUntil !== undefined)
      throw new ProviderPausedError(pausedText(pausedUntil), new Date(pausedUntil).toISOString());

    const url = `${this.base}/api-json/?method=compromised-check&value=${encodeURIComponent(v)}`;
    const headers: Record<string, string> = { Accept: "application/json", "User-Agent": "DFIR-Companion" };
    if (this.apiKey) headers.Authorization = `Bearer ${this.apiKey}`;
    let res: Response;
    try {
      res = await this.fetchFn(url, {
        headers,
        // A redirect would forward the key to another origin (or over http): it is an error instead.
        redirect: "error",
        signal: AbortSignal.timeout(this.opts.timeoutMs ?? 20_000),
      });
    } catch (err) {
      // Never pass a transport error's own text on: it can quote the request headers.
      const timedOut = err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError");
      throw new Error(
        timedOut ? "NetAPI request timed out" : "NetAPI request failed (network error or redirect)",
      );
    }

    // Not a valid IP / domain for the feed → a clean miss. A 404 is not an answer of this API (a wrong
    // DFIR_NETAPI_URL, a proxy): an error, so no IOC is stamped as checked.
    if (res.status === 400) return null;
    if (res.status === 429) return this.onLimit(res);
    // The key is never echoed: only the status and which setting to check.
    if (res.status === 401 || res.status === 403)
      throw new Error(`NetAPI refused the request (HTTP ${res.status}): check DFIR_NETAPI_KEY`);
    if (!res.ok) throw new Error(`NetAPI HTTP ${res.status}`);

    const json = obj(
      await readBoundedJson<unknown>(res, { maxBytes: RESPONSE_SIZE_LIMITS.json, context: this.name }),
    );
    if (typeof json.listed_now !== "boolean" || typeof json.listed_ever !== "boolean")
      throw new Error("NetAPI: malformed response (no listed_now / listed_ever)");
    const listedNow = json.listed_now;
    if (!listedNow && !json.listed_ever) return null; // checked, not in the feed
    // Only a consistent answer becomes a hit: listed now implies listed ever, and a listing names the
    // entry it matched.
    if (listedNow && !json.listed_ever)
      throw new Error("NetAPI: malformed response (listed_now without listed_ever)");
    const matched = str(json.matched_value).toLowerCase().replace(/\.+$/, "");
    if (!matched) throw new Error("NetAPI: malformed response (a listing without matched_value)");

    // Exact = the listed name is the name this IOC asked for (our own normalisation of it, so a parent
    // listing never counts as the queried name whatever the answer echoes).
    const queried = v.toLowerCase().replace(/\.+$/, "");
    const exact = matched === queried;
    const malicious = kind === "domain" && listedNow && exact;

    const reason = str(json.block_reason);
    const threatType = str(json.threat_type);
    const tags: string[] = [];
    if (threatType) tags.push(threatType);
    if (reason) tags.push(reason);

    let score: string;
    if (kind === "ip")
      score = listedNow
        ? "attacked NetAPI sensors in the last 48 h"
        : "attacked NetAPI sensors in the last 30 days";
    else if (!exact) score = `parent domain ${matched} ${listedNow ? "listed now" : "listed in the past"}`;
    else score = listedNow ? "listed now" : "listed in the past";

    const temporal: IocEnrichmentTemporal = {};
    const from = isoDate(json.first_seen);
    const to = isoDate(json.last_seen);
    if (from) temporal.observedFrom = from;
    if (to) temporal.observedTo = to;

    const page = str(obj(json.lists).page);
    const checkedAt = this.now();

    // Lineage (#933 item 18): the IP feed and the domain detections are NetAPI's own data; entries it
    // takes from CERT Polska's list (threat_type "cert-polska") are relayed with that creator named.
    const relayed = threatType === "cert-polska";
    return {
      source: this.name,
      originKind: relayed ? "relay" : "first-party",
      origins: relayed ? ["CERT Polska"] : ["NetAPI"],
      verdict: malicious ? "malicious" : "unknown",
      score,
      tags,
      link: page.startsWith("https://") ? page : undefined,
      validity: {
        from: new Date(checkedAt).toISOString(),
        until: new Date(checkedAt + this.validityMs).toISOString(),
      },
      licence: relayed ? `${LICENCE}; list by CERT Polska (https://cert.pl/)` : LICENCE,
      ...(Object.keys(temporal).length > 0 ? { temporal } : {}),
    };
  }

  // 429: the body says which limit was hit. The daily one pauses NetAPI until it resets (00:00 UTC,
  // or the server's Retry-After) instead of being retried per IOC; the per-minute one is a normal
  // rate limit for withRateLimitRetry.
  private async onLimit(res: Response): Promise<never> {
    const now = this.now();
    const retryAfterMs = parseRetryAfterMs(res.headers.get("retry-after"), now);
    let body: Record<string, unknown> = {};
    try {
      body = obj(
        await readBoundedJson<unknown>(res, { maxBytes: RESPONSE_SIZE_LIMITS.json, context: this.name }),
      );
    } catch {
      // an unreadable body still tells the limit by its Retry-After
    }
    // The body says which limit was hit; only when it does not, a long Retry-After marks the daily one.
    const perDay = Number(obj(body.limit).per_day);
    const today = Number(obj(body.used).today);
    const bodyKnows = Number.isFinite(perDay) && perDay > 0 && Number.isFinite(today);
    const daily = bodyKnows
      ? today >= perDay
      : retryAfterMs !== undefined && retryAfterMs > DAILY_RETRY_AFTER_S * 1000;
    if (!daily) throw new RateLimitError("NetAPI rate limit (per minute)", retryAfterMs);

    // The daily limit resets at 00:00 UTC (documented, and what the server's Retry-After counts down
    // to). Only a daily 429 known by its Retry-After alone pauses for that long, at most a day.
    const until =
      bodyKnows || retryAfterMs === undefined || retryAfterMs > 86_400_000
        ? nextUtcMidnight(now)
        : now + retryAfterMs;
    pauses.set(this.pauseKey, until);
    throw new ProviderPausedError(pausedText(until), new Date(until).toISOString());
  }
}
