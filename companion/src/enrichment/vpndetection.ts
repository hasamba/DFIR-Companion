import { createHash } from "node:crypto";
import { isIP } from "node:net";
import {
  ProviderPausedError,
  RateLimitError,
  parseRetryAfterMs,
  type EnrichmentProvider,
  type EnrichmentResult,
  type FetchFn,
  type IocKind,
} from "./provider.js";
import { readBoundedJson, RESPONSE_SIZE_LIMITS } from "../providers/boundedResponse.js";

// VPNDetection: whether an IP address is a VPN, a Tor node or a privacy relay (#4040).
//
// API: GET https://api.vpndetection.io/<ip>, the key as a Bearer header
//   200 → { is_vpn, is_tor, is_relay, ... }
//   429 with Retry-After → a short rate limit; 429 without it → the monthly quota is used
//   GET https://api.vpndetection.io/api/v1/entitlement → { usage: { requests, hard_limit, window_end } }:
//   when the quota resets. It carries no address and costs no lookup.
// VPNDetection keeps each looked-up address with its time, key and organization for 13 months.
//
// What a result may claim: context only, always verdict "unknown". The flags describe the address on the
// day of the lookup, not at the time of the incident, so the text names that day. It goes in `score`, never
// in `tags`. All three flags false is "nothing found"; a flag that is missing or not a boolean is an error.
export interface VpnDetectionOptions {
  apiKey: string;
  fetchFn?: FetchFn;
  timeoutMs?: number;
  now?: () => number; // injected ms clock
}

const BASE = "https://api.vpndetection.io";
const VALIDITY_MS = 24 * 3_600_000; // the data is rebuilt daily
const QUOTA_RECHECK_MS = 3_600_000; // how often a paused provider asks Entitlement again
const FLAGS = [
  ["is_vpn", "VPN"],
  ["is_tor", "Tor"],
  ["is_relay", "relay"],
] as const;
// Printable ASCII, no spaces: fetch rejects anything else and quotes the header, key included, in its error.
const KEY_PATTERN = /^[\x21-\x7e]+$/;

// `until` is the end of the quota window; undefined while Entitlement has not said.
interface Pause {
  until?: number;
  recheckAt: number;
}

// By key fingerprint, kept at module level so a provider rebuilt by a settings reload stays paused.
const pauses = new Map<string, Pause>();

function obj(v: unknown): Record<string, unknown> {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function pausedError(pause: Pause): ProviderPausedError {
  return new ProviderPausedError(pausedText(pause), new Date(pause.until ?? pause.recheckAt).toISOString());
}

function pausedText(pause: Pause): string {
  const resumes =
    pause.until === undefined
      ? "the reset time is not known yet"
      : `VPNDetection resumes at ${new Date(pause.until).toISOString().slice(0, 16).replace("T", " ")} UTC`;
  return `VPNDetection quota used: not checked, ${resumes}`;
}

export class VpnDetectionProvider implements EnrichmentProvider {
  readonly name = "VPNDetection";
  readonly scope = "external" as const;
  readonly refreshOnValidityEnd = true;
  // probe() sends nothing while the provider runs, so it must never read as "reachable". Only a paused
  // provider asks Entitlement again, at most once an hour.
  readonly probeSendsNoRequest = true;
  private readonly apiKey: string;
  private readonly fetchFn: FetchFn;
  private readonly now: () => number;
  private readonly pauseKey: string;

  constructor(private readonly opts: VpnDetectionOptions) {
    const key = opts.apiKey.trim();
    this.apiKey = KEY_PATTERN.test(key) ? key : "";
    this.fetchFn = opts.fetchFn ?? fetch;
    this.now = opts.now ?? (() => Date.now());
    this.pauseKey = createHash("sha256").update(this.apiKey).digest("hex").slice(0, 16);
  }

  /** Forget every pause (tests). */
  static clearPauses(): void {
    pauses.clear();
  }

  supports(kind: IocKind): boolean {
    return kind === "ip";
  }

  private pause(): Pause | undefined {
    const pause = pauses.get(this.pauseKey);
    if (pause?.until !== undefined && this.now() >= pause.until) {
      pauses.delete(this.pauseKey);
      return undefined;
    }
    return pause;
  }

  pausedReason(): string | undefined {
    const pause = this.pause();
    return pause && pausedText(pause);
  }

  // DOWN while the quota is used, so the health poller resumes the waiting cases once it has reset. The
  // hourly question covers an Entitlement that did not answer, and a plan changed before the window ends.
  async probe(): Promise<void> {
    const pause = this.pause();
    if (!pause) return;
    if (this.now() >= pause.recheckAt) {
      const next = await this.quotaPause();
      if (next === "open") {
        pauses.delete(this.pauseKey);
        return;
      }
      // An Entitlement that does not answer now does not erase the end it gave before.
      pauses.set(this.pauseKey, { ...next, until: next.until ?? pause.until });
    }
    throw pausedError(pauses.get(this.pauseKey) ?? pause);
  }

  async lookup(kind: IocKind, value: string): Promise<EnrichmentResult | null> {
    const ip = value.trim();
    if (!this.supports(kind) || isIP(ip) === 0) return null;
    if (!this.apiKey) throw new Error("VPNDetection not checked: DFIR_VPNDETECTION_KEY is not valid");
    const pause = this.pause();
    if (pause) throw pausedError(pause);

    const res = await this.get(`/${ip}`);
    if (res.status === 429) return this.onLimit(res);
    if (res.status === 401 || res.status === 403)
      throw new Error(`VPNDetection refused the request (HTTP ${res.status}): check DFIR_VPNDETECTION_KEY`);
    if (!res.ok) throw new Error(`VPNDetection HTTP ${res.status}`);

    const json = await this.json(res);
    if (FLAGS.some(([flag]) => typeof json[flag] !== "boolean"))
      throw new Error("VPNDetection not checked: the answer lacks is_vpn, is_tor or is_relay");
    const found = FLAGS.filter(([flag]) => json[flag] === true).map(([, label]) => label);
    if (found.length === 0) return null;

    const checkedAt = this.now();
    const from = new Date(checkedAt).toISOString();
    return {
      source: this.name,
      verdict: "unknown",
      score: `VPNDetection reports: ${found.join(", ")} (checked ${from.slice(0, 10)})`,
      validity: { from, until: new Date(checkedAt + VALIDITY_MS).toISOString() },
    };
  }

  private async get(path: string): Promise<Response> {
    try {
      return await this.fetchFn(`${BASE}${path}`, {
        headers: {
          Accept: "application/json",
          "User-Agent": "DFIR-Companion",
          Authorization: `Bearer ${this.apiKey}`,
        },
        // A redirect would forward the key to another origin: it is an error instead.
        redirect: "error",
        signal: AbortSignal.timeout(this.opts.timeoutMs ?? 20_000),
      });
    } catch (err) {
      // Never pass a transport error's own text on: it can quote the request headers.
      const timedOut = err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError");
      throw new Error(
        timedOut
          ? "VPNDetection request timed out"
          : "VPNDetection request failed (network error or redirect)",
      );
    }
  }

  private async json(res: Response): Promise<Record<string, unknown>> {
    return obj(
      await readBoundedJson<unknown>(res, { maxBytes: RESPONSE_SIZE_LIMITS.json, context: this.name }),
    );
  }

  private async onLimit(res: Response): Promise<never> {
    const retryAfter = res.headers.get("retry-after");
    if (retryAfter !== null)
      throw new RateLimitError("VPNDetection rate limit", parseRetryAfterMs(retryAfter, this.now()));
    const next = await this.quotaPause();
    // A refused lookup with quota left is a window that has just rolled over: a short pause, never one to
    // the end of the new window.
    const pause: Pause = next === "open" ? { recheckAt: this.now() + QUOTA_RECHECK_MS } : next;
    pauses.set(this.pauseKey, pause);
    throw pausedError(pause);
  }

  // What Entitlement says of the quota: "open" when lookups are left, else how long to pause.
  private async quotaPause(): Promise<Pause | "open"> {
    const pause: Pause = { recheckAt: this.now() + QUOTA_RECHECK_MS };
    try {
      const res = await this.get("/api/v1/entitlement");
      if (!res.ok) return pause;
      const usage = obj((await this.json(res)).usage);
      const { requests, hard_limit: limit, window_end: end } = usage;
      if (limit === null || (typeof limit === "number" && typeof requests === "number" && requests < limit))
        return "open";
      const until = typeof end === "string" ? Date.parse(end) : NaN;
      return until > this.now() ? { ...pause, until } : pause;
    } catch {
      return pause;
    }
  }
}
