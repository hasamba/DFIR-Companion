import { isAnonToken, type AnonTokenCategory, type CustomEntity } from "./anonymize.js";
import { isStructuralNonPerson } from "./presidioPersonFilter.js";

// Optional Presidio layer. Presidio runs AFTER the local anonymizer, on already-masked text, so
// it only ever sees scrubbed data and reports only what the regex layer missed — principally
// people's names, which no regex can find. Findings are injected as custom entities and minted by
// the same assign() the rest of the anonymizer uses, so restoreDeep() un-masks them for free.
//
// The container is the ANALYST's to run. Nothing here starts, stops or manages it.

export interface PresidioFinding {
  value: string;
  entityType: string;
  score: number;
}

/** Injectable so tests never open a socket, mirroring OcrRunner in ocrRedact.ts. */
export interface PresidioClient {
  analyze(text: string): Promise<PresidioFinding[]>;
}

/** The optional layer as wired at startup. */
export interface PresidioLayer {
  client: PresidioClient;
  /** Carried for the messages only. */
  url: string;
  minScore: number;
  /** #4168: the short-budget client a run checks the analyzer with before it starts. Absent → no check. */
  healthClient?: PresidioClient;
  /** TEST-ONLY: the wait before that check's second try. Absent → PRESIDIO_PREFLIGHT_RETRY_MS. */
  healthRetryMs?: number;
}

// A STRICT allow-list with no catch-all. DATE_TIME is the reason this is an allow-list rather
// than a deny-list: Presidio flags timestamps as PII, and a DFIR timeline is almost entirely
// timestamps — mapping it would tokenize every event time in the case. LOCATION, URL and NRP are
// similarly destructive here. Anything absent from this table is DROPPED, never swept into OTHER.
const ENTITY_MAP: Readonly<Record<string, AnonTokenCategory>> = {
  PERSON: "PERSON",
  CREDIT_CARD: "CARD",
  PHONE_NUMBER: "PHONE",
  EMAIL_ADDRESS: "EMAIL",
  IBAN_CODE: "OTHER",
  // National identifiers, all folded into NATID.
  US_SSN: "NATID",
  IL_ID: "NATID",
  UK_NINO: "NATID",
  ES_NIF: "NATID",
  IT_FISCAL_CODE: "NATID",
  AU_TFN: "NATID",
  SG_NRIC_FIN: "NATID",
};

/** Sample text for the Settings "Test connection" button. Entirely synthetic. */
export const PRESIDIO_SAMPLE_TEXT =
  "Jane Doe called +972501234567 from jane.doe@example.com about card 4111111111111111.";

/**
 * The budget of a liveness question — Settings' two probes and the check before a run (#4168) — as
 * against the 60 s one real scan gets: nobody should wait a minute to learn whether it is up.
 */
export const PRESIDIO_HEALTH_TIMEOUT_MS = 5_000;

export const DEFAULT_PRESIDIO_MIN_SCORE = 0.6;

/**
 * Per-REQUEST budget for one /analyze call, not for a whole scan (a scan is chunked, and every
 * chunk gets a fresh budget).
 *
 * The old value was 10s, and what it failed to account for was QUEUEING, not raw analyzer speed.
 * The official image runs a SINGLE worker (WORKERS=1), so concurrent scans serialize and a request
 * spends most of its budget waiting for the ones ahead of it. Measured on the reference container:
 * a 50k-char chunk takes ~1.7s alone, and ~9.6s when five other scans are in flight — the same
 * request, 5.8x slower, landing right on the old 10s edge.
 *
 * That edge is where it turned into a collapse, because ABORTING A FETCH DOES NOT CANCEL THE
 * SERVER-SIDE WORK. Presidio keeps chewing on an abandoned request, so each retry queued behind
 * work nobody was waiting for any more, and the next attempt was slower than the last: four
 * attempts, four aborts, and — since this layer fails CLOSED — the whole AI stack down while the
 * container sat there healthy and idle-fast.
 *
 * 60s is ~6x the measured contended case and ~30x the idle one. Raise it with
 * DFIR_PRESIDIO_TIMEOUT_MS for a slow box or an analyzer shared between analysts; giving the
 * container more workers addresses the same problem from the other end.
 */
export const DEFAULT_PRESIDIO_TIMEOUT_MS = 60_000;

/**
 * The largest delay setTimeout can actually hold. Node stores it in a 32-bit signed int, and a
 * larger value does NOT mean "wait longer" — it warns (TimeoutOverflowWarning) and silently uses
 * 1ms, so the request aborts almost immediately. That is the exact opposite of what someone typing
 * a huge number is asking for, and it fails in the direction that breaks the product.
 */
const MAX_TIMER_MS = 2_147_483_647;

/**
 * Resolve DFIR_PRESIDIO_TIMEOUT_MS into a per-request budget, on the same terms as
 * resolvePresidioMinScore: an empty string (a compose file interpolating an unset variable) falls
 * back to the default rather than becoming `Number("")` → 0, which as a timeout would abort every
 * request before it started. Non-finite and non-positive values fall back too — a zero or negative
 * budget cannot express "wait less", only "always fail".
 *
 * Clamped at the top to MAX_TIMER_MS. An earlier version of this function deliberately refused to
 * clamp, on the reasoning that capping a long scan would reintroduce the very bug this setting
 * exists to fix. That reasoning was backwards: past the 32-bit ceiling setTimeout drops to 1ms, so
 * NOT clamping is what reintroduces it — and far more sharply, since every scan then fails at once.
 */
export function resolvePresidioTimeoutMs(raw: string | undefined): number {
  const trimmed = (raw ?? "").trim();
  if (!trimmed) return DEFAULT_PRESIDIO_TIMEOUT_MS;
  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed) || parsed <= 0) return DEFAULT_PRESIDIO_TIMEOUT_MS;
  return Math.min(parsed, MAX_TIMER_MS);
}

/**
 * Resolve DFIR_PRESIDIO_MIN_SCORE into a usable threshold. Trims first and falls back to the
 * default on an EMPTY string, not just `undefined` — a compose file that interpolates an unset
 * variable (`DFIR_PRESIDIO_MIN_SCORE=${SOME_UNSET_VAR}`) hands the process an empty string, and
 * `Number("")` is `0`, which is finite. Treating that as "confidence threshold zero" would gate
 * the case on every finding of any score, however low. Also clamps to [0, 1]: Presidio scores are
 * a 0-1 confidence, so a value outside that range (typo, stray percentage) is nonsensical rather
 * than merely permissive/strict, and is clamped rather than silently accepted.
 */
export function resolvePresidioMinScore(raw: string | undefined): number {
  const trimmed = (raw ?? "").trim();
  if (!trimmed) return DEFAULT_PRESIDIO_MIN_SCORE;
  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed)) return DEFAULT_PRESIDIO_MIN_SCORE;
  return Math.min(1, Math.max(0, parsed));
}

/**
 * Filter and map raw Presidio findings into anonymizer custom entities.
 * Drops: below-threshold scores, unlisted entity types, blank values, anything that fired on
 * an anonymization token (Presidio's NER can tag ANON_USER_1 as a PERSON or ORG), and PERSON hits
 * whose shape no name takes — tool names, timestamps, flags, file names, ATT&CK ids (#1799).
 *
 * The one mapping point for the call-time gate AND presidioPreScan, so both see the same list.
 */
export function mapFindings(findings: PresidioFinding[], minScore: number): CustomEntity[] {
  const out: CustomEntity[] = [];
  const seen = new Set<string>();
  for (const f of findings) {
    if (!Number.isFinite(f.score) || f.score < minScore) continue;
    const category = ENTITY_MAP[f.entityType];
    if (!category) continue;
    const value = (f.value ?? "").trim();
    if (!value) continue;
    if (isAnonToken(value)) continue;
    if (category === "PERSON" && isStructuralNonPerson(value)) continue;
    const key = `${category}:${value.toLowerCase()}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ value, category });
  }
  return out;
}

/**
 * A scan that produced NO RESPONSE within the budget. Its own type because a silent request and a
 * refused connection need opposite advice — "start the container" is wrong and costly when the
 * container is up and merely busy — and a message string is too weak a thing to branch on.
 *
 * Deliberately says "no response", not "Presidio is running". The client cannot tell a busy
 * analyzer from a connect that is hanging: a dropped SYN, a black-holing firewall or a wrong port
 * all trip this same timer having never reached Presidio at all. Asserting the host is up on that
 * evidence would rebuild the misdirection this class exists to prevent, just pointing the other way.
 */
export class PresidioTimeoutError extends Error {
  constructor(
    readonly timeoutMs: number,
    readonly chars: number,
  ) {
    super(`no response within ${timeoutMs}ms while scanning ${chars} characters`);
    this.name = "PresidioTimeoutError";
  }
}

/**
 * A Presidio scan that could not complete, as surfaced to the AI-call layer. `timedOut` is what the
 * retry policy reads: a scan that ran out of budget must NOT be retried (see retry.ts), because an
 * aborted request keeps running inside the analyzer and the retry only queues behind it.
 */
export class PresidioScanError extends Error {
  constructor(
    message: string,
    readonly timedOut: boolean,
  ) {
    super(message);
    this.name = "PresidioScanError";
  }
}

/** Thrown by the pipeline when Presidio surfaces values this case has not seen before. The route
 *  layer turns this into HTTP 409 so the dashboard can render an approval panel. */
export class PresidioApprovalRequired extends Error {
  constructor(public readonly findings: CustomEntity[]) {
    super(`Presidio found ${findings.length} new PII value(s) awaiting approval`);
    this.name = "PresidioApprovalRequired";
  }
}

/** Real client. Presidio's /analyze returns OFFSETS, not text, so values are sliced here. */
export class HttpPresidioClient implements PresidioClient {
  constructor(
    private readonly baseUrl: string,
    private readonly timeoutMs = DEFAULT_PRESIDIO_TIMEOUT_MS,
  ) {}

  async analyze(text: string): Promise<PresidioFinding[]> {
    const controller = new AbortController();
    // A bare abort() rejects the fetch with DOMException "This operation was aborted", which reads
    // as a dead container and says nothing about the budget that ran out — it cost a real debugging
    // session chasing a Presidio that was up and healthy the whole time. Abort with an explicit
    // reason instead: undici rejects with whatever is passed here, so the caller gets a typed
    // PresidioTimeoutError it can give the right advice for.
    const timer = setTimeout(
      () => controller.abort(new PresidioTimeoutError(this.timeoutMs, text.length)),
      this.timeoutMs,
    );
    try {
      const res = await fetch(`${this.baseUrl.replace(/\/+$/, "")}/analyze`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ text, language: "en" }),
        signal: controller.signal,
        // #3136: never follow a redirect. fetch's default re-sends this POST body on 307/308, which
        // would carry masked prompt text to a host nobody configured (and Diagnostics would not know).
        redirect: "manual",
      });
      if (res.status >= 300 && res.status < 400) {
        // Manual mode leaves the body with us: release the socket now, not when the redirect ends.
        await res.body?.cancel().catch(() => undefined);
        throw new Error(
          `/analyze answered with a redirect (HTTP ${res.status}); redirects are not followed — ` +
            `set DFIR_PRESIDIO_URL to the analyzer's final address`,
        );
      }
      if (!res.ok) throw new Error(`/analyze returned HTTP ${res.status}`);
      const raw: unknown = await res.json();
      if (!Array.isArray(raw)) throw new Error("/analyze returned a non-array response");
      return raw.flatMap((item) => {
        const r = item as { entity_type?: unknown; start?: unknown; end?: unknown; score?: unknown };
        if (typeof r.entity_type !== "string" || typeof r.start !== "number" || typeof r.end !== "number")
          return [];
        return [
          {
            entityType: r.entity_type,
            value: text.slice(r.start, r.end),
            score: typeof r.score === "number" ? r.score : 0,
          },
        ];
      });
    } finally {
      clearTimeout(timer);
    }
  }
}
