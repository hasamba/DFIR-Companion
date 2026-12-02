import type { FetchFn } from "../../enrichment/provider.js";
import { readBoundedText, RESPONSE_SIZE_LIMITS } from "../../providers/boundedResponse.js";
import type { AuditDestination, AuditEvent, SyslogConfig } from "../../analysis/auditExport.js";
import {
  isMetadataOrLinkLocalHost,
  metadataTargetError,
  urlHostIsMetadataOrLinkLocal,
} from "../../analysis/metadataTarget.js";
import { createGuardedFetch, type GuardedFetchOptions } from "../../routes/outboundGuardedFetch.js";
import { formatSplunkHec, type AuditHttpRequest } from "./splunkHecFormat.js";
import { formatElasticBulk } from "./elasticBulkFormat.js";
import { formatSyslog } from "./syslogFormat.js";

// Send one batch to one destination (#929). Chooses the wire format AND the transport by type,
// which is the part #929's single "POST the batch" step could not do.
//
// Never throws: the caller advances a durable position only when `ok` is true, so a thrown error
// here would be indistinguishable from a send whose outcome we do not know. Every failure comes
// back as data.

export type SyslogSendFn = (lines: readonly string[], cfg: SyslogConfig) => Promise<void>;

export interface AuditTransport {
  fetchFn: FetchFn;
  syslogSend: SyslogSendFn;
  hostname: string;
  timeoutMs?: number;
}

export interface AuditSendResult {
  ok: boolean;
  sent: number;
  error?: string;
}

const DEFAULT_TIMEOUT_MS = 20_000;

/**
 * The fetch Splunk HEC and Elasticsearch sends go through in the server (#2147): the pinned
 * outbound guard in "lan" mode. A collector on the LAN or on this machine works; a cloud-metadata or
 * link-local target is refused for the URL and for every address its name resolves to, and the
 * connection goes to the checked address. Redirects are refused — a 307 would re-POST the audit
 * trail and its credential to wherever it points. DFIR_AUDIT_CA / _INSECURE ride in as `tls`, on
 * the guard's one pinned connection. The body cap is the same one postJson reads with, because an
 * Elasticsearch bulk answer for a full batch is far larger than the guard's 64 KiB default, and a
 * truncated one reads as "delivery unconfirmed" forever.
 */
export function createAuditHttpFetch(
  opts: Omit<GuardedFetchOptions, "policy" | "maxRedirects" | "allowInternal" | "maxBodyBytes"> = {},
): FetchFn {
  return createGuardedFetch({
    ...opts,
    policy: "lan",
    maxRedirects: 0,
    maxBodyBytes: RESPONSE_SIZE_LIMITS.text,
  });
}

/** The cloud-metadata / link-local refusal for a stored destination, or undefined. A destination
 *  saved before the save-time rule, or hand-edited into config.json, is caught here (#2147). */
function storedTargetError(destination: AuditDestination): string | undefined {
  const url = destination.splunk?.url ?? destination.elastic?.url;
  if (destination.type !== "syslog" && url && urlHostIsMetadataOrLinkLocal(url)) {
    return metadataTargetError(new URL(url).hostname);
  }
  const host = destination.syslog?.host;
  if (destination.type === "syslog" && host && isMetadataOrLinkLocalHost(host)) {
    return metadataTargetError(host);
  }
  return undefined;
}

function isRedirect(status: number): boolean {
  return status >= 300 && status < 400;
}

const REDACTED = "[redacted]";

/**
 * A bare secret shorter than this is not scrubbed on its own — a one-letter token would blank every
 * occurrence of that letter in an ordinary error message. The full header value (`Splunk t`) is
 * still scrubbed whatever its length, because the scheme prefix makes it specific.
 */
const MIN_BARE_SECRET_LENGTH = 8;

/** A string as it appears inside a JSON string literal — `"` and `\` escaped, quotes stripped. */
const jsonEscaped = (s: string): string => JSON.stringify(s).slice(1, -1);

/**
 * Every form the presented credential could come back in. The header value as sent, the bare
 * token after the scheme, and — for basic auth — the decoded `user:password` and the password
 * alone, because a proxy that echoes the request may echo it decoded. Each of those also in its
 * JSON-escaped spelling: the reflected body is usually JSON, and a password holding `"` or `\`
 * comes back rewritten, so a scrub that knows only the raw form walks past it.
 */
function credentialForms(headers: Record<string, string>): string[] {
  const forms: string[] = [];
  for (const [name, value] of Object.entries(headers)) {
    if (name.toLowerCase() !== "authorization") continue;
    const [scheme, ...rest] = value.split(" ");
    const token = rest.join(" ");
    forms.push(value);
    const bare = [token];
    if (scheme.toLowerCase() === "basic" && token) {
      const decoded = Buffer.from(token, "base64").toString();
      bare.push(decoded, decoded.slice(decoded.indexOf(":") + 1));
    }
    forms.push(...bare.filter((f) => f.length >= MIN_BARE_SECRET_LENGTH));
  }
  const withEscaped = forms.flatMap((f) => [f, jsonEscaped(f)]);
  // Longest first, so the header value goes before the token it contains.
  return [...new Set(withEscaped)].filter((f) => f.length > 0).sort((a, b) => b.length - a.length);
}

/**
 * Remove the credential we just presented from whatever the endpoint answered (#1000).
 *
 * The destination URL is operator-chosen but arbitrary: a debugging proxy, a misconfigured gateway
 * or a typosquatted collector answers with the request headers it received, and that body is about
 * to become an error string in the server log and a JSON response the dashboard renders. The route
 * that serves that response strips the token from the destination record; a body that carries it
 * back would undo that. The send code knows the secret it sent, so it scrubs it here, once, before
 * either reader of the body sees it.
 */
function scrubCredential(body: string, headers: Record<string, string>): string {
  return credentialForms(headers).reduce((acc, form) => acc.replaceAll(form, REDACTED), body);
}

/**
 * An error string that can be shown in the dashboard and written to the server log. The credential
 * is never in it: the request we built carries an Authorization header, and a naive
 * "failed to POST <request>" would put an HEC token into a log file and a browser response — and
 * the body passed here has already been through `scrubCredential`, so a reflected header cannot
 * bring it back in.
 */
function httpError(status: number, body: string): string {
  const detail = body.trim() ? `: ${body.trim().slice(0, 300)}` : "";
  return `HTTP ${status}${detail}`;
}

async function postJson(
  request: AuditHttpRequest,
  transport: AuditTransport,
): Promise<{ ok: boolean; status: number; body: string }> {
  const res = await transport.fetchFn(request.url, {
    method: "POST",
    headers: request.headers,
    body: request.body,
    signal: AbortSignal.timeout(transport.timeoutMs ?? DEFAULT_TIMEOUT_MS),
    // Never followed (#2147), whatever fetch is wired: the guard refuses one itself, and a plain
    // fetch hands the 3xx back here instead of re-POSTing the batch to the Location.
    redirect: "manual",
  });
  if (isRedirect(res.status)) {
    await res.body?.cancel().catch(() => {});
    throw new Error(`the server answered with a redirect (HTTP ${res.status}), which is not followed`);
  }
  const raw = await readBoundedText(res, {
    maxBytes: RESPONSE_SIZE_LIMITS.text,
    context: "audit export",
  }).catch(() => "");
  // Scrubbed before EITHER consumer sees it: the non-2xx `httpError` and the 2xx per-item reason in
  // `elasticDeliveryError` both quote this body.
  return { ok: res.ok, status: res.status, body: scrubCredential(raw, request.headers) };
}

/**
 * Read an Elasticsearch bulk response and decide whether it PROVES delivery.
 *
 * The bar is proof, not the absence of a complaint. Elasticsearch reports per-document acceptance
 * in the body, so a 2xx whose body cannot be read as a bulk response says nothing about what was
 * stored — and a reverse proxy answering `200` with an HTML error page is the ordinary shape of
 * that. Reading such a body as "no item errors" let the caller advance its durable position and
 * skip those records for good, which is the one failure an audit feed must not have. An
 * unreadable, item-less, or short response is therefore a failed send: the batch is re-sent, and
 * `create` with the entry id means a re-send cannot duplicate what did land.
 *
 * A 409 on a `create` is the exception that stays a success. It means the cluster already holds
 * that record — exactly what a retry of a batch whose response was lost looks like — and treating
 * the conflict as an error would stall the feed on the same batch forever.
 */
function elasticDeliveryError(body: string, expected: number): string | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return "bulk response was not readable JSON — delivery unconfirmed";
  }
  const doc = parsed as {
    errors?: boolean;
    items?: Array<Record<string, { status?: number; error?: { type?: string; reason?: string } }>>;
  };
  if (!Array.isArray(doc?.items)) {
    return "bulk response carried no items array — delivery unconfirmed";
  }
  if (doc.items.length !== expected) {
    return `bulk response acknowledged ${doc.items.length} of ${expected} record(s) — delivery unconfirmed`;
  }
  for (const item of doc.items) {
    // Exactly one outcome per item (#3192): an empty `{}` acknowledges nothing, and two outcomes
    // for one record is not a reply this exporter's request can produce.
    const outcomes = Object.values(item ?? {});
    if (outcomes.length !== 1) return "bulk item carried no single outcome — delivery unconfirmed";
    for (const outcome of outcomes) {
      const status = outcome?.status ?? 0;
      if (status === 409) continue; // already stored — see above
      if (outcome?.error) {
        const { type, reason } = outcome.error;
        return `${type ?? "item error"}${reason ? `: ${reason}` : ""}`;
      }
      // A create that neither errored nor returned a 2xx/409 status is not an acknowledgement.
      if (status < 200 || status >= 300) {
        return `bulk item returned status ${status} — delivery unconfirmed`;
      }
    }
  }
  return undefined;
}

/**
 * Read a Splunk HEC reply and decide whether it PROVES delivery (#3192) — the same bar as
 * `elasticDeliveryError`. HEC answers one `{"text":"Success","code":0}` per request whatever the
 * event count, so a 2xx without that code (a proxy's HTML page, an empty body, a busy code) is a
 * failed send: the position stays put and the batch is re-sent.
 */
function splunkDeliveryError(body: string): string | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return "HEC response was not readable JSON — delivery unconfirmed";
  }
  const doc = (parsed ?? {}) as { code?: unknown; text?: unknown };
  if (doc.code === 0) return undefined;
  const code = typeof doc.code === "number" || typeof doc.code === "string" ? String(doc.code) : "none";
  const text = typeof doc.text === "string" && doc.text ? `: ${doc.text}` : "";
  return `HEC answered code ${code}${text} — delivery unconfirmed`;
}

export async function sendAuditBatch(
  destination: AuditDestination,
  events: readonly AuditEvent[],
  transport: AuditTransport,
): Promise<AuditSendResult> {
  if (events.length === 0) return { ok: true, sent: 0 };
  const targetError = storedTargetError(destination);
  if (targetError) return { ok: false, sent: 0, error: targetError };

  try {
    if (destination.type === "splunk") {
      if (!destination.splunk) return { ok: false, sent: 0, error: "splunk destination not configured" };
      const { ok, status, body } = await postJson(formatSplunkHec(events, destination.splunk), transport);
      if (!ok) return { ok: false, sent: 0, error: httpError(status, body) };
      const deliveryError = splunkDeliveryError(body);
      if (deliveryError) return { ok: false, sent: 0, error: deliveryError };
      return { ok: true, sent: events.length };
    }

    if (destination.type === "elastic") {
      if (!destination.elastic) return { ok: false, sent: 0, error: "elastic destination not configured" };
      const { ok, status, body } = await postJson(formatElasticBulk(events, destination.elastic), transport);
      if (!ok) return { ok: false, sent: 0, error: httpError(status, body) };
      const deliveryError = elasticDeliveryError(body, events.length);
      if (deliveryError) return { ok: false, sent: 0, error: deliveryError };
      return { ok: true, sent: events.length };
    }

    if (!destination.syslog) return { ok: false, sent: 0, error: "syslog destination not configured" };
    const lines = formatSyslog(events, destination.syslog, transport.hostname);
    await transport.syslogSend(lines, destination.syslog);
    return { ok: true, sent: events.length };
  } catch (err) {
    return { ok: false, sent: 0, error: (err as Error).message };
  }
}
