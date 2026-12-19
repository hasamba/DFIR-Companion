import {
  Agent,
  fetch as undiciFetch,
  type Dispatcher,
  type RequestInit as UndiciRequestInit,
  type Response as UndiciResponse,
} from "undici";
import { isInternalTarget } from "../analysis/iocValue.js";
import { isGloballyRoutable } from "./publicAddress.js";
import {
  OutboundUrlBlockedError,
  assertLanAddresses,
  assertLanHostLiteral,
  resolveViaDns,
  type OutboundPolicy,
  type OutboundTlsOptions,
  type PinnedAddress,
} from "./outboundTargetPolicy.js";

export { OutboundUrlBlockedError, type OutboundPolicy, type OutboundTlsOptions, type PinnedAddress };

// Guarded outbound fetch for routes that take a URL from the caller (issue #760).
//
// PROBLEM. POST /kev/import-url handed req.body.url straight to fetch(). The route is global-admin
// gated, but "may administer the companion" is not "may make the companion connect to
// http://169.254.169.254/ and report what it found". Anything the host can reach — cloud instance
// credentials, an internal Grafana, a management port — was one request body away, and the reply
// came back through the route's error message.
//
// FIX. Four checks, all of which have to hold for every hop:
//   1. SCHEME. https:// only. http:// travels in the clear and is the spelling every SSRF payload
//      reaches for first; it needs the operator opt-in below.
//   2. LITERAL ADDRESS. isInternalTarget() (analysis/iocValue.ts) already classifies loopback,
//      RFC1918, CGNAT, link-local, 0.0.0.0, IPv6 unique-local/link-local and IPv4-mapped IPv6 in
//      both its spellings. Reused rather than re-derived, so this guard cannot drift from the one
//      the enrichment service uses.
//   3. RESOLVED ADDRESS, AGAINST DELEGATED SPACE. The literal check stops at the URL text, so a
//      hostname is still free to point wherever its owner likes — a cloud provider's metadata
//      alias, or an A record the attacker controls. Resolve it, and require every address to sit in
//      space IANA has actually delegated (see routes/publicAddress.ts). An allowlist, so a range
//      nobody thought of is refused by default rather than permitted: that is what 240.0.0.0/4,
//      198.18.0.0/15, NAT64, 3fff::/20 and the whole unallocated half of 2000::/3 each relied on.
//   4. PINNED CONNECTION. Checks 1-3 all describe a name. The socket is opened by a SECOND
//      resolution inside fetch, and a DNS record with a one-second TTL can answer differently in
//      each — public to the check, 169.254.169.254 to the connect. That is DNS rebinding, and it
//      defeats every name-based check ever written. So the connection is pinned: the request goes
//      out through an undici Agent whose lookup returns ONLY the addresses check 3 approved, which
//      means the socket cannot land anywhere else no matter what DNS says a millisecond later.
//      The whole approved set is handed over rather than one of it, so undici keeps its ordinary
//      address fallback and a dual-stack host stays reachable when only one family works here.
//      TLS is unaffected — only the address is overridden, so SNI and certificate verification
//      still run against the hostname, and an https:// URL still fails on a bad certificate.
//
// FAIL CLOSED ON RESOLUTION FAILURE. An earlier version of this module let an unresolvable host
// through unpinned, reasoning that a name which will not resolve here will not resolve for the
// fetch either. That reasoning is wrong, because WHO DECIDES the lookup fails is the attacker: the
// authoritative nameserver for their own domain can answer SERVFAIL to this query and 169.254.169.254
// to the one fetch makes a millisecond later. A failure was therefore a way to skip check 3 AND
// check 4 together, which is the whole hostname defence. So resolution failure — and an empty
// answer, which a resolver may return instead of throwing — is a refusal.
//
// The invariant that falls out, and the one to preserve when editing this file: OUTSIDE the
// operator opt-in, a request is never sent without a pin. `pins: null` means allowInternal, nothing
// else. The message names DNS as the cause so a genuine outage is not mistaken for a policy block.
//
// The deadline covers resolution too. A lookup takes no AbortSignal, so an earlier version left the
// one step whose duration the far side chooses outside the budget it advertised — see withDeadline.

// POLICY "lan" (issue #2146). For senders whose destination is normally on the LAN or this machine
// (notification webhooks; audit export in #2147), checks 1-3 are replaced by the "LAN yes,
// metadata no" rule in outboundTargetPolicy.ts: http: is allowed, private and loopback addresses are
// allowed, and only cloud-metadata and link-local targets are refused — as a literal and for every
// resolved address. Check 4, the pin, is unchanged: it is what makes the resolved-address check
// mean anything. `tls` merges a custom CA / verification setting into the SAME pinned Agent,
// because a second, TLS-only dispatcher would replace the pinned one and send unpinned.

export interface OutboundFetchOptions {
  /** Budget for the WHOLE redirect chain, not per hop. Default 30s. */
  timeoutMs?: number;
  /** Hops followed before giving up. Default 5. */
  maxRedirects?: number;
  /** Operator opt-in: permit http:// and private/loopback/link-local targets (an internal mirror).
   *  Disables EVERY address check, metadata included — a sender that only needs the LAN uses
   *  `policy: "lan"` instead. Takes precedence over `policy`. */
  allowInternal?: boolean;
  /** Which targets are acceptable. Default "public". See the module header. */
  policy?: OutboundPolicy;
  /** TLS trust for the pinned connection (custom CA, or verification off). */
  tls?: OutboundTlsOptions;
  /** Method, headers and body. Redirect mode, signal and dispatcher stay the guard's. */
  request?: Pick<RequestInit, "method" | "headers" | "body">;
  /** The caller's own abort signal, combined with the guard's deadline. */
  signal?: AbortSignal;
  /** Injected by tests so they never touch real DNS. Defaults to a DNS A/AAAA lookup. */
  resolveHost?: (host: string) => Promise<PinnedAddress[]>;
  /** Injected by tests. Defaults to undici's own fetch — see defaultFetch and GuardedFetch. */
  fetchImpl?: GuardedFetch;
  /** Injected by tests to observe what the connection was pinned to. Defaults to an undici Agent. */
  agentFactory?: (pins: PinnedAddress[], tls?: OutboundTlsOptions) => Dispatcher;
}

/**
 * The fetch fetchOutbound calls (#2268). Production passes undici's own fetch, which must come from
 * the same package as the pinned Agent (see defaultFetch), so `init` is undici's RequestInit — the
 * one that declares `dispatcher`. Test doubles may answer with a global Response, so the result is
 * EITHER class: read status/headers/body only, never instanceof-check it.
 */
export type GuardedFetch = (
  input: string | URL,
  init: UndiciRequestInit,
) => Promise<UndiciResponse | Response>;

export interface OutboundFetchResult {
  /** Typed as the global Response, but may be undici's class at runtime — see asResultResponse. */
  response: Response;
  /** The URL the bytes actually came from — the last hop, not necessarily the one asked for. */
  url: URL;
  /** Tears down the pinned connection. Call it once the body has been read, in a finally. */
  dispose: () => Promise<void>;
}

const REDIRECT_STATUS = new Set([301, 302, 303, 307, 308]);

// WHAT a followed redirect re-sends (#2269) is the guard's job as much as WHERE it goes. Fetch-spec
// rules: 303 (for anything but GET/HEAD) and POST on 301/302 become a bodiless GET with the body
// headers dropped; 307/308 and other 301/302 resend as-is. Each hop is built from the previous one,
// never from the caller's original request. A hop to ANOTHER ORIGIN is refused while the request
// still carries any caller header or a body: an API key is often a custom header, and a body can
// hold a credential too, so stripping a fixed list (Authorization, Cookie) would not be enough.
// A one-shot ReadableStream body cannot be resent on 307/308; no caller sends one.
type HopRequest = Readonly<{ method?: string; headers: Headers; body?: BodyInit | null }>;

const BODY_HEADERS = [
  "content-type",
  "content-length",
  "content-encoding",
  "content-language",
  "content-location",
];

function firstHopRequest(request: OutboundFetchOptions["request"]): HopRequest {
  return { method: request?.method, headers: new Headers(request?.headers), body: request?.body };
}

function nextHopRequest(prev: HopRequest, status: number): HopRequest {
  const method = (prev.method ?? "GET").toUpperCase();
  const toGet =
    (status === 303 && method !== "GET" && method !== "HEAD") ||
    ((status === 301 || status === 302) && method === "POST");
  if (!toGet) return { ...prev, headers: new Headers(prev.headers) };
  const headers = new Headers(prev.headers);
  for (const name of BODY_HEADERS) headers.delete(name);
  return { method: "GET", headers, body: undefined };
}

/**
 * Request-in boundary (#2268): one hop's request as undici's RequestInit. HopRequest is built from
 * the caller's global-typed `request`; the global and undici Headers/BodyInit declarations differ
 * only at the type level (their Blob/ReadableStream lib types), and at runtime they are the same
 * objects handed to the same fetch. This is the one place that difference is asserted away.
 */
function toUndiciHopInit(req: HopRequest, signal: AbortSignal): UndiciRequestInit {
  const sameObjects = req as unknown as Pick<UndiciRequestInit, "method" | "headers" | "body">;
  return { ...sameObjects, redirect: "manual", signal };
}

/**
 * Response-out boundary (#2268): the public result keeps the global Response type so every caller's
 * status/headers/body reads compile unchanged. With the default fetch it is undici's class, NOT the
 * global one (pinned by tests/server/outboundFetchRealStack.test.ts), so never instanceof-check it.
 */
function asResultResponse(response: UndiciResponse | Response): Response {
  return response as Response;
}

function assertCrossOriginHopCarriesNothing(req: HopRequest, from: URL, to: URL): void {
  if (from.origin === to.origin) return;
  const hasHeaders = [...req.headers.keys()].length > 0;
  const hasBody = req.body !== undefined && req.body !== null;
  if (!hasHeaders && !hasBody) return;
  throw new OutboundUrlBlockedError(
    `the redirect from ${from.origin} to another origin (${to.origin}) is not followed while the request carries headers or a body`,
  );
}

const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_REDIRECTS = 5;

// The address test lives in routes/publicAddress.ts: an ALLOWLIST of the space IANA has delegated,
// because every denylist shape this was tried in permitted some range nobody had thought of. See
// that module's header for why it is a table rather than a chain of conditions.

/**
 * A net.connect-shaped lookup that ignores the hostname and answers with the addresses this
 * request was approved for.
 *
 * ALL of them, not just one. Every address in the set has already been checked, so handing over
 * the whole set keeps the guarantee identical while leaving undici its ordinary address fallback:
 * a dual-stack feed whose AAAA record sorts first would otherwise fail outright on an IPv4-only
 * deployment, even though its A record was checked and reachable.
 *
 * Both call shapes are handled: undici asks with `{ all: true }` on the happy-eyeballs path and
 * without it elsewhere, and answering the wrong shape makes the connect throw rather than fail
 * closed. The single-answer shape can only carry the first address; that is undici's constraint,
 * not a choice here.
 *
 * The answer is always delivered on a later tick, like Node's own dns.lookup (#3877). Answering
 * inside the connect() call lets a synchronous connect failure (offline, no route, firewalled)
 * destroy the socket before undici attaches its error listener, and that error then escapes as an
 * uncaughtException that exits the server instead of rejecting the fetch.
 */
export type PinnedLookupCallback = (
  err: NodeJS.ErrnoException | null,
  address: string | PinnedAddress[],
  family?: number,
) => void;

export function pinnedLookup(
  pins: PinnedAddress[],
): (hostname: string, options: { all?: boolean }, callback: PinnedLookupCallback) => void {
  return (_hostname, options, callback) => {
    if (options?.all) {
      const all = pins.map((p) => ({ address: p.address, family: p.family }));
      process.nextTick(() => callback(null, all));
      return;
    }
    const [first] = pins;
    process.nextTick(() => callback(null, first.address, first.family));
  };
}

// The pinned Agent comes from the npm `undici` package, so the fetch that carries it must come from
// the SAME package. Node's global fetch runs its own bundled undici (v6 in Node 22), and that older
// copy rejects a newer Agent with "invalid onRequestStart method" — which broke every guarded
// download until tests/server/outboundFetchRealStack.test.ts pinned the pairing.
const defaultFetch: GuardedFetch = undiciFetch;

function defaultAgent(pins: PinnedAddress[], tls?: OutboundTlsOptions): Dispatcher {
  return new Agent({
    // ONE agent carries the pin AND the TLS trust; only the address is overridden.
    connect: { ...(tls ?? {}), lookup: pinnedLookup(pins) },
    // One-shot fetch, not a pool: do not hold the socket open for a reuse that never comes.
    keepAliveTimeout: 1,
    keepAliveMaxTimeout: 1,
  });
}

/**
 * Races `work` against the chain's deadline.
 *
 * DNS resolution is not cancellable — `dns.promises.lookup` takes no signal — so a stalled lookup
 * would sit outside the AbortSignal that bounds the fetches and hold the request open past the
 * budget the caller asked for. Whoever runs the authoritative server for the name decides how long
 * that is. Racing does not stop the lookup, which runs to completion in the background and is then
 * discarded; it stops the REQUEST waiting on it, which is what the budget is about.
 */
async function withDeadline<T>(work: Promise<T>, signal: AbortSignal, what: string): Promise<T> {
  if (signal.aborted) throw new OutboundUrlBlockedError(`${what} exceeded the time budget`);
  let onAbort: (() => void) | undefined;
  try {
    return await Promise.race([
      work,
      new Promise<never>((_resolve, reject) => {
        onAbort = () => reject(new OutboundUrlBlockedError(`${what} exceeded the time budget`));
        signal.addEventListener("abort", onAbort, { once: true });
      }),
    ]);
  } finally {
    // Every hop races against the SAME signal, so a listener left behind would accumulate.
    if (onAbort) signal.removeEventListener("abort", onAbort);
  }
}

/** The URL, and the addresses the connection may be pinned to. `pins` is null in exactly one case —
 *  the operator opted into internal targets — and fetchOutbound enforces that (see the header). */
interface ValidatedTarget {
  url: URL;
  pins: PinnedAddress[] | null;
}

async function validateAndResolve(
  raw: string,
  opts: OutboundFetchOptions,
  signal: AbortSignal,
): Promise<ValidatedTarget> {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new OutboundUrlBlockedError("not a valid absolute URL");
  }

  const scheme = parsed.protocol.toLowerCase();
  if (opts.policy === "lan" && opts.allowInternal !== true) return validateLan(parsed, scheme, opts, signal);
  const schemeOk = scheme === "https:" || (scheme === "http:" && opts.allowInternal === true);
  if (!schemeOk) {
    throw new OutboundUrlBlockedError(`the URL must use https: (got ${scheme})`);
  }
  // The operator has said this companion may talk to its own network, so there is nothing for the
  // address checks to decide and nothing to pin against.
  if (opts.allowInternal === true) return { url: parsed, pins: null };

  // Strip the brackets an IPv6 URL host carries — isInternalTarget classifies the address, not the
  // URL spelling of it.
  const host = parsed.hostname.replace(/^\[|\]$/g, "");
  // Three calls, because each covers a case the others do not: the url form handles the host inside
  // a URL, the bare form handles an address, and the domain form is the only one that recognises a
  // "*.localhost" subdomain.
  if (isInternalTarget(parsed.href, "url") || isInternalTarget(host) || isInternalTarget(host, "domain")) {
    throw new OutboundUrlBlockedError("the URL points at a loopback, private or link-local address");
  }

  const resolve = opts.resolveHost ?? resolveViaDns;
  let addresses: PinnedAddress[];
  try {
    // Under the SAME deadline as the fetches. A lookup takes no AbortSignal of its own, so without
    // this the documented whole-chain budget would not cover the one step whose duration the far
    // side chooses. A timeout here surfaces as OutboundUrlBlockedError, which the rethrow below
    // deliberately passes through rather than relabelling as a resolution failure.
    addresses = await withDeadline(resolve(host), signal, `resolving "${host}"`);
  } catch (err) {
    if (err instanceof OutboundUrlBlockedError) throw err;
    // Fail closed — see this module's header. The attacker picks when this happens.
    throw new OutboundUrlBlockedError(`the host "${host}" could not be resolved`);
  }
  // An empty answer is the same hole wearing a different hat: no address to check, none to pin to.
  if (addresses.length === 0) {
    throw new OutboundUrlBlockedError(`the host "${host}" could not be resolved`);
  }
  // The allowlist: EVERY address must be globally routable unicast. Checking every one, not just
  // the pinned one, keeps a host that answers with a mix of public and internal addresses from
  // being reachable at all — the pin would pick a safe one this time and a different one later.
  if (!addresses.every((a) => isGloballyRoutable(a.address))) {
    // Names the host the caller already gave us, never the address it pointed at.
    throw new OutboundUrlBlockedError(`the host "${host}" does not resolve to a public address`);
  }
  // Pin to the WHOLE checked set, not the first of it. Every address has passed the allowlist, so
  // handing over all of them costs nothing in guarantee and keeps undici's address fallback: a
  // host answering with both an A and an AAAA record stays reachable when only one family works
  // on this deployment. Non-empty — the empty case was refused above.
  return { url: parsed, pins: addresses };
}

/** policy "lan": http(s), any address except cloud-metadata and link-local, always pinned. */
async function validateLan(
  parsed: URL,
  scheme: string,
  opts: OutboundFetchOptions,
  signal: AbortSignal,
): Promise<ValidatedTarget> {
  if (scheme !== "https:" && scheme !== "http:") {
    throw new OutboundUrlBlockedError(`the URL must use http: or https: (got ${scheme})`);
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, "");
  assertLanHostLiteral(host);
  const resolve = opts.resolveHost ?? resolveViaDns;
  let addresses: PinnedAddress[];
  try {
    addresses = await withDeadline(resolve(host), signal, `resolving "${host}"`);
  } catch (err) {
    if (err instanceof OutboundUrlBlockedError) throw err;
    // Fail closed, as the public policy does — the attacker picks when this happens.
    throw new OutboundUrlBlockedError(`the host "${host}" could not be resolved`);
  }
  assertLanAddresses(host, addresses);
  return { url: parsed, pins: addresses };
}

/**
 * fetch() with every redirect hop re-checked AND its connection pinned to the address that was
 * checked. Redirects are followed by hand (`redirect: "manual"`) because the automatic follow does
 * the one thing this module exists to prevent: connect to an address nothing checked.
 *
 * The caller MUST call result.dispose() once it has finished reading the body.
 */
export async function fetchOutbound(
  raw: string,
  opts: OutboundFetchOptions = {},
): Promise<OutboundFetchResult> {
  const doFetch = opts.fetchImpl ?? defaultFetch;
  const makeAgent = opts.agentFactory ?? defaultAgent;
  const maxRedirects = opts.maxRedirects ?? DEFAULT_MAX_REDIRECTS;
  // ONE signal for the whole chain, and it covers the DNS lookups as well as the fetches. A fresh
  // AbortSignal.timeout() per hop would let five hops spend five times the budget the caller asked
  // for; a signal that reached only the fetches would leave the step whose duration the far side
  // controls — resolution — outside the budget entirely.
  const deadline = AbortSignal.timeout(opts.timeoutMs ?? DEFAULT_TIMEOUT_MS);
  const signal = opts.signal ? AbortSignal.any([deadline, opts.signal]) : deadline;

  const agents: Dispatcher[] = [];
  const dispose = async (): Promise<void> => {
    await Promise.all(agents.map((a) => Promise.resolve(a.close()).catch(() => {})));
  };

  try {
    let target = await validateAndResolve(raw, opts, signal);
    let hopRequest = firstHopRequest(opts.request);
    for (let hop = 0; ; hop += 1) {
      // This hop's method/headers/body (see nextHopRequest); redirect mode and signal are the guard's.
      const init = toUndiciHopInit(hopRequest, signal);
      if (target.pins) {
        const agent = makeAgent(target.pins, opts.tls);
        agents.push(agent);
        init.dispatcher = agent;
      } else if (opts.allowInternal !== true) {
        // The invariant from the module header, enforced rather than trusted: the ONLY reason to
        // send without a pin is the operator opt-in. If a future edit ever produces a null pin on
        // any other path, this refuses instead of quietly making an unchecked connection.
        throw new OutboundUrlBlockedError("the connection could not be pinned to a checked address");
      }
      const response = await doFetch(target.url, init);
      if (!REDIRECT_STATUS.has(response.status)) {
        return { response: asResultResponse(response), url: target.url, dispose };
      }

      const location = response.headers.get("location");
      // Tear the hop down rather than leaving its body to be drained or to sit on the connection.
      await response.body?.cancel().catch(() => {});
      if (maxRedirects === 0) {
        // A sender that never follows redirects (webhooks): the redirect itself is the failure.
        throw new OutboundUrlBlockedError(
          `the server answered with a redirect (HTTP ${response.status}), which is not followed`,
        );
      }
      if (!location) {
        throw new OutboundUrlBlockedError(`redirect (HTTP ${response.status}) carried no Location header`);
      }
      if (hop >= maxRedirects) {
        throw new OutboundUrlBlockedError(`more than ${maxRedirects} redirects`);
      }
      let next: URL;
      try {
        next = new URL(location, target.url);
      } catch {
        throw new OutboundUrlBlockedError("the redirect Location is not a valid URL");
      }
      const nextRequest = nextHopRequest(hopRequest, response.status);
      assertCrossOriginHopCarriesNothing(nextRequest, target.url, next);
      target = await validateAndResolve(next.toString(), opts, signal);
      hopRequest = nextRequest;
    }
  } catch (err) {
    // Nothing will read a body now, so the sockets opened on the way here are ours to close.
    await dispose();
    throw err;
  }
}
