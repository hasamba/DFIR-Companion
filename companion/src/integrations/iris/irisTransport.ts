// HTTP for the DFIR-IRIS API, shared by the v2.4 (irisApiLegacy.ts) and v3 (irisApiV3.ts) endpoints.
// Auth is an API key sent as a Bearer token. The transport is an injectable `fetchFn`, so it can be
// tested with no network, and a custom TLS trust can be supplied for a self-hosted IRIS.

import type { FetchFn } from "../../enrichment/provider.js";
import {
  readBoundedJsonOrEmpty,
  RESPONSE_SIZE_LIMITS,
  ResponseTooLargeError,
} from "../../providers/boundedResponse.js";
import { serverSetFetchError } from "../tlsTrustHint.js";

export interface IrisClientOptions {
  baseUrl: string; // e.g. https://iris.example.org
  apiKey: string; // IRIS API key (My profile > API Key)
  fetchFn?: FetchFn; // injectable transport (tests pass a mock; TLS-custom in prod)
  timeoutMs?: number; // per-request timeout (default 30s)
}

export type IrisMethod = "GET" | "POST" | "PUT" | "DELETE";

export interface IrisRequestOptions {
  cid?: number;
  body?: unknown;
}

interface Envelope<T = unknown> {
  status?: string;
  message?: string;
  data?: T;
}

export class IrisApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly kind: "auth" | "permission" | "notfound" | "http" | "api",
  ) {
    super(message);
    this.name = "IrisApiError";
  }
}

/** The rows of a list answer; an answer without them is an error, never an empty list. */
export function rowsOf(rows: unknown, path: string): Record<string, unknown>[] {
  if (!Array.isArray(rows))
    throw new IrisApiError(
      `IRIS answered without a list on ${path} — retry once IRIS is healthy`,
      200,
      "http",
    );
  return rows as Record<string, unknown>[];
}

export const tooManyPages = (what: string): IrisApiError =>
  new IrisApiError(`IRIS returned too many pages for ${what}`, 200, "api");

export class IrisTransport {
  private readonly fetchFn: FetchFn;
  private readonly base: string;
  private readonly timeoutMs: number;

  constructor(private readonly opts: IrisClientOptions) {
    this.fetchFn = opts.fetchFn ?? fetch;
    this.base = opts.baseUrl.replace(/\/+$/, "");
    this.timeoutMs = opts.timeoutMs ?? 30_000;
  }

  // One call, answered as the parsed body. IRIS errors arrive as an HTTP status on both versions.
  private async send<T>(method: IrisMethod, path: string, opts: IrisRequestOptions): Promise<T> {
    const url = new URL(this.base + path);
    if (opts.cid !== undefined) url.searchParams.set("cid", String(opts.cid));
    let res: Response;
    try {
      res = await this.fetchFn(url.toString(), {
        method,
        headers: {
          Authorization: `Bearer ${this.opts.apiKey}`,
          Accept: "application/json",
          ...(opts.body !== undefined ? { "content-type": "application/json" } : {}),
        },
        body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (err) {
      // Same cause unwrapping and certificate hint as Timesketch; built from a server set only.
      throw new IrisApiError(`IRIS request failed: ${serverSetFetchError(err, "IRIS")}`, 0, "http");
    }
    if (res.status === 401)
      throw new IrisApiError("IRIS auth failed (check the IRIS API key in this server set)", 401, "auth");
    if (res.status === 403)
      throw new IrisApiError("IRIS permission denied for this API key", 403, "permission");
    if (res.status === 404) throw new IrisApiError(`IRIS endpoint not found: ${path}`, 404, "notfound");
    if (!res.ok) throw new IrisApiError(`IRIS HTTP ${res.status} on ${path}`, res.status, "http");

    // An empty body is fine; a non-JSON one (a login/proxy/maintenance page answering 200) is an
    // error, never an empty success (#3900, as Jira/ServiceNow in #3885).
    try {
      return await readBoundedJsonOrEmpty<T>(res, {
        maxBytes: RESPONSE_SIZE_LIMITS.json,
        context: "IRIS",
      });
    } catch (err) {
      if (err instanceof ResponseTooLargeError) throw err;
      throw new IrisApiError(
        `${(err as Error).message} on ${path} — retry once IRIS is healthy`,
        res.status,
        "http",
      );
    }
  }

  // Legacy (v2.4) answers: { status, message, data }.
  async requestEnvelope<T>(method: IrisMethod, path: string, opts: IrisRequestOptions = {}): Promise<T> {
    const json = await this.send<Envelope<T>>(method, path, opts);
    if (json.status && json.status !== "success") {
      throw new IrisApiError(`IRIS error on ${path}: ${json.message ?? "unknown"}`, 200, "api");
    }
    return (json.data ?? (json as unknown)) as T;
  }

  // v3 answers: the object itself, no envelope.
  requestBare<T>(method: IrisMethod, path: string, opts: IrisRequestOptions = {}): Promise<T> {
    return this.send<T>(method, path, opts);
  }
}
