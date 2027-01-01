import type {
  CustomerExposureProvider,
  CustomerExposureResult,
  ExposureTargetType,
} from "../analysis/customerExposure.js";
import type { FetchFn } from "../enrichment/provider.js";
import { LeakCheckClient, type LeakCheckRecord } from "./leakcheck/leakcheckClient.js";
import { redactSecrets } from "./notify/secretRedact.js";
import { readBoundedJson, readBoundedText, RESPONSE_SIZE_LIMITS } from "../providers/boundedResponse.js";

function asArray(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}
function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null;
}
function str(v: unknown): string {
  return v === undefined || v === null ? "" : String(v);
}
function unique(values: string[]): string[] {
  return [...new Set(values.map((v) => v.trim()).filter(Boolean))];
}

function secretPresent(record: Record<string, unknown>): boolean {
  return [
    "password",
    "passwords",
    "hash",
    "hashed_password",
    "credential",
    "credentials",
    "credential_status",
  ].some((k) => String(record[k] ?? "").trim().length > 0);
}

export interface LeakCheckExposureOptions {
  apiKey: string;
  fetchFn?: FetchFn;
  timeoutMs?: number;
  baseUrl?: string;
  domainLimit?: number;
}

export class LeakCheckExposureProvider implements CustomerExposureProvider {
  readonly name = "LeakCheck";
  private readonly client: LeakCheckClient;
  private readonly domainLimit: number;

  constructor(opts: LeakCheckExposureOptions) {
    this.client = new LeakCheckClient(opts);
    this.domainLimit = opts.domainLimit ?? 1000;
  }

  private map(
    targetType: ExposureTargetType,
    target: string,
    rows: LeakCheckRecord[],
  ): CustomerExposureResult[] {
    return rows.map((row) => {
      const record = row as Record<string, unknown>;
      return {
        provider: this.name,
        targetType,
        target,
        email: str(row.email) || undefined,
        username: str(row.username) || undefined,
        breach: str(row.source?.name) || "LeakCheck result",
        breachDate: str(row.source?.breach_date) || undefined,
        exposedData: unique(asArray(row.fields).map(str)),
        secretPresent: secretPresent(record),
      };
    });
  }

  async lookupEmail(email: string): Promise<CustomerExposureResult[]> {
    const r = await this.client.queryEmail(email);
    return this.map("email", email, r.result);
  }

  async lookupDomain(domain: string): Promise<CustomerExposureResult[]> {
    const r = await this.client.queryDomain(domain, this.domainLimit);
    return this.map("domain", domain, r.result);
  }
}

export interface HaveIBeenPwnedOptions {
  apiKey: string;
  userAgent?: string;
  fetchFn?: FetchFn;
  timeoutMs?: number;
  baseUrl?: string;
}

export class HaveIBeenPwnedExposureProvider implements CustomerExposureProvider {
  readonly name = "Have I Been Pwned";
  private readonly fetchFn: FetchFn;
  private readonly base: string;
  private readonly timeoutMs: number;
  private readonly userAgent: string;

  constructor(private readonly opts: HaveIBeenPwnedOptions) {
    this.fetchFn = opts.fetchFn ?? fetch;
    this.base = (opts.baseUrl ?? "https://haveibeenpwned.com/api/v3").replace(/\/+$/, "");
    this.timeoutMs = opts.timeoutMs ?? 20_000;
    this.userAgent = opts.userAgent || "DFIR Companion";
  }

  private async get(path: string): Promise<unknown> {
    const res = await this.fetchFn(`${this.base}${path}`, {
      headers: {
        "hibp-api-key": this.opts.apiKey,
        "user-agent": this.userAgent,
        accept: "application/json",
      },
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (res.status === 404) return [];
    if (res.status === 401 || res.status === 403)
      throw new Error("HIBP auth failed or domain is not verified for this account");
    if (res.status === 429) throw new Error("HIBP rate limit");
    if (!res.ok) throw new Error(`HIBP HTTP ${res.status}`);
    return readBoundedJson(res, { maxBytes: RESPONSE_SIZE_LIMITS.json, context: "HIBP" });
  }

  async lookupEmail(email: string): Promise<CustomerExposureResult[]> {
    const json = await this.get(`/breachedAccount/${encodeURIComponent(email)}?truncateResponse=false`);
    return asArray(json)
      .filter(isObject)
      .map((b) => {
        const dataClasses = asArray(b.DataClasses).map(str).filter(Boolean);
        return {
          provider: this.name,
          targetType: "email",
          target: email,
          email,
          breach: str(b.Name || b.Title) || "HIBP breach",
          breachDate: str(b.BreachDate) || undefined,
          exposedData: dataClasses,
          secretPresent: dataClasses.some((c) => /password|credential/i.test(c)),
        };
      });
  }

  async lookupDomain(domain: string): Promise<CustomerExposureResult[]> {
    const json = await this.get(`/breachedDomain/${encodeURIComponent(domain)}`);
    if (!isObject(json)) return [];
    const out: CustomerExposureResult[] = [];
    for (const [alias, breaches] of Object.entries(json)) {
      for (const breach of asArray(breaches).map(str).filter(Boolean)) {
        out.push({
          provider: this.name,
          targetType: "domain",
          target: domain,
          email: `${alias}@${domain}`,
          breach,
        });
      }
    }
    return out;
  }
}

export interface DeHashedOptions {
  apiKey: string;
  fetchFn?: FetchFn;
  timeoutMs?: number;
  baseUrl?: string;
}

export class DeHashedExposureProvider implements CustomerExposureProvider {
  readonly name = "DeHashed";
  private readonly fetchFn: FetchFn;
  private readonly base: string;
  private readonly timeoutMs: number;

  constructor(private readonly opts: DeHashedOptions) {
    this.fetchFn = opts.fetchFn ?? fetch;
    this.base = (opts.baseUrl ?? "https://api.dehashed.com/v2").replace(/\/+$/, "");
    this.timeoutMs = opts.timeoutMs ?? 20_000;
  }

  private async search(
    query: string,
    targetType: ExposureTargetType,
    target: string,
  ): Promise<CustomerExposureResult[]> {
    const res = await this.fetchFn(`${this.base}/search`, {
      method: "POST",
      headers: {
        "DeHashed-Api-Key": this.opts.apiKey,
        "content-type": "application/json",
        accept: "application/json",
      },
      body: JSON.stringify({ query, page: 1, size: 100, regex: false, wildcard: false, de_dupe: false }),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (res.status === 401 || res.status === 403) {
      const body = await readBoundedText(res, {
        maxBytes: RESPONSE_SIZE_LIMITS.text,
        context: "DeHashed",
      }).catch(() => "");
      throw new Error(
        `DeHashed auth failed (${res.status})${body ? `: ${redactSecrets(body, [this.opts.apiKey]).slice(0, 200)}` : ""} — check DFIR_DEHASHED_KEY (v2 API key, sent as the DeHashed-Api-Key header)`,
      );
    }
    if (res.status === 429) throw new Error("DeHashed rate limit");
    if (res.status === 404) return [];
    if (!res.ok) throw new Error(`DeHashed HTTP ${res.status}`);
    const json = await readBoundedJson<Record<string, unknown>>(res, {
      maxBytes: RESPONSE_SIZE_LIMITS.json,
      context: "DeHashed",
    });
    const rows = asArray(json.entries ?? json.data ?? json.results).filter(isObject);
    return rows.map((row) => {
      const data = unique(
        asArray(row.fields)
          .map(str)
          .concat(
            ["email", "username", "phone", "address", "ip_address", "password", "hash"].filter(
              (k) => row[k] !== undefined,
            ),
          ),
      );
      return {
        provider: this.name,
        targetType,
        target,
        email: str(row.email) || undefined,
        username: str(row.username || row.name) || undefined,
        breach: str(row.database_name || row.source || row.breach || row.name) || "DeHashed result",
        breachDate: str(row.date || row.breach_date) || undefined,
        exposedData: data,
        sourceUrl: str(row.url) || undefined,
        secretPresent: secretPresent(row),
      };
    });
  }

  lookupEmail(email: string): Promise<CustomerExposureResult[]> {
    return this.search(`email:${email}`, "email", email);
  }

  lookupDomain(domain: string): Promise<CustomerExposureResult[]> {
    return this.search(`domain:${domain}`, "domain", domain);
  }
}

export interface ShodanExposureOptions {
  apiKey: string;
  fetchFn?: FetchFn;
  timeoutMs?: number;
  baseUrl?: string;
  maxMatches?: number;
}

// Shodan — internet attack-surface exposure (NOT credential leaks). For a customer DOMAIN it
// returns the org's internet-exposed hosts/services (open ports, products, known CVEs) via
// `hostname:<domain>` search. Shodan has no email lookup, so lookupEmail is a no-op.
export class ShodanExposureProvider implements CustomerExposureProvider {
  readonly name = "Shodan";
  private readonly fetchFn: FetchFn;
  private readonly base: string;
  private readonly timeoutMs: number;
  private readonly maxMatches: number;

  constructor(private readonly opts: ShodanExposureOptions) {
    this.fetchFn = opts.fetchFn ?? fetch;
    this.base = (opts.baseUrl ?? "https://api.shodan.io").replace(/\/+$/, "");
    this.timeoutMs = opts.timeoutMs ?? 20_000;
    this.maxMatches = opts.maxMatches ?? 50;
  }

  // Parameter kept (unused) so the concrete class matches the CustomerExposureProvider arity —
  // dropping it made `new ShodanExposureProvider(...).lookupEmail(addr)` a compile error for
  // anyone holding the class rather than the interface.
  async lookupEmail(_email: string): Promise<CustomerExposureResult[]> {
    return []; // Shodan maps exposed hosts/services, not email breaches
  }

  async lookupDomain(domain: string): Promise<CustomerExposureResult[]> {
    // Shodan accepts the key only as a query parameter; errorMessage() sinks redact it (#2208).
    const url =
      `${this.base}/shodan/host/search?key=${encodeURIComponent(this.opts.apiKey)}` +
      `&query=${encodeURIComponent(`hostname:${domain}`)}`;
    const res = await this.fetchFn(url, {
      headers: { accept: "application/json" },
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (res.status === 401 || res.status === 403)
      throw new Error("Shodan auth failed (check DFIR_SHODAN_KEY)");
    if (res.status === 429) throw new Error("Shodan rate limit / out of query credits");
    if (!res.ok) throw new Error(`Shodan HTTP ${res.status}`);
    const json = await readBoundedJson<{ matches?: unknown }>(res, {
      maxBytes: RESPONSE_SIZE_LIMITS.json,
      context: "Shodan",
    });
    return asArray(json.matches)
      .filter(isObject)
      .slice(0, this.maxMatches)
      .map((m) => {
        const ip = str(m.ip_str);
        const port = str(m.port);
        const transport = str(m.transport) || "tcp";
        const service =
          [str(m.product), str(m.version)].filter(Boolean).join(" ") || str(m.transport) || "service";
        const vulns = isObject(m.vulns) ? Object.keys(m.vulns) : asArray(m.vulns).map(str).filter(Boolean);
        const exposedData = unique([
          port ? `${port}/${transport}` : "",
          str(m.product),
          str(m.org),
          ...vulns.map((v) => `vuln:${v}`),
        ]);
        return {
          provider: this.name,
          targetType: "domain",
          target: domain,
          breach: `${ip}:${port} ${service}`.trim(),
          breachDate: str(m.timestamp) || undefined,
          exposedData,
          sourceUrl: ip ? `https://www.shodan.io/host/${encodeURIComponent(ip)}` : undefined,
          secretPresent: false, // exposed services/CVEs, not credentials (CVEs surface in exposedData)
        };
      });
  }
}
