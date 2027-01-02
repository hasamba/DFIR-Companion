import { readFile } from "node:fs/promises";
import { join } from "node:path";
import type { CaseStore } from "../storage/caseStore.js";
import { isNoiseDomain } from "./anonymize.js";
import { redactTextSecrets } from "./destinationFacts.js";
import type { InvestigationState } from "./stateTypes.js";
import { extractCaseEmails, normalizeEmail, sanitizeTargets, type CustomerTargets } from "./customerStore.js";
import { replaceStateFile, isPlainObject } from "../storage/lenientRows.js";

export type ExposureTargetType = "domain" | "email";

export interface CustomerExposureResult {
  provider: string;
  targetType: ExposureTargetType;
  target: string;
  email?: string;
  username?: string;
  breach?: string;
  breachDate?: string;
  exposedData?: string[];
  sourceUrl?: string;
  secretPresent?: boolean;
  raw?: unknown;
}

export interface StoredCustomerExposureResult extends Omit<CustomerExposureResult, "raw"> {}

export interface CustomerExposureError {
  provider: string;
  targetType: ExposureTargetType;
  target: string;
  error: string;
}

export interface CustomerExposureSummary {
  checkedAt: string;
  providers: string[];
  targets: CustomerTargets;
  results: StoredCustomerExposureResult[];
  errors: CustomerExposureError[];
}

export interface CustomerExposureProvider {
  readonly name: string;
  lookupEmail(email: string): Promise<CustomerExposureResult[]>;
  lookupDomain(domain: string): Promise<CustomerExposureResult[]>;
}

export interface CustomerExposureOptions {
  now?: () => string;
  sleep?: (ms: number) => Promise<void>;
  delayMs?: number;
}

export const NO_EXPOSURE: CustomerExposureSummary = {
  checkedAt: "",
  providers: [],
  targets: { domains: [], emails: [] },
  results: [],
  errors: [],
};

function domainOfEmail(email: string): string {
  return email.slice(email.lastIndexOf("@") + 1).toLowerCase();
}

// A failed request can echo its URL (e.g. "Failed to parse URL from …?key=…"); redact any
// sign-in and token-bearing parameter before it reaches a log, case state or a report (#2208, #4030).
function errorMessage(err: unknown): string {
  return redactTextSecrets(err instanceof Error ? err.message : String(err));
}

function uniqueSorted(values: Iterable<string>): string[] {
  return [...new Set([...values].map((v) => v.trim().toLowerCase()).filter(Boolean))].sort();
}

function safeResult(r: CustomerExposureResult): StoredCustomerExposureResult {
  const { raw: _raw, ...safe } = r;
  return {
    ...safe,
    exposedData: safe.exposedData ? uniqueSorted(safe.exposedData) : undefined,
  };
}

// A result is only worth surfacing when the provider actually FOUND something — a
// breach/exposed host, exposed data fields, or credential material. "Checked, clean" rows
// (no breach, no data) are dropped by the dashboard panel + report so the section shows
// findings only. Real providers never emit empty rows (every hit carries a `breach`), so
// this is a display guard; the stored summary still records that the check ran.
export function hasExposureFinding(
  r: Pick<StoredCustomerExposureResult, "breach" | "exposedData" | "secretPresent">,
): boolean {
  return Boolean((r.breach && r.breach.trim()) || (r.exposedData && r.exposedData.length) || r.secretPresent);
}

// Distinct victim domains implied by the case's known FQDN hosts (event.asset only — NOT
// accounts/UPNs mentioned in free text, which would also catch an attacker's own email domain).
// Excludes noise (registry hive / ATT&CK folder / generic word, via the same isNoiseDomain the
// anonymizer uses) and any domain that is itself a case IOC (an adversary domain, never a
// customer asset). Pure + deterministic.
//
// OPSEC: this is the list of domains sent to third-party breach-check APIs (HIBP, LeakCheck,
// DeHashed). An adversary domain reaching this list leaks attacker infrastructure to those
// third parties. The IOC-exclusion filter must therefore match not just exact IOC values but
// also URL-IOC hosts and parent domains of any IOC value, and must reject bare public-suffix
// TLDs (a 2-label host like "evil.com" would otherwise derive domain = "com" and query HIBP for
// the "com" breach). See bug #30.
function parentDomain(host: string): string {
  const parts = host.toLowerCase().split(".");
  // Keep the last two labels (the registrable domain) for a multi-label host; for a 2-label
  // host the "parent" is the host itself, so this returns the same value.
  return parts.length >= 2 ? parts.slice(-2).join(".") : host;
}

function isPublicSuffixOrTld(domain: string): boolean {
  const d = domain.toLowerCase().trim();
  if (!d) return true;
  // A single label with no dot is not a registrable domain (it's a TLD or a noise word —
  // isNoiseDomain already covers the known-noise ones; everything else single-label is a TLD).
  if (!d.includes(".")) return true;
  return false;
}

function iocHostsAndParents(iocs: { value: string; type: string }[]): string[] {
  const out = new Set<string>();
  for (const ioc of iocs) {
    const v = ioc.value.toLowerCase().trim();
    if (!v) continue;
    let host = v;
    if (ioc.type === "url") {
      try {
        host = new URL(v).hostname;
      } catch {
        /* not a URL; treat the value as the host */
      }
    }
    if (!host || !host.includes(".")) continue;
    out.add(host);
    out.add(parentDomain(host));
  }
  return [...out];
}

// Anything at or under an adversary name is adversary too. An exact-set lookup is not enough:
// an asset of "a.b.evil.com" derives the domain "b.evil.com", which equals neither the IOC
// ("evil.com") nor its registrable parent, so the exact check waved it straight through to HIBP
// — the leak this filter exists to stop. "At or under" means the candidate equals an excluded name,
// or the text after one of its dots does (exactly `candidate.endsWith("." + e)` for some e), so
// the check walks the candidate's dot-suffixes against a Set instead of every IOC (#3619).
function isAtOrUnder(candidate: string, excluded: ReadonlySet<string>): boolean {
  if (excluded.has(candidate)) return true;
  for (let dot = candidate.indexOf("."); dot >= 0; dot = candidate.indexOf(".", dot + 1)) {
    if (excluded.has(candidate.slice(dot + 1))) return true;
  }
  return false;
}

const REVERSE_DNS_ZONES = ["in-addr.arpa", "ip6.arpa"];

// Not a domain at all: an IP fragment ("10.1.2.3" gives "1.2.3", "192.0.2.5:445" gives
// "0.2.5:445") — no real top-level domain starts with a digit — or a reverse-DNS name, which
// names an address, never a customer. Either would reach third-party breach lookups (#3650).
function isAddressFragment(domain: string): boolean {
  const name = domain.replace(/\.$/, "");
  if (/^\d/.test(name.slice(name.lastIndexOf(".") + 1))) return true;
  return REVERSE_DNS_ZONES.some((zone) => name === zone || name.endsWith("." + zone));
}

// The customer domain one asset gives, or null when it gives none.
function caseDomainOf(asset: string | undefined, excluded: ReadonlySet<string>): string | null {
  const host = asset?.trim().toLowerCase();
  if (!host) return null;
  const dot = host.indexOf(".");
  if (dot <= 0) return null; // no dot (or leading dot) — not a FQDN, nothing to derive
  const domain = host.slice(dot + 1);
  if (isNoiseDomain(domain)) return null;
  if (isPublicSuffixOrTld(domain)) return null; // bare TLD like "com"/"org" — never a customer domain
  if (isAddressFragment(domain)) return null; // IP fragment or reverse-DNS zone (#3650)
  if (isAtOrUnder(domain, excluded) || isAtOrUnder(host, excluded)) return null; // adversary domain (IOC) — OPSEC boundary
  return domain;
}

export function extractCaseDomains(state: InvestigationState): string[] {
  const excluded = new Set(iocHostsAndParents(state.iocs));
  // The answer depends only on the asset string, and a case has few distinct assets over many
  // events, so each one is decided once (#3619). The first event still sets the order.
  const byAsset = new Map<string | undefined, string | null>();
  const domains = new Set<string>();
  for (const e of state.forensicTimeline) {
    let domain = byAsset.get(e.asset);
    if (domain === undefined) {
      domain = caseDomainOf(e.asset, excluded);
      byAsset.set(e.asset, domain);
    }
    if (domain !== null) domains.add(domain);
  }
  return [...domains];
}

export function buildCustomerExposureTargets(
  state: InvestigationState,
  rawTargets: CustomerTargets,
): CustomerTargets {
  const targets = sanitizeTargets(rawTargets);
  const customerDomains = new Set(targets.domains);
  for (const domain of extractCaseDomains(state)) customerDomains.add(domain);
  const emails = new Set(targets.emails);

  for (const email of extractCaseEmails(state)) {
    const normalized = normalizeEmail(email);
    if (normalized && customerDomains.has(domainOfEmail(normalized))) emails.add(normalized);
  }

  return {
    domains: uniqueSorted(customerDomains),
    emails: uniqueSorted(emails),
  };
}

export async function summarizeExposure(
  state: InvestigationState,
  rawTargets: CustomerTargets,
  providers: readonly CustomerExposureProvider[],
  opts: CustomerExposureOptions = {},
): Promise<CustomerExposureSummary> {
  const now = opts.now ?? (() => new Date().toISOString());
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const delayMs = opts.delayMs ?? 1500;
  const targets = buildCustomerExposureTargets(state, rawTargets);
  const results: StoredCustomerExposureResult[] = [];
  const errors: CustomerExposureError[] = [];
  let calls = 0;

  async function runOne(
    provider: CustomerExposureProvider,
    targetType: ExposureTargetType,
    target: string,
  ): Promise<void> {
    if (calls > 0) await sleep(delayMs);
    calls += 1;
    try {
      const found =
        targetType === "domain" ? await provider.lookupDomain(target) : await provider.lookupEmail(target);
      results.push(...found.map(safeResult));
    } catch (err) {
      errors.push({ provider: provider.name, targetType, target, error: errorMessage(err) });
    }
  }

  for (const provider of providers) {
    for (const domain of targets.domains) await runOne(provider, "domain", domain);
    for (const email of targets.emails) await runOne(provider, "email", email);
  }

  return {
    checkedAt: now(),
    providers: providers.map((p) => p.name),
    targets,
    results,
    errors,
  };
}

export class CustomerExposureStore {
  constructor(private readonly cases: CaseStore) {}

  private path(caseId: string): string {
    return join(this.cases.stateDir(caseId), "customer-exposure.json");
  }

  async load(caseId: string): Promise<CustomerExposureSummary> {
    try {
      const raw = JSON.parse(await readFile(this.path(caseId), "utf8")) as Partial<CustomerExposureSummary>;
      return {
        ...NO_EXPOSURE,
        ...raw,
        providers: Array.isArray(raw.providers) ? raw.providers.map(String) : [],
        targets: sanitizeTargets(raw.targets),
        results: Array.isArray(raw.results) ? raw.results.map((r) => safeResult(r)) : [],
        errors: Array.isArray(raw.errors)
          ? raw.errors.map((e) => ({
              provider: String(e.provider ?? ""),
              targetType: e.targetType === "domain" ? "domain" : "email",
              target: String(e.target ?? ""),
              error: String(e.error ?? ""),
            }))
          : [],
      };
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return { ...NO_EXPOSURE };
      throw err;
    }
  }

  async save(caseId: string, summary: CustomerExposureSummary): Promise<void> {
    await replaceStateFile(
      this.path(caseId),
      JSON.stringify(
        {
          ...summary,
          targets: sanitizeTargets(summary.targets),
          results: summary.results.map((r) => safeResult(r)),
        },
        null,
        2,
      ),
      isPlainObject,
    );
  }
}
