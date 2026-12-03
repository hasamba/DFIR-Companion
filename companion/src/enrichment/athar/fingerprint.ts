// Run the Athar rules over every service in a Shodan host record and build the "Athar (via Shodan)"
// enrichment row (#3168). Passive only: the input is the host record the Shodan lookup already
// fetched; nothing is sent to the host and no other service is called.

import type { FingerprintConfidence, ServiceFingerprint } from "../../analysis/serviceFingerprintTypes.js";
import type { EnrichmentResult, Verdict } from "../provider.js";
import { evaluateRule, runExtract } from "./evaluate.js";
import type { ServiceFields } from "./fields.js";
import { ATHAR_REPO_URL, DRL_NAME } from "./ruleLoader.js";
import { shodanServiceFields, type ShodanBanner } from "./shodanFields.js";
import type { AtharRule, AtharRuleSet } from "./types.js";

export const ATHAR_SOURCE = "Athar (via Shodan)";
/** Services of one host record evaluated at most — bounds the work per lookup. */
export const MAX_SERVICES = 100;
const SCORE_MATCHES = 5;
const RANK: Record<FingerprintConfidence, number> = { certain: 3, high: 2, medium: 1, low: 0 };
/** Categories whose high-confidence match is a `suspicious` verdict; every other match is context. */
const SUSPICIOUS_CATEGORIES = new Set(["c2", "malware-panel", "phishing-kit"]);

interface RuleMatch {
  rule: AtharRule;
  extracted: Record<string, string>;
}

/** Every rule matching one service, families collapsed into their matched variants (spec §7). */
export function matchService(rules: readonly AtharRule[], f: ServiceFields): RuleMatch[] {
  const hits: RuleMatch[] = rules
    .filter((r) => evaluateRule(r, f) === true)
    .map((rule) => ({ rule, extracted: runExtract(rule, f) }));
  const byId = new Map(hits.map((h) => [h.rule.id, h]));
  const dropped = new Set<string>();
  const merged = hits.map((h) => {
    const families = h.rule.variantOf.map((id) => byId.get(id)).filter((x): x is RuleMatch => Boolean(x));
    if (!families.length) return h;
    for (const fam of families) dropped.add(fam.rule.id);
    // The family's extracted values carry over; a value the variant extracts itself wins.
    const inherited = Object.assign({}, ...families.map((fam) => fam.extracted)) as Record<string, string>;
    return { rule: h.rule, extracted: { ...inherited, ...h.extracted } };
  });
  return merged.filter((h) => !dropped.has(h.rule.id));
}

function isoUtc(t: string | undefined): string | undefined {
  if (!t) return undefined;
  const withZone = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(t) ? t : `${t}Z`;
  const ms = Date.parse(withZone);
  return Number.isFinite(ms) ? new Date(ms).toISOString() : undefined;
}

function toFingerprint(m: RuleMatch, b: ShodanBanner, set: AtharRuleSet): ServiceFingerprint {
  const r = m.rule;
  const port = typeof b.port === "number" && Number.isFinite(b.port) ? b.port : undefined;
  return {
    ruleId: r.id,
    ruleTitle: r.title,
    ...(r.author ? { author: r.author } : {}),
    rulePath: r.path,
    ...(r.url ? { ruleUrl: r.url } : {}),
    ...(r.bundled
      ? {
          licence: DRL_NAME,
          licenceUrl: `${ATHAR_REPO_URL}/blob/${set.commit ?? "main"}/LICENSE.Detection.Rules.md`,
        }
      : {}),
    ...(r.family ? { family: r.family } : {}),
    ...(r.product ? { product: r.product } : {}),
    ...(r.vendor ? { vendor: r.vendor } : {}),
    category: r.category,
    confidence: r.confidence,
    ...(Object.keys(m.extracted).length ? { extracted: m.extracted } : {}),
    ...(port !== undefined ? { port } : {}),
    ...(typeof b.transport === "string" ? { transport: b.transport } : {}),
    ...(isoUtc(b.timestamp) ? { seenAt: isoUtc(b.timestamp) } : {}),
  };
}

/** Deterministic order: highest confidence first, then port, then rule id. */
function byRank(a: ServiceFingerprint, b: ServiceFingerprint): number {
  return (
    RANK[b.confidence] - RANK[a.confidence] ||
    (a.port ?? 0) - (b.port ?? 0) ||
    a.ruleId.localeCompare(b.ruleId)
  );
}

/** Fingerprint every service of a Shodan host record. */
export function fingerprintShodanServices(
  set: AtharRuleSet,
  banners: readonly ShodanBanner[],
): ServiceFingerprint[] {
  if (!set.rules.length) return [];
  const out: ServiceFingerprint[] = [];
  for (const b of banners.slice(0, MAX_SERVICES)) {
    if (!b || typeof b !== "object") continue;
    for (const m of matchService(set.rules, shodanServiceFields(b))) out.push(toFingerprint(m, b, set));
  }
  return out.sort(byRank);
}

export function fingerprintVerdict(fps: readonly ServiceFingerprint[]): Verdict {
  return fps.some((f) => RANK[f.confidence] >= RANK.high && SUSPICIOUS_CATEGORIES.has(f.category))
    ? "suspicious"
    : "unknown";
}

/** The name an analyst reads first: product, else the extracted brand, else family, else the title. */
export function fingerprintLabel(f: ServiceFingerprint): string {
  return f.product ?? f.extracted?.brand ?? f.family ?? f.ruleTitle;
}

function scoreLine(fps: readonly ServiceFingerprint[]): string {
  const shown = fps.slice(0, SCORE_MATCHES).map((f) => {
    const label = fingerprintLabel(f);
    // The brand is not repeated when it already is the label.
    const extra = Object.entries(f.extracted ?? {})
      .filter(([k]) => !(k === "brand" && !f.product && label === f.extracted?.brand))
      .map(([k, v]) => `${k}=${v}`)
      .join(", ");
    const port = f.port !== undefined ? `, port ${f.port}` : "";
    return `${label}${extra ? ` [${extra}]` : ""} (${f.category}, ${f.confidence}${port})`;
  });
  const more = fps.length > SCORE_MATCHES ? `; +${fps.length - SCORE_MATCHES} more` : "";
  // The DRL asks every message based on a match to name the rule author: name every author here,
  // so any surface that prints only this line still credits all of them.
  const authors = [...new Set(fps.map((f) => f.author ?? "author not stated"))];
  return `${shown.join("; ")}${more} — rules by ${authors.join(", ")}`;
}

/** The "Athar (via Shodan)" row, or null when nothing matched. */
export function atharEnrichment(
  set: AtharRuleSet,
  fps: readonly ServiceFingerprint[],
): EnrichmentResult | null {
  if (!fps.length) return null;
  const seen = fps
    .map((f) => f.seenAt)
    .filter((x): x is string => Boolean(x))
    .sort();
  const rulesFrom =
    set.origin === "bundled"
      ? `Athar rules (${ATHAR_REPO_URL}), ${DRL_NAME}`
      : "local Athar rules (DFIR_ATHAR_RULES_DIR)";
  return {
    source: ATHAR_SOURCE,
    verdict: fingerprintVerdict(fps),
    score: scoreLine(fps),
    ...(set.origin === "bundled" ? { link: `${ATHAR_REPO_URL}/tree/${set.commit ?? "main"}/rules` } : {}),
    note: `Matched against Shodan's stored record of this IP, not a live check — nothing was sent to the host. ${rulesFrom}.`,
    originKind: "first-party",
    origins: ["Shodan"],
    ...(seen.length ? { temporal: { observedFrom: seen[0], observedTo: seen[seen.length - 1] } } : {}),
    fingerprints: [...fps],
  };
}
