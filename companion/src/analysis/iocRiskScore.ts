// Composite IOC risk score (issue #63). A single actionable tier per indicator, aggregated from the
// signals the codebase already derives — so a lone unenriched hash and a hash confirmed malicious by
// three tools in a Critical event are no longer treated alike.
//
// This module is PURE. `scoreIoc` grades one indicator from a pre-derived signal bundle; `scoreIocs`
// is the batch orchestrator that computes those bundles from real IOCs + events using the existing
// helpers (classifyVerdict, deriveIocSources, deriveIocSeverityRank, KEV/NSRL/whitelist lookups) and
// grades each. Derived on read (never persisted): the score always reflects the CURRENT enrichment /
// whitelist / NSRL state, so there is nothing to migrate or invalidate.
//
// Design notes:
//   • Built ON classifyVerdict — a malicious verdict on the case's OWN infrastructure is `conflicted`
//     and hard-capped to `low` (the "northpeak" stale-CTI-on-own-server lesson, same guard as
//     findingGrounding). A naive verdict read would rate that critical.
//   • Whitelist / NSRL known-good are authoritative → `benign`, overriding any verdict.
//   • KEV is a real but MINOR signal for most IOC types (it is CVE-keyed), so it is a bump, not a base.

import type { ForensicEvent, IOC, InvestigationState } from "./stateTypes.js";
import { SEVERITY_RANK } from "./forensicGate.js";
import {
  buildBehavioralIndex,
  classifyVerdict,
  iocHasBehavioralEventIn,
  type BehavioralIndex,
  looksSuspiciousDomain,
  shortHost,
  type VerdictClass,
} from "./iocAnchors.js";
import { deriveIocIndependentTools, deriveIocSources } from "./iocCorroboration.js";
import { intelOrigins, originsFactor } from "./intelLineage.js";
import { deriveIocSeverityRank } from "./iocProvenance.js";
import { extractCveIds, type KevCatalog } from "./kev.js";
import { normalizeHash } from "./nsrl.js";
import { isMentionedHash, MENTIONED_HASH_NOTE } from "./iocMentionedHash.js";
import { isMentionedIoc, MENTIONED_NOTE } from "./iocMentioned.js";
import { matchIocToWhitelist, type IocWhitelistRule } from "./iocWhitelist.js";

export type IocRiskTier = "critical" | "high" | "medium" | "low" | "benign";

export interface IocRisk {
  score: IocRiskTier;
  factors: string[]; // human-readable reasons, strongest first
  // Whether this value is a THREAT INDICATOR or merely an OBSERVATION. An import scrapes every file
  // path and hash it sees — 5,000+ on a single collection — and presenting them all as "indicators"
  // drowns the handful that matter. An indicator earned a signal (reputation verdict, a Medium+
  // event, corroboration, KEV); an observation is a value that appeared in the evidence with none.
  // Both stay searchable; only the count / panel / export should treat them differently. Set by
  // scoreIocs (which has the IOC's enrichments); a bare scoreIoc call leaves it undefined.
  role?: IocRole;
  // How many tools observed the value INDEPENDENTLY (#3259): one record read by two parsers counts
  // once (#3244). The dashboard's Signal-only and corroboration lenses test it. Set by scoreIocs
  // only when some sourced event carries the value; absent means unknown.
  independentTools?: number;
}

export type IocRole = "indicator" | "observation";

/** The pre-derived signals scoreIoc grades. Kept explicit so the core rubric is unit-testable. */
export interface IocRiskSignals {
  verdictClass: VerdictClass; // classifyVerdict: corroborated | multi-origin | lone-intel | conflicted | none
  // The words for the intel factor (#933 item 18) — intelLineage.originsFactor: which origins, which hits
  // folded, which have no recorded lineage. scoreIocs fills it; a bare scoreIoc call gets a generic line.
  intelFactor?: string;
  distinctTools: number; // deriveIocSources[id].length — how many tools observed the value
  // How many observed it INDEPENDENTLY — one record read by two parsers counts once (#3244). The 2+
  // rule reads this; a caller that builds signals by hand and leaves it out gets distinctTools.
  independentTools?: number;
  maxSeverityRank: number; // max SEVERITY_RANK of an event referencing it (-1 = none)
  kevMatch: boolean; // references a CISA-KEV (actively-exploited) CVE
  nsrlKnownGood: boolean; // NSRL known-good hash
  whitelisted: boolean; // matches an IOC-whitelist rule (analyst-marked known-good)
  suspiciousDomain: boolean; // risky-TLD / DGA-like domain heuristic (domain/url only)
  // #1459: a hash read out of free text (a script block, a command line) — the event that carries it
  // MENTIONS it, so scoreIocs never passes a behavioral event for it, and the factors say why.
  mentionedHash?: boolean;
  // #1471: the network half (ip / domain / url, #1461) — the command line that names the address
  // is the event that carries it, so it is not corroboration either; the factors say so.
  mentionedNetwork?: boolean;
  // When the reputation behind `verdictClass` was measured (#933 item 19): the latest scan date a
  // provider reported, else the latest lookup time. Words only — the score never reads it.
  reputationMeasuredAt?: string;
}

const { Medium, High, Critical } = SEVERITY_RANK;

// Points → tier. A weighted sum keeps the rubric transparent and easy to reason about in tests.
const CRITICAL_AT = 7;
const HIGH_AT = 4;
const MEDIUM_AT = 2;

/** The latest scan date behind a bad verdict, else the latest lookup time — "" when no hit. */
export function reputationMeasuredAt(ioc: Pick<IOC, "enrichments">): string {
  const bad = (ioc.enrichments ?? []).filter((e) => e.verdict === "malicious" || e.verdict === "suspicious");
  const dates = bad
    .map((e) => e.temporal?.verdictMeasuredAt ?? e.fetchedAt)
    .filter(Boolean)
    .sort();
  return dates.at(-1) ?? "";
}

/** Grade one indicator from its signal bundle. Pure. */
export function scoreIoc(s: IocRiskSignals): IocRisk {
  // 1. Authoritative known-good → benign, overriding everything.
  if (s.whitelisted) return { score: "benign", factors: ["whitelisted (analyst-marked known-good)"] };
  if (s.nsrlKnownGood) return { score: "benign", factors: ["NSRL known-good hash"] };

  const factors: string[] = [];
  let points = 0;

  // 2. Threat-intel verdict (the dominant signal), via classifyVerdict. Only a Medium+ event in this
  // case earns "corroborated"; two named origins are worth more than one but are not independence.
  // Every verdict factor says it is CURRENT reputation and when it was measured — a provider's
  // verdict is not evidence about the case time (#933 item 19); the points are unchanged.
  const measured = s.reputationMeasuredAt
    ? ` (current reputation, measured ${s.reputationMeasuredAt.slice(0, 10)})`
    : " (current reputation)";
  if (s.verdictClass === "corroborated") {
    points += 4;
    factors.push(
      `${s.intelFactor ?? "malicious/suspicious verdict carried by a Medium+ event in this case"}${measured}`,
    );
  } else if (s.verdictClass === "multi-origin") {
    points += 3;
    factors.push(
      `${s.intelFactor ?? "malicious/suspicious verdict from 2+ named intel origins — independence not established"}${measured}`,
    );
  } else if (s.verdictClass === "lone-intel") {
    points += 2;
    factors.push(`${s.intelFactor ?? "single-origin threat-intel verdict (unverified lead)"}${measured}`);
  } else if (s.verdictClass === "conflicted") {
    factors.push(
      `threat-intel verdict on the case's OWN/internal infrastructure — most likely stale${measured}`,
    );
  }

  // A mentioned hash keeps its verdict points (the string IS a known-bad hash) but never the
  // corroboration ones, and the reader is told the event only mentions it.
  if (s.mentionedHash) factors.push(`hash mentioned in free text; ${MENTIONED_HASH_NOTE}`);
  if (s.mentionedNetwork) factors.push(`address mentioned in free text; ${MENTIONED_NOTE}`);

  // 3. Internal severity: the worst graded event the indicator appears in.
  //
  // #1474: for a MENTIONED IOC that event is the one that mentions it — the import/merge ratchet
  // clears the mark on the first structured sighting, so a marked value in persisted state has
  // none — and a scary sentence is not a scary address. No points; the factor keeps the fact
  // ("mentioned in", never "seen in") so the reader still knows where the string sits.
  const mentioned = Boolean(s.mentionedHash || s.mentionedNetwork);
  const seen = mentioned ? "mentioned in" : "seen in";
  if (s.maxSeverityRank >= Critical) {
    if (!mentioned) points += 3;
    factors.push(`${seen} a Critical event`);
  } else if (s.maxSeverityRank >= High) {
    if (!mentioned) points += 2;
    factors.push(`${seen} a High-severity event`);
  } else if (s.maxSeverityRank >= Medium) {
    if (!mentioned) points += 1;
    factors.push(`${seen} a Medium-severity event`);
  }

  // 4. Cross-tool corroboration (distinct from intel corroboration). Same rule for a mentioned
  // IOC (#1474): two importers that parsed the same script are not two observations. Worded
  // "referenced in events from N tools", not "mentioned by N tools" — a canonical event's sources
  // are a union, and one description does not prove each tool mentioned the value on its own.
  // One record read by two parsers is one observation too (#3244), so the count is the independent one.
  const n = s.independentTools ?? s.distinctTools;
  if (n >= 2) {
    if (mentioned) factors.push(`referenced in events from ${n} tools`);
    else {
      points += n >= 3 ? 2 : 1;
      factors.push(`observed by ${n} tools`);
    }
  }

  // 5. KEV bump (minor, mostly CVE-typed IOCs).
  if (s.kevMatch) {
    points += 3;
    factors.push("matches a CISA KEV (actively-exploited) CVE");
  }

  // 6. Domain heuristic bump.
  if (s.suspiciousDomain) {
    points += 1;
    factors.push("risky TLD / DGA-like domain");
  }

  // A conflicted verdict (own/internal infra) is hard-capped to `low` no matter how many events or
  // tools touch the org's own asset — the northpeak guard.
  if (s.verdictClass === "conflicted") {
    return { score: "low", factors };
  }

  const score: IocRiskTier =
    points >= CRITICAL_AT ? "critical" : points >= HIGH_AT ? "high" : points >= MEDIUM_AT ? "medium" : "low";
  if (!factors.length) factors.push("no threat-intel or behavioral signal");
  return { score, factors };
}

export interface ScoreIocsContext {
  hostNames: ReadonlySet<string>; // the case's own host short-names (for conflicted classification)
  kevCveIds?: ReadonlySet<string>; // CVE ids present in the case that match KEV; used when an IOC value is/contains a CVE
  kevCatalog?: KevCatalog; // alternative to kevCveIds: match an IOC value's CVEs against the catalog directly
  nsrlHashes?: ReadonlySet<string>; // normalized known-good hashes (omit when the caller lacks store access)
  whitelistRules?: readonly IocWhitelistRule[]; // IOC-whitelist rules (omit when the caller lacks store access)
}

/**
 * The per-event signals scoreIocs derives over `(iocs, events)`, when the caller already built them
 * over exactly those (#3664: scoreIocsFromStateYielding builds them in slices).
 */
export interface IocRiskEventSignals {
  sources: Record<string, string[]>; // deriveIocSources
  independent: Record<string, number>; // deriveIocIndependentTools
  sevRank: Record<string, number>; // deriveIocSeverityRank
}

/** Grade every IOC. Derives each signal bundle from the shared helpers, then calls scoreIoc. Pure. */
export function scoreIocs(
  iocs: readonly IOC[],
  events: readonly ForensicEvent[],
  ctx: ScoreIocsContext,
  prebuilt?: IocRiskEventSignals,
): Record<string, IocRisk> {
  const signals: IocRiskEventSignals = prebuilt ?? {
    sources: deriveIocSources(iocs, events),
    independent: deriveIocIndependentTools(iocs, events),
    sevRank: deriveIocSeverityRank(iocs, events),
  };
  const score = createIocScorer(events, ctx, signals);
  const out: Record<string, IocRisk> = {};
  for (const ioc of iocs) out[ioc.id] = score(ioc);
  return out;
}

/**
 * One IOC's grade, given the case's events, context and per-event signals (#3664: scoreIocs and
 * scoreIocsFromStateYielding share it). The behavioral index is built on first need, once per scorer.
 */
export function createIocScorer(
  events: readonly ForensicEvent[],
  ctx: ScoreIocsContext,
  { sources, independent, sevRank }: IocRiskEventSignals,
): (ioc: IOC) => IocRisk {
  let behavioral: BehavioralIndex | undefined; // built on first need, once per call (#3556)
  return (ioc) => {
    const mentionedHash = isMentionedHash(ioc);
    const mentionedNetwork = isMentionedIoc(ioc);
    const verdictClass = classifyVerdict(ioc, {
      hasBehavioralEvent: () =>
        !mentionedHash &&
        !mentionedNetwork &&
        iocHasBehavioralEventIn(ioc.value, (behavioral ??= buildBehavioralIndex(events))),
      hostNames: ctx.hostNames,
    });
    const norm = normalizeHash(ioc.value);
    const nsrlKnownGood = ioc.type === "hash" && norm !== null && (ctx.nsrlHashes?.has(norm) ?? false);
    const whitelisted =
      matchIocToWhitelist({ type: ioc.type, value: ioc.value }, ctx.whitelistRules ?? []) !== null;
    const kevMatch = extractCveIds(ioc.value).some(
      (cve) => ctx.kevCveIds?.has(cve) || (ctx.kevCatalog ? ctx.kevCatalog.has(cve) : false),
    );
    const intelFactor =
      verdictClass === "corroborated" || verdictClass === "multi-origin" || verdictClass === "lone-intel"
        ? originsFactor(intelOrigins(ioc.enrichments), verdictClass)
        : undefined;
    const risk = scoreIoc({
      verdictClass,
      ...(intelFactor ? { intelFactor } : {}),
      distinctTools: sources[ioc.id]?.length ?? 0,
      independentTools: independent[ioc.id] ?? 0,
      maxSeverityRank: sevRank[ioc.id] ?? -1,
      kevMatch,
      nsrlKnownGood,
      whitelisted,
      suspiciousDomain: (ioc.type === "domain" || ioc.type === "url") && looksSuspiciousDomain(ioc.value),
      reputationMeasuredAt: reputationMeasuredAt(ioc),
      ...(mentionedHash ? { mentionedHash } : {}),
      ...(mentionedNetwork ? { mentionedNetwork } : {}),
    });
    const seenIndependently = independent[ioc.id];
    return {
      ...risk,
      role: iocRole(ioc, risk.score),
      ...(seenIndependently !== undefined ? { independentTools: seenIndependently } : {}),
    };
  };
}

/**
 * Is this value a THREAT INDICATOR or just an OBSERVATION? An indicator either earned a signal — a
 * Medium+ risk tier (the tier already folds severity, corroboration, intel and KEV) or a reputation
 * verdict — or it is a NETWORK indicator (ip / domain / url), which an analyst pivots on immediately
 * and which enrichment reaches asynchronously, so it is surfaced even while quiet. An observation is
 * the bulk that is neither: a scraped file path / hash / process an import records by the thousand
 * with no signal at all. Both stay searchable; only the count / panel / export treat them differently.
 */
export function iocRole(ioc: IOC, tier: IocRiskTier): IocRole {
  // Known-good overrides everything (the same invariant scoreIoc enforces): a whitelisted or
  // NSRL-known value is `benign` and is never a threat indicator, even a network value or one with a
  // stale malicious enrichment. Checked FIRST, before the network / flagged branches below.
  if (tier === "benign") return "observation";
  if (RISK_TIER_RANK[tier] >= RISK_TIER_RANK.medium) return "indicator";
  if (ioc.type === "ip" || ioc.type === "domain" || ioc.type === "url") return "indicator";
  const flagged = (ioc.enrichments ?? []).some(
    (e) => e.verdict === "malicious" || e.verdict === "suspicious",
  );
  return flagged ? "indicator" : "observation";
}

/** Split a scored IOC set into indicator / observation counts. */
export function summarizeIocRoles(risks: Record<string, IocRisk>): {
  indicators: number;
  observations: number;
} {
  let indicators = 0;
  let observations = 0;
  for (const r of Object.values(risks)) {
    if (r.role === "indicator") indicators++;
    else observations++;
  }
  return { indicators, observations };
}

/** Rank ordering for sorting / filtering (higher = riskier). */
export const RISK_TIER_RANK: Record<IocRiskTier, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  benign: 0,
};

/**
 * Convenience for callers that only have the investigation state (report CSV/markdown, synthesis
 * context): derives the case's own host-names (the asset graph's host assets) and scores every IOC. Pass the
 * KEV/NSRL/whitelist context when the caller has store access (the dashboard endpoint) for full
 * fidelity; omit it (report/synthesis) to score on verdict + severity + corroboration alone.
 */
export interface ScoreIocsFromStateOptions {
  kevCatalog?: KevCatalog;
  nsrlHashes?: ReadonlySet<string>;
  whitelistRules?: readonly IocWhitelistRule[];
}

export function scoreIocsFromState(
  state: InvestigationState,
  opts: ScoreIocsFromStateOptions = {},
): Record<string, IocRisk> {
  const hostNames = new Set<string>();
  for (const e of state.forensicTimeline) addCaseHostName(hostNames, e);
  return scoreIocs(state.iocs, state.forensicTimeline, scoreIocsFromStateContext(hostNames, opts));
}

// The asset graph's host assets are the trimmed `asset` of every event that has one, kept in the
// first spelling seen; shortHost lowercases, so the spelling does not matter. Read them straight
// from the timeline instead of building the whole graph for its host names (#3619). One event's
// step, shared with scoreIocsFromStateYielding (#3664).
export function addCaseHostName(hostNames: Set<string>, e: ForensicEvent): void {
  const asset = e.asset?.trim();
  if (asset) hostNames.add(shortHost(asset));
}

/** The scoring context scoreIocsFromState grades with, from the case's host names and its options. */
export function scoreIocsFromStateContext(
  hostNames: ReadonlySet<string>,
  opts: ScoreIocsFromStateOptions,
): ScoreIocsContext {
  return {
    hostNames,
    kevCatalog: opts.kevCatalog,
    nsrlHashes: opts.nsrlHashes ?? new Set(),
    whitelistRules: opts.whitelistRules ?? [],
  };
}
