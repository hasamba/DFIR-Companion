// What a new "suspicious" Athar verdict (#3168) does to the events that involve the IP (#3169). Pure.
//
// The verdict sits on the IP; without this the events that touch it keep their old grade, and an
// Info row never reaches the forensic timeline the AI reads. The decided rules:
//   - "involves the IP" means a structured link: the IOC's extractedFrom ids (what the importer
//     recorded), an event whose srcIp/dstIp is the IP, or a decoded payload that names the IOC — never
//     a text match in a description;
//   - only a live `suspicious` Athar row triggers, and only once per set of matched rules: the IOC's
//     record (atharEvents.key) says which set was already acted on, so re-enriching with the same
//     result does nothing, and a run that failed half-way is finished by the next one;
//   - the case's own infrastructure (iocAnchors.classifyVerdict "conflicted") never triggers;
//   - a severity is never lowered: forensic events below High become High, High/Critical stay;
//   - Info rows only in the super-timeline are promoted at Medium, at most ATHAR_PROMOTE_MAX per IP
//     across every trigger, newest first, and the count left behind is reported;
//   - sandbox (lab) rows are never raised or promoted, and a row already carrying an Athar reason is
//     not raised again (a promoted row stays at the Medium it was promoted at).

import { classifyVerdict } from "./iocAnchors.js";
import { SEVERITY_RANK } from "./forensicGate.js";
import { isLabProduced } from "./labIntel.js";
import type { ForensicEvent, IOC, IocEnrichment } from "./stateTypes.js";
import type { ServiceFingerprint } from "./serviceFingerprintTypes.js";

export const ATHAR_SOURCE = "Athar (via Shodan)";
export const ATHAR_PROMOTE_MAX = 50;
/** Linked ids read per IP at most; past it the total is reported as a floor. */
export const ATHAR_LINKED_IDS_MAX = 5_000;
export const ATHAR_MARKER_PREFIX = "[Athar: ";
const MARKER_TEXT_MAX = 200;
const RANK = { certain: 3, high: 2, medium: 1, low: 0 } as const;
const SUSPICIOUS_CATEGORIES = new Set(["c2", "malware-panel", "phishing-kit"]);

export interface AtharTrigger {
  iocId: string;
  value: string;
  /** The matched-rule set this trigger acts on — written to the IOC record when done. */
  key: string;
  /** The IOC's extractedFrom ids, capped at ATHAR_LINKED_IDS_MAX. */
  eventIds: string[];
  /** Whether extractedFrom held more ids than were taken. */
  idsCut: boolean;
  /** Rows an earlier trigger already promoted for this IP (the cap is per IP). */
  alreadyPromoted: number;
  /** The reason stamped on every raised or promoted event. */
  marker: string;
}

function liveSuspiciousAthar(ioc: IOC): IocEnrichment | undefined {
  return (ioc.enrichments ?? []).find(
    (e) =>
      e.source === ATHAR_SOURCE &&
      e.verdict === "suspicious" &&
      (e.status === undefined || e.status === "live") &&
      (e.fingerprints?.length ?? 0) > 0,
  );
}

/** The fingerprints that make the verdict suspicious, strongest first. */
function suspiciousMatches(e: IocEnrichment): ServiceFingerprint[] {
  return (e.fingerprints ?? [])
    .filter((f) => RANK[f.confidence] >= RANK.high && SUSPICIOUS_CATEGORIES.has(f.category))
    .sort((a, b) => RANK[b.confidence] - RANK[a.confidence] || a.ruleId.localeCompare(b.ruleId));
}

/** Identity of a verdict's matched rules, so the same result twice is one trigger. */
function matchKey(e: IocEnrichment): string {
  return suspiciousMatches(e)
    .map((f) => `${f.ruleId}@${f.port ?? ""}`)
    .sort()
    .join("|");
}

function markerFor(f: ServiceFingerprint): string {
  const name = f.family ?? f.product ?? f.ruleTitle;
  const text = `Athar: ${name} (${f.ruleTitle}, by ${f.author ?? "author not stated"})`;
  return `[${text.length > MARKER_TEXT_MAX ? `${text.slice(0, MARKER_TEXT_MAX - 1)}…` : text}]`;
}

/** The IOCs holding a suspicious Athar verdict whose matched rules were not acted on yet. */
export function atharTriggers(iocs: readonly IOC[], hostNames: ReadonlySet<string>): AtharTrigger[] {
  const out: AtharTrigger[] = [];
  for (const ioc of iocs) {
    const now = liveSuspiciousAthar(ioc);
    if (!now) continue;
    const key = matchKey(now);
    if (!key || ioc.atharEvents?.key === key) continue;
    if (classifyVerdict(ioc, { hasBehavioralEvent: false, hostNames }) === "conflicted") continue;
    const ids = [...new Set(ioc.extractedFrom ?? [])];
    out.push({
      iocId: ioc.id,
      value: ioc.value,
      key,
      eventIds: ids.slice(0, ATHAR_LINKED_IDS_MAX),
      idsCut: ids.length > ATHAR_LINKED_IDS_MAX,
      alreadyPromoted: ioc.atharEvents?.promoted ?? 0,
      marker: markerFor(suspiciousMatches(now)[0]),
    });
  }
  return out;
}

const norm = (v: string | undefined): string => (v ?? "").trim().toLowerCase();

/** Whether an event is linked to the trigger's IOC by a structured field (never by description text). */
export function eventLinksIoc(
  e: ForensicEvent,
  t: Pick<AtharTrigger, "iocId" | "value" | "eventIds">,
): boolean {
  const v = norm(t.value);
  return (
    t.eventIds.includes(e.id) ||
    (v !== "" && (norm(e.srcIp) === v || norm(e.dstIp) === v)) ||
    (e.deobfuscated?.iocs ?? []).includes(t.iocId)
  );
}

const hasAtharReason = (e: ForensicEvent): boolean =>
  (e.provenance ?? []).some((p) => p.startsWith(ATHAR_MARKER_PREFIX));

/** Linked forensic events below High, raised to High with the reason. Never lowers anything. */
export function planForensicRaise(events: readonly ForensicEvent[], t: AtharTrigger): ForensicEvent[] {
  return events
    .filter(
      (e) =>
        SEVERITY_RANK[e.severity] < SEVERITY_RANK.High &&
        eventLinksIoc(e, t) &&
        !isLabProduced(e) &&
        !hasAtharReason(e),
    )
    .map((e) => ({
      ...e,
      severity: "High" as const,
      provenance: [...new Set([...(e.provenance ?? []), t.marker])],
    }));
}

export interface PromotionPlan {
  /** Rows to promote, at Medium, newest first. */
  rows: ForensicEvent[];
  /** Linked Info rows the forensic timeline does not hold (eligible now). */
  total: number;
}

/**
 * The linked super-timeline Info rows to promote: newest first, at most `cap`, at Medium. The caller
 * passes rows it already checked are linked, and the forensic ids resolved through the case lineage.
 */
export function planPromotion(
  superRows: readonly ForensicEvent[],
  forensicIds: ReadonlySet<string>,
  cap: number = ATHAR_PROMOTE_MAX,
): PromotionPlan {
  const eligible = superRows
    .filter((r) => r.severity === "Info" && !forensicIds.has(r.id) && !isLabProduced(r))
    .sort((a, b) => b.timestamp.localeCompare(a.timestamp) || a.id.localeCompare(b.id));
  return {
    rows: eligible.slice(0, Math.max(0, cap)).map((r) => ({ ...r, severity: "Medium" as const })),
    total: eligible.length,
  };
}
