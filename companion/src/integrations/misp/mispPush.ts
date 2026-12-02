// Orchestrates a full Companion → MISP push. Find-or-create the MISP event by the case's
// idempotency tag (`dfir-companion:case-{id}`), then push IOCs and the forensic timeline as
// attributes, and MITRE techniques from findings as tags. Idempotent: re-pushing skips
// attributes already present in the event (deduplicated by value) and creates the event only once.
//
// The client is injected as a structural interface so this is unit-testable with a mock (no
// network), matching the IRIS/Timesketch push pattern.

import {
  getEffectiveSeverity,
  type ForensicEvent,
  type InvestigationState,
  type IOC,
} from "../../analysis/stateTypes.js";
import type { MispPushClientLike, MispEventCreate, MispAttrBody } from "./mispPushClient.js";
import { byEventTime } from "../../analysis/forensicSort.js";
import { severityRank } from "../../analysis/dashboardViews.js";
import { repairIocValue, isWellFormedIocValue } from "../../analysis/iocValue.js";

export const CLIENT_REPORTED_COMMENT =
  "client-reported (sender-controlled header), not an observed network fact";
// #1471 finding 6: a value read out of free text (#1459 hash, #1461 network). One comment for
// both types — MISP shows it beside the attribute type, so the reader knows which half applies.
export const MENTIONED_COMMENT =
  "mentioned in free text only (a command line, a script block, a log message) — not observed by a sensor; no network record / no file with this hash";

export interface MispPushInput {
  caseId: string; // Companion case id — used for idempotency tag and event title
  state: InvestigationState;
}

export interface MispPushOptions {
  distribution?: string; // MISP distribution: "0"=org (default), "1"=community, "2"=connected, "3"=all
  analysis?: string; // MISP analysis: "0"=initial, "1"=ongoing (default), "2"=complete
  baseUrl?: string; // to build a clickable event URL in the result
  // Max forensic-timeline events pushed in one call. The timeline is UNBOUNDED (a big
  // MFT/USN import can carry tens of thousands of rows) and each event costs one sequential
  // HTTP round-trip, so an uncapped push would hang the request for hours. Excess events are
  // reported as skipped with a warning; the highest-value events go first (see sort below).
  timelineLimit?: number; // default DEFAULT_TIMELINE_LIMIT
}

// Bounds a single push. Chosen so a worst-case run stays in the low minutes against a real
// (network-latency) MISP rather than running unbounded.
const DEFAULT_TIMELINE_LIMIT = 5000;

// Stop hammering MISP once it is clearly unhealthy. Without this, a hung/erroring instance
// costs `timeoutMs` (default 30 s) PER event — a 5000-event case would block the push route
// for over 40 hours before returning.
const MAX_CONSECUTIVE_FAILURES = 10;

export interface MispPushResult {
  eventId: string;
  eventInfo: string;
  created: boolean; // true = the event was newly created
  attributes: { added: number; existing: number; skipped: number };
  timeline: { added: number; existing: number; skipped: number };
  tags: number; // MITRE + idempotency tags attached
  eventUrl?: string;
  warnings: string[];
}

const COMPANION_TAG_PREFIX = "dfir-companion:case-";

// Warnings are shown verbatim in the dashboard and the push log. A malformed value can be a
// multi-KB text blob (an AI-extracted "ip" that is really a page of PowerShell help), so quoting it
// whole would bury the rest of the warning list.
function short(value: string, max = 80): string {
  const oneLine = value.replace(/\s+/g, " ").trim();
  return oneLine.length > max ? `${oneLine.slice(0, max)}…` : oneLine;
}

// A failed idempotency lookup stops the push (#2776). Name the step and MISP's own reason, and say
// that the push stopped so the analyst knows to retry rather than look for a half-written event.
function lookupFailed(step: string, err: unknown): Error {
  const reason = err instanceof Error ? err.message : String(err);
  return new Error(
    `MISP push stopped: ${step} (${reason}) — nothing more was pushed; retry once MISP is healthy`,
    {
      cause: err,
    },
  );
}

// Derive the worst severity across all findings → MISP threat_level_id.
// MISP: 1=High, 2=Medium, 3=Low, 4=Undefined. Effective severity (#3199): a dismissed finding counts as Info.
function worstThreatLevel(state: InvestigationState): string {
  for (const sev of ["Critical", "High", "Medium", "Low"]) {
    if (state.findings.some((f) => getEffectiveSeverity(f) === sev)) {
      if (sev === "Critical" || sev === "High") return "1";
      if (sev === "Medium") return "2";
      return "3"; // Low
    }
  }
  return "4"; // Undefined (no findings, or Info-only)
}

// Map a Companion IOC type to a MISP attribute type + category. Returns null for unmappable types.
function mapIocType(ioc: IOC): { type: string; category: string } | null {
  switch (ioc.type) {
    case "ip":
      return { type: "ip-dst", category: "Network activity" };
    case "domain":
      return { type: "domain", category: "Network activity" };
    case "url":
      return { type: "url", category: "External analysis" };
    case "file":
      return { type: "filename", category: "Payload delivery" };
    case "process":
      return { type: "filename", category: "Artifacts dropped" };
    case "hash": {
      const len = ioc.value.replace(/\s/g, "").length;
      if (len === 32) return { type: "md5", category: "Payload delivery" };
      if (len === 40) return { type: "sha1", category: "Payload delivery" };
      if (len === 64) return { type: "sha256", category: "Payload delivery" };
      return { type: "md5", category: "Payload delivery" }; // best guess for unknown hash length
    }
    default:
      return null; // "other" — no reliable MISP type
  }
}

// Map a forensic timeline event to a MISP attribute. MISP ships no default "timeline" object
// template, so the event's time window is carried via the native attribute `first_seen`/
// `last_seen` fields instead — a portable equivalent that needs no template registered on the
// target instance. `value` embeds the timestamp + description so re-pushing the same event
// dedupes the same way IOC attributes do (existing attribute value, case-insensitive).
// Returns null for an unparseable timestamp (mirrors the Timesketch mapper's skip behaviour).
function mapTimelineEvent(event: ForensicEvent): MispAttrBody | null {
  if (Number.isNaN(Date.parse(event.timestamp))) return null;

  const meta: string[] = [];
  if (event.asset) meta.push(`asset: ${event.asset}`);
  if (event.sources?.length) meta.push(`source: ${event.sources.join(", ")}`);
  if (event.mitreTechniques?.length) meta.push(`mitre: ${event.mitreTechniques.join(", ")}`);
  if (event.count && event.count > 1) meta.push(`occurrences: ${event.count}`);

  return {
    type: "text",
    category: "Internal reference",
    value: `[${event.timestamp}] ${event.description || "(event)"}`.slice(0, 65000),
    to_ids: false,
    comment: meta.join(" | ") || undefined,
    first_seen: event.timestamp,
    last_seen: event.endTimestamp,
  };
}

// Collect unique MITRE technique IDs from all findings.
function collectMitre(state: InvestigationState): string[] {
  const seen = new Set<string>();
  for (const f of state.findings) for (const t of f.mitreTechniques) seen.add(t);
  return [...seen];
}

export async function pushCaseToMisp(
  client: MispPushClientLike,
  input: MispPushInput,
  options: MispPushOptions = {},
): Promise<MispPushResult> {
  const warnings: string[] = [];
  const attributes = { added: 0, existing: 0, skipped: 0 };
  const timeline = { added: 0, existing: 0, skipped: 0 };
  let tags = 0;

  // 1. Connectivity / auth (fatal — nothing works without this).
  await client.ping();

  // 2. Find-or-create the MISP event via the idempotency tag.
  const caseTag = `${COMPANION_TAG_PREFIX}${input.caseId}`;
  // A failed search is fatal (#2776): treating it as "no prior event" would create a duplicate
  // event carrying a second copy of the whole timeline.
  let eventId: string | null;
  try {
    eventId = await client.findEventByTag(caseTag);
  } catch (err) {
    throw lookupFailed("could not search MISP for this case's earlier event", err);
  }
  let created = false;
  const eventInfo = `DFIR Companion: ${input.caseId}`;

  if (!eventId) {
    const date = new Date().toISOString().slice(0, 10); // YYYY-MM-DD
    const body: MispEventCreate = {
      info: eventInfo,
      threat_level_id: worstThreatLevel(input.state),
      analysis: options.analysis ?? "1", // ongoing
      distribution: options.distribution ?? "0", // org only (OPSEC-safe default)
      date,
    };
    eventId = await client.createEvent(body);
    created = true;
    // Tag with the idempotency tag so subsequent pushes find this event. This one is load-bearing:
    // without it findEventByTag can't match, so the NEXT push creates a second event carrying a
    // duplicate copy of the whole timeline. Say that plainly rather than emitting a bare error.
    try {
      await client.addTagToEvent(eventId, caseTag);
      tags += 1;
    } catch (err) {
      warnings.push(
        `could not attach the case tag "${caseTag}" (${err instanceof Error ? err.message : String(err)}) — ` +
          `re-pushing this case will CREATE A DUPLICATE EVENT instead of updating event ${eventId}, ` +
          `because that tag is how a prior push is found`,
      );
    }
  }

  // 3. List existing attributes for dedupe. Fatal on an event that already existed (#2776): an
  //    empty set would re-add every IOC and timeline attribute. A just-created event has none,
  //    so there is nothing to duplicate and the push carries on.
  const existingValues = new Set<string>();
  try {
    for (const a of await client.listAttributes(eventId)) {
      existingValues.add(a.value.trim().toLowerCase());
    }
  } catch (err) {
    if (!created) throw lookupFailed(`could not read the attributes already on MISP event ${eventId}`, err);
  }

  // 4. Push IOCs as MISP attributes.
  for (const ioc of input.state.iocs) {
    // Value hygiene (#177) runs FIRST — the mapped MISP type depends on the value (hash length),
    // so it has to see the bare indicator. MISP validates every attribute value and rejects a
    // malformed one with a 403 that is historically indistinguishable from an API-key problem.
    // Repair what is repairable (a case written before ingest-time normalization still holds
    // "10.10.20.15 (DC01)"), and skip the rest HERE, naming the real reason, rather than
    // collecting remote rejections.
    const repaired = repairIocValue(ioc);
    const value = repaired?.value ?? "";
    if (!value || !isWellFormedIocValue(ioc.type, value)) {
      attributes.skipped += 1;
      warnings.push(
        `ioc skipped (not a valid ${ioc.type} value — MISP would reject it): ${short(ioc.value)}`,
      );
      continue;
    }
    const mapped = mapIocType({ ...ioc, value });
    if (!mapped) {
      attributes.skipped += 1;
      warnings.push(`ioc skipped (no MISP type for "${ioc.type}"): ${short(value)}`);
      continue;
    }
    const key = value.toLowerCase();
    if (existingValues.has(key)) {
      attributes.existing += 1;
      continue;
    }
    // The annotation that was split out of the value rides along as the attribute comment, so the
    // host label survives the export instead of being lost with the malformed value.
    const note = ioc.note ?? repaired?.note;
    // #1266: a client-reported value (a sender-controlled header, never an observed network fact)
    // is still worth sharing as context, but never flagged for automated blocking — to_ids off,
    // and the comment says why so the receiving analyst sees the qualification, not just a bare IP.
    // #1471: a mentioned value gets the same kind of comment; its to_ids is deliberately left as
    // for a plain value of its type (recorded decision). Both comments reach only an attribute
    // created by this push — an attribute already in the event was skipped above, before this.
    const clientReported = ioc.provenance === "client-reported";
    const qualifier = clientReported
      ? CLIENT_REPORTED_COMMENT
      : ioc.provenance === "mentioned"
        ? MENTIONED_COMMENT
        : undefined;
    const comment = qualifier ? `${qualifier}${note ? ` — ${note}` : ""}` : note;
    const body: MispAttrBody = {
      type: mapped.type,
      value,
      category: mapped.category,
      to_ids:
        !clientReported &&
        (ioc.type === "ip" || ioc.type === "domain" || ioc.type === "hash" || ioc.type === "url"),
      ...(comment ? { comment } : {}),
    };
    try {
      await client.addAttribute(eventId, body);
      existingValues.add(key);
      attributes.added += 1;
    } catch (err) {
      attributes.skipped += 1;
      warnings.push(`ioc "${short(value)}": ${(err as Error).message}`);
    }
  }

  // 4b. Push the forensic timeline as attributes carrying the time window (first_seen/last_seen)
  //     plus a description/metadata comment. Same value-based dedupe set as IOCs above, so a
  //     re-push only adds events that aren't already on the event.
  //     The timeline is unbounded, so it is capped: the most severe events are selected first
  //     (so the cut drops Info noise rather than the findings that matter), then pushed in
  //     chronological order so the MISP event still reads as a timeline.
  const limit = options.timelineLimit ?? DEFAULT_TIMELINE_LIMIT;
  const allEvents = input.state.forensicTimeline;
  const selected = (
    allEvents.length > limit
      ? [...allEvents].sort((a, b) => severityRank(a.severity) - severityRank(b.severity)).slice(0, limit)
      : [...allEvents]
  ).sort(byEventTime);
  if (allEvents.length > limit) {
    timeline.skipped += allEvents.length - limit;
    warnings.push(
      `timeline truncated: pushed the ${limit} most severe of ${allEvents.length} events ` +
        `(raise options.timelineLimit to push more)`,
    );
  }

  let consecutiveFailures = 0;
  for (const [idx, event] of selected.entries()) {
    const mapped = mapTimelineEvent(event);
    if (!mapped) {
      timeline.skipped += 1;
      warnings.push(`timeline event skipped (unparseable timestamp): ${event.id}`);
      continue;
    }
    const key = mapped.value.trim().toLowerCase();
    if (existingValues.has(key)) {
      timeline.existing += 1;
      continue;
    }
    try {
      await client.addAttribute(eventId, mapped);
      existingValues.add(key);
      timeline.added += 1;
      consecutiveFailures = 0;
    } catch (err) {
      timeline.skipped += 1;
      consecutiveFailures += 1;
      warnings.push(`timeline event "${event.id}": ${(err as Error).message}`);
      if (consecutiveFailures >= MAX_CONSECUTIVE_FAILURES) {
        // MISP is down/hung — abandon the rest rather than paying the request timeout per
        // remaining event. The push stays idempotent: a later re-push resumes where this
        // stopped, because everything already added is deduped by value.
        const remaining = selected.length - idx - 1;
        if (remaining > 0) timeline.skipped += remaining;
        warnings.push(
          `timeline push aborted after ${MAX_CONSECUTIVE_FAILURES} consecutive MISP failures ` +
            `(${remaining} event(s) not attempted) — re-push once MISP is healthy`,
        );
        break;
      }
    }
  }

  // 5. Attach MITRE technique tags (non-fatal — MISP may reject a tag this instance won't accept).
  // `tags` counts tags that ACTUALLY attached: addTagToEvent throws on MISP's HTTP-200-with-
  // `saved:false` rejection, so a rejected tag is no longer counted as applied. Failures are
  // summarised as ONE warning rather than one per technique, which would drown the warning list.
  const tagFailures: string[] = [];
  for (const tech of collectMitre(input.state)) {
    try {
      await client.addTagToEvent(eventId, `mitre-attack:${tech}`);
      tags += 1;
    } catch (err) {
      tagFailures.push(tech);
      if (tagFailures.length === 1) {
        warnings.push(
          `MITRE tag "mitre-attack:${tech}" was rejected by MISP: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }
  }
  if (tagFailures.length > 1) {
    warnings.push(
      `${tagFailures.length} MITRE tags could not be attached (first reason above): ${tagFailures.slice(0, 8).join(", ")}${tagFailures.length > 8 ? ", …" : ""}`,
    );
  }

  return {
    eventId,
    eventInfo,
    created,
    attributes,
    timeline,
    tags,
    eventUrl: options.baseUrl ? `${options.baseUrl.replace(/\/+$/, "")}/events/view/${eventId}` : undefined,
    warnings,
  };
}
