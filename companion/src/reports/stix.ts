import { createHash } from "node:crypto";
import type { InvestigationState, IOC, IocEnrichment } from "../analysis/stateTypes.js";
import { actionableAssertions, assertionLabel, lastKnownAssertions } from "../analysis/intelViews.js";
import { retiredFindingIds } from "../analysis/intelRetirement.js";
import { malwareFamilies } from "./stixMalwareFamilies.js";
import { escapeBidiControls, hasBidiControl } from "../analysis/bidiControl.js";

// Build a STIX 2.1 bundle (https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html) from the
// case state — a deterministic transform, no AI, no new storage. The bundle is what every CTI
// ecosystem (OpenCTI, MISP, Anomali, ThreatConnect, …) natively ingests, so it makes a case
// portable to any TIP without vendor lock-in. Mirrors reports/markdown.ts / reports/csv.ts.
//
// Objects emitted:
//   identity      — the producing org (always) + the victim/customer org (when known)
//   report        — the case itself, object_refs pointing at everything in the bundle
//   indicator     — one per IOC that maps to a STIX observable, with a STIX `pattern`
//   attack-pattern— one per MITRE technique referenced (ATT&CK external_reference)
//   malware       — one per distinct family a threat-intel enrichment names (stixMalwareFamilies.ts)
//   relationship  — indicator →indicates→ attack-pattern (from findings) and → malware
//
// Every object id is a deterministic UUIDv5 (namespace + case id + content). `created` is the
// case's creation time and `modified` the case's `updatedAt` (never earlier than `created`), so a
// re-export after an edit keeps each object's `created` as STIX 2.1 §3.2 requires (#3198), and
// re-exporting an unchanged case produces a byte-identical bundle (stable diffs, safe to re-share).

// ---------------------------------------------------------------------------
// STIX object shapes (the subset we emit). Each SDO/SRO carries the common
// required properties plus its type-specific fields under the index signature.
// ---------------------------------------------------------------------------
export interface StixObject {
  type: string;
  spec_version: "2.1";
  id: string;
  created: string;
  modified: string;
  [key: string]: unknown;
}

export interface StixBundle {
  type: "bundle";
  id: string;
  objects: StixObject[];
}

export interface StixExportOptions {
  organization?: string; // victim/customer org → an `identity` SDO (omitted when blank)
  producer?: string; // creating org name (the investigating firm); default "DFIR Companion"
  incidentId?: string; // optional human incident id, folded into the report name
  caseCreatedAt?: string; // the case's creation time → every object's `created` (#3198)
}

// Fixed v5 namespace for DFIR Companion STIX ids. Any 16 bytes work as a namespace; this one is
// constant so ids stay reproducible across machines and releases.
const DFIR_STIX_NAMESPACE = "9b7c5e2a-1b9d-4f6c-8b2e-1a0f9c8d7e6b";

// RFC 4122 UUIDv5 (SHA-1, name-based) — deterministic id from the fixed namespace + a name.
function uuidv5(name: string): string {
  const ns = Buffer.from(DFIR_STIX_NAMESPACE.replace(/-/g, ""), "hex");
  const b = createHash("sha1").update(ns).update(name, "utf8").digest().subarray(0, 16);
  b[6] = (b[6] & 0x0f) | 0x50; // version 5
  b[8] = (b[8] & 0x3f) | 0x80; // RFC 4122 variant
  const hex = b.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

// Normalize any value to a STIX-compliant UTC timestamp; fall back when unparseable.
function stixTime(value: string | undefined, fallback: string): string {
  if (value) {
    const t = new Date(value);
    if (!Number.isNaN(t.getTime())) return t.toISOString();
  }
  return fallback;
}

/** The `created` / `modified` pair every exported object carries, plus the `updatedAt` base. */
export interface StixTimestamps {
  created: string;
  modified: string;
  updatedAt: string;
}

/**
 * `created` is the case's creation time (falls back to `updatedAt` when absent or unparseable);
 * `modified` is `updatedAt`, raised to `created` so it is never earlier (STIX forbids that).
 * Both are normalised ISO-8601 UTC strings, so a string compare orders them (#3198).
 */
export function stixTimestamps(
  updatedAt: string | undefined,
  caseCreatedAt: string | undefined,
): StixTimestamps {
  const base = stixTime(updatedAt, new Date(0).toISOString());
  const created = stixTime(caseCreatedAt, base);
  return { created, modified: created > base ? created : base, updatedAt: base };
}

// A technique ("T1059") or sub-technique ("T1059.001") id — anchored so a tactic id or free text
// never slips in. Mirrors attackLayer.ts.
const TECHNIQUE_RE = /^T\d{4}(?:\.\d{3})?$/;
function normalizeTechnique(id: string): string | null {
  const t = id.trim().toUpperCase();
  return TECHNIQUE_RE.test(t) ? t : null;
}

// Human-display text (every `name` / `description`) shows bidi controls as visible `<RLO>`-style
// markers, so a TIP never renders a masqueraded value reversed (#3910). The `pattern` is exempt on
// purpose: it is the machine-matching half of the indicator, STIX patterning has no escape for
// U+202E, and spelling it `<RLO>` would make the indicator never match the process it exists to
// catch. Ids stay keyed on the raw value too, so they are stable across exports.
export function stixDisplay(s: string): string {
  return escapeBidiControls(s);
}

/** The note an indicator description carries when its raw value holds a bidi control. */
export const STIX_BIDI_NOTE =
  "Value contains bidirectional control characters (shown as <NAME> markers in the name); the pattern keeps the exact bytes so it still matches.";

/** An indicator description, display-escaped, led by the bidi note when the raw value needs it. */
export function stixIndicatorDescription(rawValue: string, text: string): string {
  const shown = stixDisplay(text);
  return hasBidiControl(rawValue) ? `${STIX_BIDI_NOTE}\n${shown}` : shown;
}

// Escape a value for embedding inside a STIX single-quoted pattern literal.
function escPattern(s: string): string {
  return s.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
}

const HASH_ALGO: Record<number, string> = { 32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512" };
function hashAlgo(value: string): string | null {
  return /^[a-f0-9]+$/i.test(value) ? (HASH_ALGO[value.length] ?? null) : null;
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const DOMAIN_RE = /^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/;

// Best-effort observable for an `other`/unknown IOC: sniff email / url / ip / domain from the
// value, else give up (the IOC is omitted from the STIX indicators rather than emitting an
// invalid pattern — DFIR IOCs are overwhelmingly the typed kinds below, so this set is tiny).
function otherPattern(value: string): string | null {
  if (EMAIL_RE.test(value)) return `[email-addr:value = '${escPattern(value)}']`;
  if (/^https?:\/\//i.test(value)) return `[url:value = '${escPattern(value)}']`;
  if (IPV4_RE.test(value)) return `[ipv4-addr:value = '${escPattern(value)}']`;
  if (DOMAIN_RE.test(value)) return `[domain-name:value = '${escPattern(value)}']`;
  return null;
}

// Build the STIX pattern for an IOC, or null when it can't be expressed as a valid observable.
export function iocToStixPattern(ioc: IOC): string | null {
  const v = ioc.value.trim();
  if (!v) return null;
  switch (ioc.type) {
    case "ip":
      return `[${v.includes(":") ? "ipv6-addr" : "ipv4-addr"}:value = '${escPattern(v)}']`;
    case "domain":
      return `[domain-name:value = '${escPattern(v)}']`;
    case "url":
      return `[url:value = '${escPattern(v)}']`;
    case "hash": {
      const algo = hashAlgo(v);
      return algo ? `[file:hashes.'${algo}' = '${escPattern(v)}']` : null;
    }
    case "file":
      return `[file:name = '${escPattern(v)}']`;
    case "process":
      return `[process:command_line = '${escPattern(v)}']`;
    case "other":
    default:
      return otherPattern(v);
  }
}

// Worst-wins verdict across an IOC's threat-intel enrichments (malicious > suspicious > …).
const VERDICT_RANK: Record<IocEnrichment["verdict"], number> = {
  malicious: 3,
  suspicious: 2,
  harmless: 1,
  unknown: 0,
};
// #1266 / #1325: a client-reported IOC (a value read from a sender-controlled header) must not
// leave the bundle byte-identical to a sensor-observed one — every TIP ingests this export. One
// constant per consumer, like irisMap.ts / mispPush.ts. `labels` is the STIX 2.1 common property
// a TIP keeps (OpenCTI as a Label, MISP as a tag), so the marker survives import; the description
// says it first, on both branches, because "observed" would be exactly the wrong claim.
export const CLIENT_REPORTED_LINE =
  "Client-reported: value read from a sender-controlled header (X-Originating-IP / Received hop), not an observed network fact.";
const CLIENT_REPORTED_LABEL = "client-reported";
// #1459: the same treatment for a value read out of free text. A TIP that ingests this bundle
// must be able to tell a hash the collector computed from a hash a script block quotes — the
// second is a string the author knew, not a file that was on the host.
export const MENTIONED_LINE =
  "Mentioned: value read from free text (a script block, command line, message or file content), not from a structured indicator column or a collector-computed hash; no file or connection carrying it was observed.";
const MENTIONED_LABEL = "mentioned";

const INDICATOR_TYPE: Record<IocEnrichment["verdict"], string> = {
  malicious: "malicious-activity",
  suspicious: "anomalous-activity",
  harmless: "benign",
  unknown: "unknown",
};

// A STIX bundle ACTS: only actionable assertions decide an indicator's verdict (#1024); the
// summary lists every last-known assertion with its label so nothing is erased, only marked.
function worstVerdict(ioc: IOC): IocEnrichment["verdict"] | null {
  let best: IocEnrichment["verdict"] | null = null;
  for (const e of actionableAssertions(ioc)) {
    if (best === null || VERDICT_RANK[e.verdict] > VERDICT_RANK[best]) best = e.verdict;
  }
  return best;
}

// Human-readable enrichment summary, e.g. "VirusTotal: malicious (52/73 detections) | ThreatFox: malicious [revoked …]".
function enrichmentSummary(ioc: IOC): string {
  return lastKnownAssertions(ioc)
    .map((e) => {
      const label = assertionLabel(e);
      return `${e.source}: ${e.verdict}${e.score ? ` (${e.score})` : ""}${label ? ` [${label}]` : ""}`;
    })
    .join(" | ");
}

/**
 * Build a STIX 2.1 bundle from the investigation state. Pure — depends only on its arguments.
 * The state should already be scope/legitimate-filtered (the ReportWriter does this) so the
 * bundle matches the report.
 */
export function buildStixBundle(state: InvestigationState, opts: StixExportOptions = {}): StixBundle {
  const { created, modified, updatedAt: now } = stixTimestamps(state.updatedAt, opts.caseCreatedAt);
  const objects: StixObject[] = [];

  // Stable id helper: UUIDv5 over (case id + a content key) so ids are reproducible and unique
  // across cases. The key encodes the object type and its distinguishing content.
  const idFor = (type: string, key: string): string => `${type}--${uuidv5(`${state.caseId}|${type}|${key}`)}`;

  const producerName = opts.producer?.trim() || "DFIR Companion";
  const producerId = idFor("identity", `producer|${producerName}`);

  // Build a STIX object with the common required props baked in. `owner` defaults to the producer
  // identity (created_by_ref); pass false for the producer identity itself (no self-reference).
  const sdo = (type: string, id: string, props: Record<string, unknown>, owner = true): StixObject => ({
    type,
    spec_version: "2.1",
    id,
    created,
    modified,
    ...(owner ? { created_by_ref: producerId } : {}),
    ...props,
  });

  // --- identities ---------------------------------------------------------
  objects.push(
    sdo(
      "identity",
      producerId,
      {
        name: stixDisplay(producerName),
        identity_class: "organization",
        description: "Producer of this STIX bundle (DFIR Companion case export).",
      },
      false,
    ),
  );

  const victimName = opts.organization?.trim();
  if (victimName) {
    objects.push(
      sdo("identity", idFor("identity", `victim|${victimName}`), {
        name: stixDisplay(victimName),
        identity_class: "organization",
        description: "Victim / customer organization for this investigation.",
      }),
    );
  }

  // --- attack-patterns (one per referenced MITRE technique) ---------------
  // Collect every technique referenced by the case, with the best name we have for it.
  const techniqueNames = new Map<string, string>();
  const noteTechnique = (raw: string, name?: string): void => {
    const id = normalizeTechnique(raw);
    if (!id) return;
    const existing = techniqueNames.get(id);
    // Fill the name from the techniques list; never let a blank/id-only entry clobber a real name.
    if (!existing || (name?.trim() && existing === id))
      techniqueNames.set(id, name?.trim() || existing || id);
  };
  for (const t of state.mitreTechniques) noteTechnique(t.id, t.name);
  for (const f of state.findings) for (const t of f.mitreTechniques) noteTechnique(t);
  for (const e of state.forensicTimeline) for (const t of e.mitreTechniques) noteTechnique(t);

  const attackPatternId = new Map<string, string>(); // techniqueId → stix id
  for (const techId of [...techniqueNames.keys()].sort()) {
    const id = idFor("attack-pattern", techId);
    attackPatternId.set(techId, id);
    objects.push(
      sdo("attack-pattern", id, {
        name: stixDisplay(techniqueNames.get(techId) || techId),
        external_references: [{ source_name: "mitre-attack", external_id: techId }],
      }),
    );
  }

  // --- indicators (one per mappable IOC) ----------------------------------
  const indicatorId = new Map<string, string>(); // ioc.id → stix id
  for (const ioc of [...state.iocs].sort((a, b) => a.value.localeCompare(b.value))) {
    const pattern = iocToStixPattern(ioc);
    if (!pattern) continue;
    const id = idFor("indicator", `${ioc.type}|${ioc.value}`);
    indicatorId.set(ioc.id, id);
    const verdict = worstVerdict(ioc);
    const summary = enrichmentSummary(ioc);
    const base = summary
      ? `Threat-intel verdict: ${verdict} — ${summary}`
      : "Indicator observed during the investigation (no threat-intel enrichment).";
    const clientReported = ioc.provenance === "client-reported";
    const mentioned = ioc.provenance === "mentioned";
    const label = clientReported ? CLIENT_REPORTED_LABEL : mentioned ? MENTIONED_LABEL : undefined;
    const line = clientReported ? CLIENT_REPORTED_LINE : mentioned ? MENTIONED_LINE : undefined;
    objects.push(
      sdo("indicator", id, {
        name: stixDisplay(ioc.value),
        pattern, // raw on purpose — see stixDisplay
        pattern_type: "stix",
        valid_from: stixTime(ioc.firstSeen, now),
        // The verdict alone sets indicator_types; the provenance marker never touches it.
        indicator_types: [INDICATOR_TYPE[verdict ?? "unknown"]],
        // The label is what a TIP shows a human; the x_ property (STIX 2.1 §11 custom properties)
        // is what a pipeline that never reads labels can gate enforcement on.
        ...(label ? { labels: [label], x_dfir_companion_provenance: label } : {}),
        description: stixIndicatorDescription(ioc.value, line ? `${line}\n${base}` : base),
      }),
    );
  }

  // --- malware (one per distinct family an enrichment names) ---------------
  // Tags also carry context (country, ISP, file type), so only those malwareFamilies() accepts for
  // the source become objects (#4044). Group by a case-insensitive key, keeping the first-seen casing, and remember which IOCs carried each
  // so we can wire indicator →indicates→ malware edges.
  const malwareIocs = new Map<string, Set<string>>(); // tagKey → ioc ids
  const malwareName = new Map<string, string>(); // tagKey → display name
  // Only actionable assertions name a malware family (#1024): a revoked or expired tag is history.
  for (const ioc of state.iocs) {
    for (const e of actionableAssertions(ioc)) {
      for (const tag of malwareFamilies(e)) {
        const name = tag.trim();
        if (!name) continue;
        const key = name.toLowerCase();
        if (!malwareName.has(key)) malwareName.set(key, name);
        let set = malwareIocs.get(key);
        if (!set) malwareIocs.set(key, (set = new Set()));
        set.add(ioc.id);
      }
    }
  }
  const malwareId = new Map<string, string>(); // tagKey → stix id
  for (const key of [...malwareName.keys()].sort()) {
    const id = idFor("malware", key);
    malwareId.set(key, id);
    objects.push(
      sdo("malware", id, {
        name: stixDisplay(malwareName.get(key)!),
        is_family: true,
        malware_types: ["unknown"],
      }),
    );
  }

  // --- relationships ------------------------------------------------------
  // indicator →indicates→ attack-pattern, derived from findings (an IOC + a technique on the same
  // finding implies the indicator evidences that technique). Deduped by (source, target).
  const relSeen = new Set<string>();
  const pushRel = (sourceRef: string, targetRef: string): void => {
    const dedup = `${sourceRef}->${targetRef}`;
    if (relSeen.has(dedup)) return;
    relSeen.add(dedup);
    objects.push(
      sdo("relationship", idFor("relationship", `indicates|${dedup}`), {
        relationship_type: "indicates",
        source_ref: sourceRef,
        target_ref: targetRef,
      }),
    );
  };
  // indicator →indicates→ attack-pattern (#1024): an IOC whose intel assertions are ALL
  // non-actionable (expired, revoked, not returned, errored, legacy) asserts no relationship in
  // the bundle — the finding keeps its techniques in the report, the bundle does not repeat a
  // claim the intel no longer supports; an IOC with no intel at all keeps the analyst's own link.
  // A recorded "retire" decision suppresses the finding's relationships as well.
  const iocById = new Map(state.iocs.map((i) => [i.id, i]));
  // A retire decision applies only while the finding is still in the review (its intel still
  // non-actionable): a later live assertion makes the decision stale and it suppresses nothing.
  const retired = retiredFindingIds(state);
  for (const f of state.findings) {
    if (retired.has(f.id)) continue;
    const indicators = f.relatedIocs
      .filter((iid) => {
        const ioc = iocById.get(iid);
        if (!ioc) return false;
        const known = lastKnownAssertions(ioc);
        return known.length === 0 || actionableAssertions(ioc).length > 0;
      })
      .map((iid) => indicatorId.get(iid))
      .filter((x): x is string => Boolean(x));
    const patterns = f.mitreTechniques
      .map((t) => normalizeTechnique(t))
      .map((t) => (t ? attackPatternId.get(t) : undefined))
      .filter((x): x is string => Boolean(x));
    for (const src of indicators) for (const tgt of patterns) pushRel(src, tgt);
  }
  // indicator →indicates→ malware, from shared enrichment tags.
  for (const key of [...malwareName.keys()].sort()) {
    const mid = malwareId.get(key)!;
    for (const iocId of [...(malwareIocs.get(key) ?? [])].sort()) {
      const src = indicatorId.get(iocId);
      if (src) pushRel(src, mid);
    }
  }

  // --- report (references everything created above) -----------------------
  const reportName = opts.incidentId?.trim()
    ? `Incident ${opts.incidentId.trim()} — ${state.caseId}`
    : `DFIR Companion — ${state.caseId}`;
  objects.push(
    sdo("report", idFor("report", "case"), {
      name: stixDisplay(reportName),
      description: stixDisplay(
        state.lastSummary?.trim() ||
          state.attackerPath?.trim() ||
          `STIX export of DFIR Companion case ${state.caseId}.`,
      ),
      report_types: ["threat-report"],
      published: now,
      // object_refs is required and must be non-empty — the producer identity guarantees that.
      object_refs: objects.map((o) => o.id),
    }),
  );

  return { type: "bundle", id: `bundle--${uuidv5(`${state.caseId}|bundle`)}`, objects };
}
