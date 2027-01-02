import { z } from "zod";
import { AI_EXTRACTIONS } from "./aiRowTypes.js";
import { answerText, answerTextList } from "./looseAnswer.js";
import { canonicalEventEnvelopeSchema } from "./canonicalEvent.js";
import { tagNaiveAsUtc } from "./naiveTimestamp.js";
import { fileIdentitySchema } from "./fileIdentity.js";
import { importerDisplaySchema } from "./viewFields.js";
import { withoutPostureClaim } from "./postureRows.js";

// Shared parser for a key-question status; junk falls back to "unknown".
export const questionStatusSchema = z
  .enum(["answered", "partial", "unknown", "unanswerable"])
  .catch("unknown");

// The status synthesis may set. "unanswerable" is Watson's, set only through an analyst's
// approval, so from these models it reads as "unknown" like any other value they may not use.
export const modelQuestionStatusSchema = z.enum(["answered", "partial", "unknown"]).catch("unknown");

// Enums use .catch(fallback) so ONE unexpected value (e.g. an IOC type of "malware")
// maps to the fallback instead of rejecting the ENTIRE synthesis response.
const severity = z.enum(["Critical", "High", "Medium", "Low", "Info"]);
// See ForensicEvent.sharingMarking / tlp.ts (#933 item 21). Declared locally, same convention as
// `severity` above, rather than importing stateTypes.ts's own TLP_LABELS — this schema validates
// external input, tlp.ts's own type is the internal contract, and the two are kept in sync by
// hand the same way `severity` already is.
const tlpLabel = z.enum(["RED", "AMBER_STRICT", "AMBER", "GREEN", "CLEAR"]);
const tlpMarking = z.union([
  z.object({ label: tlpLabel }),
  z.object({ label: z.literal("unrecognized"), raw: z.union([z.string(), z.number()]) }),
]);
const iocType = z.enum(["ip", "domain", "hash", "file", "process", "url", "sid", "other"]);

// A structured collection directive (investigation-guidance #8) — where/what to collect. Every field is
// optional + lenient so a partial model reply still parses; sanitized/validated (host vs known
// endpoints) at the consumer, not here.
const collectDirective = z
  .object({
    host: z.string().optional().catch(undefined),
    artifact: z.string().optional().catch(undefined),
    logSource: z.string().optional().catch(undefined),
    expectedOutcome: z.string().optional().catch(undefined),
    windowStart: z.string().optional().catch(undefined), // #3231: UTC period the request is about
    windowEnd: z.string().optional().catch(undefined),
  })
  .optional();

// Finding ids the DETERMINISTIC backfills mint. These are not names — they are a PROVENANCE
// CLAIM, and three separate passes act on it: `carryOutOfWindowFindings` re-attaches only these
// across a narrowed window (#751), and each backfill treats one it already sees in state as its own
// work being done and skips (activityWaves.ts, gapDetect.ts). The minting sites import these, so
// the list the merge enforces and the list the backfills write can never drift apart.
export const AUTO_FINDING_ID_PREFIX = "f-auto-";
export const GAP_FINDING_ID_PREFIX = "f-gap-";
export const WAVES_FINDING_ID = "f-waves";
/** A Defender action followed by a start of the same file (defenderEpisodeFindings.ts, #964). */
export const DEFENDER_FINDING_ID_PREFIX = "f-defender-";
/** Commands present in a logged PowerShell script record that no finding accounts for (#1531). */
export const SCRIPT_COMMAND_FINDING_ID_PREFIX = "f-cmd-";
/** C2 settings defined in a logged PowerShell script record that no finding names (#1959). */
export const SCRIPT_C2_FINDING_ID_PREFIX = "f-c2cfg-";
export const ENTRA_RISK_FINDING_ID_PREFIX = "f-entrarisk-";

export const RESERVED_FINDING_ID_PREFIXES: readonly string[] = [
  AUTO_FINDING_ID_PREFIX,
  GAP_FINDING_ID_PREFIX,
  DEFENDER_FINDING_ID_PREFIX,
  SCRIPT_COMMAND_FINDING_ID_PREFIX,
  SCRIPT_C2_FINDING_ID_PREFIX,
  ENTRA_RISK_FINDING_ID_PREFIX,
];

/** True for an id only a deterministic backfill is allowed to mint. */
export function isDeterministicFindingId(id: string): boolean {
  return id === WAVES_FINDING_ID || RESERVED_FINDING_ID_PREFIXES.some((p) => id.startsWith(p));
}

// What a model finding wearing a reserved id is renamed to. The ORIGINAL id is kept inside the new
// one: the rename is a downgrade of a provenance claim, not a redaction, and an analyst comparing a
// report against a raw model response should still be able to find the row.
export const MODEL_FINDING_ID_PREFIX = "f-model-";
// Findings the analyst applied from Watson (`f-watson-<8 hex>`). Reserved so a model cannot mint one,
// but NOT deterministic: a Watson finding is identified by `author: "watson"`, never by its prefix.
export const WATSON_FINDING_ID_PREFIX = "f-watson-";

/**
 * Ids the model may not MINT — the backfills' three, the rename target namespace, and Watson's.
 *
 * That last one is not tidiness. `renameForgedFindingIds` REUSES a canonical name the case already
 * holds, on the strength of it only ever coming from renaming that exact id — which is what stops a
 * repeated invention from stacking a `-2` duplicate on every window. A model free to write
 * `f-model-…` itself would break that reasoning: it could plant `f-model-f-auto-e5` as an unrelated
 * finding in one window, and a forged `f-auto-e5` in the next would be folded onto it and overwrite
 * it. Closing the namespace is what makes the reuse provable without a persisted provenance field.
 *
 * Distinct from `isDeterministicFindingId` on purpose: that one answers "did a BACKFILL mint this",
 * which `carryOutOfWindowFindings` acts on, and a renamed model finding must never qualify.
 */
function isReservedFindingId(id: string): boolean {
  return (
    isDeterministicFindingId(id) ||
    id.startsWith(MODEL_FINDING_ID_PREFIX) ||
    id.startsWith(WATSON_FINDING_ID_PREFIX)
  );
}

const namedLocationDefSchema = z.object({
  name: z.string(),
  trusted: z.boolean(),
  cidrs: z.array(z.string()),
});

const MAX_CONFIDENCE_REASON = 500;

export const deltaSchema = z.object({
  findings: z.array(
    z.object({
      id: z.string().min(1),
      severity: severity.catch("Medium"),
      confidence: z.number().min(0).max(100).optional().catch(undefined),
      // #1579: a long reason is shortened, never silently deleted — claude-sonnet-5 writes reasons
      // past 500 characters, and dropping them left a bare confidence number with no reason.
      confidenceReason: z
        .preprocess(
          (v) =>
            typeof v === "string" && v.length > MAX_CONFIDENCE_REASON
              ? `${v.slice(0, MAX_CONFIDENCE_REASON - 1)}…`
              : v,
          z.string().max(MAX_CONFIDENCE_REASON).optional(),
        )
        .catch(undefined),
      title: z.string().min(1),
      description: answerText,
      relatedIocs: answerTextList,
      mitreTechniques: answerTextList,
      status: z.enum(["open", "confirmed", "dismissed"]).catch("open"),
      // Synthesis only: the forensic-event ids this finding is based on. Used to
      // back-link events to the correct findings (extraction can't know finding ids).
      relatedEventIds: answerTextList.optional(),
      // Rabbit-hole detection (investigation-guidance #13): the model's relevance verdict for genuine-
      // but-possibly-unrelated activity. 'unrelated-but-real' = real, but NOT part of THIS incident's
      // attack path (a separate issue to park); 'undetermined' = unsure. The deterministic connectedness
      // pass is authoritative for 'connected'/'disconnected'; this only refines a disconnected finding.
      relevance: z.enum(["connected", "unrelated-but-real", "undetermined"]).optional().catch(undefined),
    }),
  ),
  iocs: z.array(
    z.object({
      id: z.string().min(1),
      type: iocType.catch("other"),
      value: z.string().min(1),
      // Authoritative source-event links (set by the deterministic importers via pipeline.ts, never
      // by AI synthesis). Optional — absent for every existing caller.
      extractedFrom: z.array(z.string()).optional(),
      // #1266 / #1459: extraction-time provenance, set only by deterministic importers (emailImport.ts's
      // originatingIp; every free-text scraper); stripped from every model response below, same as
      // extractedFrom.
      provenance: z.enum(["client-reported", "mentioned"]).optional(),
      // #2543: the importer's one-line context for the value; deterministic importers only — stripped
      // from every model response below, so a model can never plant text beside an indicator.
      note: z.string().max(500).optional().catch(undefined),
    }),
  ),
  mitreTechniques: z.array(
    z.object({
      id: z.string().min(1),
      name: answerText,
    }),
  ),
  // #1579: a model sometimes writes an open thread as bare text. The text becomes both id and
  // description (so the same question re-asked later dedups by id), and a blank string is dropped —
  // rejecting the whole answer over this lost the import's entire AI extraction.
  threadsOpened: z.preprocess(
    (v) =>
      Array.isArray(v)
        ? v.flatMap((t: unknown) =>
            typeof t !== "string" ? [t] : t.trim() ? [{ id: t.trim(), description: t.trim() }] : [],
          )
        : v,
    z.array(z.object({ id: z.string().min(1), description: answerText })),
  ),
  threadsClosed: answerTextList, // thread ids
  timelineNote: answerText,
  summary: answerText,
  // Sandbox detonation records (#932 item 5) — written by the sandbox importer, never by the model.
  // Unioned by (sha256, source, runId) in mergeDelta; a record whose sha256 is not 64 hex is dropped
  // there. Optional: every other producer of a delta omits it.
  labIntel: z
    .array(
      z.object({
        sha256: z.string(),
        source: z.string(),
        runId: z.string().default("").catch(""),
        verdict: z.enum(["malicious", "suspicious", "unknown"]).catch("unknown"),
        score: z.number().default(0).catch(0),
        family: z.string().default("").catch(""),
        signatures: z.array(z.string()).default([]).catch([]),
        detonatedAt: z.string().default("").catch(""),
        importedAt: z.string().default("").catch(""),
      }),
    )
    .optional(),
  // The renames a Windows-log import learned and the collector identities it saw (#1495) —
  // written by the deterministic importers, never by the model (stripped in stripAiExtractedFrom).
  hostRenames: z
    .array(
      z.object({
        formerName: z.string().min(1),
        currentName: z.string().min(1),
        until: z.string().min(1),
        basis: z.enum(["6011", "machine-account", "sam-domain", "collector", "analyst"]),
      }),
    )
    .optional(),
  collectorHostnames: z.array(z.string().min(1)).optional(),
  // Cloud principal id → name facts a cloud importer learned (#2490) — deterministic importers only,
  // never the model (stripped in stripAiExtractedFrom).
  principalNames: z
    .array(z.object({ id: z.string().min(1), names: z.array(z.string().min(1)).min(1) }))
    .optional(),
  // Named locations an Entra audit import read (#4011) — deterministic importers only, like the above.
  namedLocations: z
    .array(
      z.object({
        key: z.string().min(1),
        at: z.string(),
        before: namedLocationDefSchema.nullable().optional(),
        after: namedLocationDefSchema.nullable().optional(),
      }),
    )
    .optional(),
  // Real incident events with their actual timestamps, extracted from the evidence.
  forensicEvents: z
    .array(
      z.object({
        id: z.string().min(1),
        // Evidence origin (#932 item 5). Promotion parses through this schema; without the field
        // a promoted lab row would arrive in the forensic timeline as a host observation.
        origin: z.enum(["lab", "collector"]).optional().catch(undefined),
        // Importer-only (#2684): the timestamp is the scanner's time, not the artifact's own.
        timeBasis: z.literal("scan").optional().catch(undefined),
        // The name the record wrote (#1495); importer-only provenance, stripped from a model response.
        assetRecord: z.string().optional().catch(undefined),
        // Event's real time as shown in the artifact. A model that returns a NAIVE stamp (no "Z", no
        // offset) is tagged UTC here, at the one boundary every AI event crosses (#757) — otherwise
        // each downstream Date.parse reads it in the server's own zone, and the same delta yields a
        // different year on a non-UTC host. Lexical, so nothing is shifted; see timeUtc.ts.
        timestamp: answerText.transform(tagNaiveAsUtc),
        description: z.string().min(1),
        severity: severity.default("Info").catch("Info"),
        // Importer-only (#3727): the grade the import-time pre-grade raised this row from (#2182).
        taggerRaisedFrom: severity.optional().catch(undefined),
        mitreTechniques: answerTextList.default([]),
        relatedFindingIds: answerTextList.default([]),
        // Deterministic importers attach the canonical envelope. It remains optional so AI output and
        // legacy cases keep parsing; persistence upgrades legacy events at the read boundary.
        canonical: canonicalEventEnvelopeSchema.optional(),
        // Aggregation: when one event represents many collapsed occurrences (e.g. "20
        // failed logins"), count is the number of occurrences and endTimestamp the time
        // of the last one. Absent/1 means a single discrete event.
        count: z.number().int().positive().optional().catch(undefined),
        endTimestamp: z.string().transform(tagNaiveAsUtc).optional().catch(undefined), // tagged UTC like `timestamp` (#757)
        // Set by the DETERMINISTIC importers whose source has no year of its own (RFC 3164 syslog,
        // Cisco ASA, Snort) and by the AI log/CSV imports, which infer one. It marks the year in
        // `timestamp` as a guess, and it is the ONLY thing clampOutlierYears is allowed to re-anchor
        // (#739). Never emitted by the model — a synthesis delta that sets it is ignored downstream
        // because synthesis does not carry forensic events into the merge's create path.
        yearInferred: z.boolean().optional(),
        // Correlation identifiers (let the model tie an event to a concrete file/hash).
        sha256: z.string().optional().catch(undefined),
        md5: z.string().optional().catch(undefined),
        path: z.string().optional().catch(undefined),
        asset: z.string().optional().catch(undefined), // host/computer/FQDN the event pertains to
        sources: answerTextList.optional(),
        artifactName: z.string().optional(),
        // Identity of the single source log record (`evtx:<channel>:<EventRecordID>`) — the key
        // cross-parser correlation uses to fold one EVTX record reported by two parsers into one
        // event (#688). Set by the EVTX-derived importers; absent everywhere else.
        sourceRecordId: z.string().optional(),
        // Importer-only (#2301): the cloud source records an aggregated event stands for.
        sourceRecords: z
          .object({
            group: z.string(),
            count: z.number().int().nonnegative(),
            refs: z.array(z.string()),
            conflict: z.boolean().optional(),
            hashIdentified: z.boolean().optional(),
          })
          .optional(),
        message: z.string().optional().catch(undefined),
        veloUrl: z.string().optional(),
        // Importer-only (#1651): the partly read artifact this row came from. Stripped from model
        // deltas by stripAiExtractedFrom; carried here so a deterministic promotion keeps it.
        partlyReadArtifact: z.string().optional(),
        processName: z.string().optional().catch(undefined),
        parentName: z.string().optional().catch(undefined),
        pid: z.number().int().positive().optional().catch(undefined), // subject pid on process-creation events (cross-tool correlation)
        commandLine: z.string().optional().catch(undefined), // process-creation command line (#68 chainSignature)
        // The modification time the source artifact recorded for this file (#909 item 8). A field
        // that is not in this schema is stripped at the merge, so it would never reach the timeline.
        fileModified: z.string().optional(),
        // Importer-only (#2731): the Amcache SHA1 + size and the Autoruns signer verdict a client
        // approval can match. Stripped from model deltas by stripAiExtractedFrom.
        fileIdentity: fileIdentitySchema.optional().catch(undefined),
        ...importerDisplaySchema, // #3235, #4389: importer-only byte counters and column values
        chainSignature: z.string().optional(), // time-independent process-creation identity (#68)
        // Set only by an importer whose source carries a distribution marking (theHiveImport.ts). A
        // fabricated value REMOVES a safety gate (a made-up GREEN/CLEAR clears the analyst
        // confirmation an unmarked event requires), so ai/extraction.ts strips any model-asserted one
        // (#933 item 21, like `yearInferred`). `.catch(undefined)`: a malformed value degrades to
        // unmarked (confirmation-required) rather than rejecting the whole delta.
        sharingMarking: tlpMarking.optional().catch(undefined),
        // Phase 2 evidence-chain fields.
        action: z.enum(["write", "execute", "network_send", "network_receive"]).optional().catch(undefined),
        srcIp: z.string().optional().catch(undefined),
        dstIp: z.string().optional().catch(undefined),
        port: z.number().int().positive().optional().catch(undefined),
        aiExtraction: z.enum(AI_EXTRACTIONS).optional(), // #4064: code-stamped, never the model's
      }),
    )
    .optional(),
  // Narrative reconstruction of the attacker's path (kill-chain story).
  attackerPath: z.string().optional().catch(undefined),
  // Prose narrative of the incident for management/stakeholders.
  narrativeTimeline: z.string().optional().catch(undefined),
  // Standard DFIR questions with current answers + where to find them.
  keyQuestions: z
    .array(
      z.object({
        id: z.string().min(1),
        question: z.string().min(1),
        status: modelQuestionStatusSchema.default("unknown"),
        answer: answerText.default(""),
        pointer: answerText.default(""),
        // Finding ids this answer is based on — lets a later false-positive mark force a re-answer.
        relatedFindingIds: z.array(z.string()).default([]).catch([]),
        // Structured collection directive for an unknown/partial question (#8): where/what to collect.
        collect: collectDirective.catch(undefined),
      }),
    )
    .optional(),
  // Prioritized recommendations for the most valuable next investigative actions.
  nextSteps: z
    .array(
      z.object({
        id: z.string().min(1),
        priority: z.enum(["critical", "high", "medium", "low"]).default("medium").catch("medium"),
        action: z.string().min(1),
        rationale: answerText.default(""),
        pointer: answerText.default(""),
        // Structured collection directive (#8) for a collection-type step + the findings it advances.
        collect: collectDirective.catch(undefined),
        relatedFindingIds: z.array(z.string()).default([]).catch([]),
      }),
    )
    .optional(),
  // Candidate explanations for the observed activity (issue #140 — hypothesis-driven mode). Title is
  // NOT .min(1) so a blank one doesn't reject the whole array — sanitizeHypotheses drops it. These are
  // merged into the per-case HypothesisStore (refresh-pristine / freeze-touched), not InvestigationState.
  hypotheses: z
    .array(
      z.object({
        title: z.string().default("").catch(""),
        description: z.string().default("").catch(""),
        expectedOutcome: z.string().default("").catch(""),
        status: z.enum(["open", "supported", "refuted", "unknown"]).default("open").catch("open"),
        relatedTechniques: z.array(z.string()).default([]).catch([]),
        relatedEventIds: z.array(z.string()).default([]).catch([]),
        relatedIocIds: z.array(z.string()).default([]).catch([]),
        // ACH-style analysis (investigation-guidance #14): events INCONSISTENT with this explanation, and
        // the single artifact (host + artifact) that would best separate it from the leading alternative.
        contradictingEventIds: z.array(z.string()).default([]).catch([]),
        discriminator: z.string().default("").catch(""),
        // The claim's own host scope (#1110) — "hosts" (then also give subjectHosts) or "caseWide".
        // Raw and unvalidated here; sanitizeHypotheses resolves/validates against real case hosts and
        // treats anything else (including this field simply being omitted) as unknown scope.
        subjectScope: z.string().default("").catch(""),
        subjectHosts: z.array(z.string()).default([]).catch([]),
      }),
    )
    .optional(),
  // Structured analytical-uncertainty ledger (issue #73). Distinct from `hypotheses` (competing
  // explanations to test): each entry is ONE claim/topic with an explicit epistemic status —
  // confirmed vs inferred vs speculated vs unknown — plus the basis it rests on and the gap needed to
  // resolve it. Forces the model to separate known facts from inference so an inferred conclusion is
  // never presented as confirmed. All fields lenient/defaulted so a partial reply still parses;
  // sanitizeUncertainties then requires a topic, coerces status, trims/dedupes/caps. Merged into
  // InvestigationState (replace-wholesale, like keyQuestions/nextSteps).
  uncertainties: z
    .array(
      z.object({
        topic: z.string().default("").catch(""),
        status: z
          .enum(["confirmed", "inferred", "speculated", "unknown"])
          .default("unknown")
          .catch("unknown"),
        basis: z.string().default("").catch(""),
        gap: z.string().default("").catch(""),
      }),
    )
    .optional(),
  // Second-look loop (investigation-guidance #11): data the model knows it was NOT shown (only a
  // sample of the timeline is included in the prompt). Each request is resolved AFTER synthesis against
  // the complete raw record (super-timeline + omitted scoped events); matches are promoted for one
  // bounded re-synthesis, and a request that matches nothing becomes a collection lead. Lenient/optional
  // so a model that omits it (or fills it partially) still parses. Consumed in pipeline.ts, not merged.
  evidenceRequests: z
    .array(
      z.object({
        host: z.string().optional().catch(undefined),
        timeWindow: z
          .object({
            from: z.string().optional().catch(undefined),
            to: z.string().optional().catch(undefined),
          })
          .optional()
          .catch(undefined),
        keywords: z.array(z.string()).default([]).catch([]),
        reason: z.string().default("").catch(""),
      }),
    )
    .optional(),
});

export type AnalysisDelta = z.infer<typeof deltaSchema>;

// A model is SHOWN the deterministic ids: the synthesis prompt echoes every prior finding as
// `[id] title` (buildFindingsEcho), the extraction prompt does the same (buildStateSummary), and
// both tell the model to update an existing finding BY ITS ID. So the id alone cannot say who
// wrote it, and until #787 nothing checked — a model that echoed the pattern for a finding that
// did not exist minted a new one wearing deterministic provenance. It then survived every
// narrowed-scope run as if a backfill had made it, and worse: an invented `f-waves` or
// `f-gap-a-b` made the matching backfill treat its own work as already done and SKIP, so the real
// detection was never created and the model's text stood in its place.
//
// The discriminator is the case, not the string. An id already in the case is the model doing what
// it was told — updating a finding a backfill really did mint — and it is left alone. An id that
// exists nowhere is the model inventing provenance, and it is renamed to `f-model-<original>`
// before any consumer sees it. The claim itself is kept in full; only the borrowed label goes, and
// the original id stays inside the new one so the row is still findable against a raw model
// response. Every reference to the finding INSIDE the same delta is renamed with it, because
// `forensicEvents`, `keyQuestions` and `nextSteps` all carry `relatedFindingIds` and rewriting the
// finding alone would leave three dangling pointers.
//
// Applied ONCE per path. `mergeDelta` is that place for the import and MCP-agent routes. Synthesis
// runs it earlier instead, at the top of the fold, because the fold reads the RAW delta again for
// event back-links and for the model's relevance verdict and would drop both for a finding renamed
// underneath it; it then hands those settled ids to the merge as `knownFindingIds`, which is what
// keeps the merge from renaming them a second time. Re-running this blind is NOT a no-op — an id it
// already moved into the `f-model-` namespace is reserved, so a second pass would move it again.
// Deterministic importers are unaffected: every one of them builds `findings: []`.
export function renameForgedFindingIds(delta: AnalysisDelta, known: ReadonlySet<string>): AnalysisDelta {
  const remap = new Map<string, string>();
  for (const f of delta.findings) {
    if (remap.has(f.id) || known.has(f.id) || !isReservedFindingId(f.id)) continue;
    // One deterministic name per invented id, with no collision arbitration — and that is the whole
    // point. A window repeating the same invention lands on the SAME name, so it UPDATES the row an
    // earlier window created instead of appending a duplicate beside it.
    //
    // Nothing can be sitting on that name except the row this same rule already put there:
    // prefixing is injective, so two different ids never collide; and an id that survives this pass
    // unrenamed is either outside the reserved namespace (so it cannot look like one of these) or
    // already in the case — in which case the name IS its row, and landing on it is correct.
    //
    // An earlier revision suffixed a `-2` on apparent clashes. That is what must not happen: a
    // suffixed name carries no meaning the next window can reuse, so replaying one delta drifts to
    // `-3`, `-4`, and the duplicates this rule exists to prevent come back one indirection later.
    remap.set(f.id, `${MODEL_FINDING_ID_PREFIX}${f.id}`);
  }
  if (remap.size === 0) return delta;

  const rename = (id: string): string => remap.get(id) ?? id;
  const renameRefs = <T extends { relatedFindingIds: string[] }>(rows: T[]): T[] =>
    rows.map((r) => ({ ...r, relatedFindingIds: r.relatedFindingIds.map(rename) }));
  // A question's answer/pointer and a next step's action/rationale name findings in PROSE as well,
  // and that prose is not decoration: reconsiderKeyQuestions matches finding ids inside it to force
  // a stale answer back to "unknown". Left alone, the text would keep citing the reserved id while
  // the structured link moved — and would then point at whatever finding a backfill later mints
  // under that id. Exact-token only, so `f-auto-e5` never matches inside `f-auto-e50`.
  // Boundaries and case-insensitivity match `textMentionsFindingId` exactly, because that is the
  // function whose behaviour this has to stay true to: it is what reads a finding id back out of
  // prose, and it accepts `F-AUTO-E5` for `f-auto-e5`. A stricter matcher here would leave the one
  // spelling that function still resolves — pointing it at whatever a backfill later mints.
  const idPattern = new RegExp(
    `(?<![\\w-])(?:${[...remap.keys()]
      .sort((a, b) => b.length - a.length)
      .map((id) => id.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
      .join("|")})(?![\\w-])`,
    "gi",
  );
  // Case-insensitive matching needs an unambiguous target. `f-auto-E5` and `f-auto-e5` are two
  // DIFFERENT findings to mergeDelta, which compares ids exactly — so folding them onto one
  // lowercase key would rewrite prose for both to whichever was mapped last, pointing half the
  // citations at the wrong finding. An exact hit always wins; the case-insensitive lookup is built
  // only for keys no other id shares, and an ambiguous token is left exactly as the model wrote it.
  // Ambiguity is decided over EVERY id in play, not just the renamed ones. An id that is NOT
  // renamed still owns its prose citations — `f-auto-E5` already in the case is a finding the model
  // may legitimately cite — and counting only the renamed ids would call `f-auto-e5` unambiguous
  // and send that citation to the renamed finding instead. A near-miss redirect is worse than no
  // rewrite: it moves a claim onto evidence that was never its own.
  const lowerCollisions = new Map<string, number>();
  for (const id of new Set([...delta.findings.map((f) => f.id), ...known])) {
    const lower = id.toLowerCase();
    lowerCollisions.set(lower, (lowerCollisions.get(lower) ?? 0) + 1);
  }
  const byLowerId = new Map(
    [...remap]
      .filter(([from]) => lowerCollisions.get(from.toLowerCase()) === 1)
      .map(([from, to]) => [from.toLowerCase(), to]),
  );
  const renameText = (text: string): string =>
    text.replace(idPattern, (token) => remap.get(token) ?? byLowerId.get(token.toLowerCase()) ?? token);
  const renameProse = <T extends Record<string, unknown>>(row: T, fields: readonly (keyof T)[]): T => {
    const patched: Partial<T> = {};
    for (const field of fields) {
      const value = row[field];
      if (typeof value === "string" && value) patched[field] = renameText(value) as T[keyof T];
    }
    return { ...row, ...patched };
  };
  return {
    ...delta,
    // A finding's OWN prose cites ids too, and leaving one behind is the worst placement of all:
    // the row would keep naming the reserved id while wearing a different one, and the backfill it
    // no longer blocks then mints that id for a real finding — so the text ends up pointing at
    // somebody else's evidence. Every finding is swept, not just the renamed ones: an untouched
    // finding can cite a renamed one just as easily.
    //
    // NOT the title. A finding false-positive marker stores a title keyword and `applyFalsePositive`
    // matches it against the title by substring — so editing a title breaks the marker, and a
    // finding the analyst explicitly rejected comes back on the next synthesis. A stale id in a
    // title is visible; an undone rejection is not, and it is the analyst's call being overturned.
    findings: delta.findings.map((f) => {
      const swept = renameProse(f, ["description", "confidenceReason"]);
      return remap.has(f.id) ? { ...swept, id: rename(f.id) } : swept;
    }),
    ...(delta.forensicEvents ? { forensicEvents: renameRefs(delta.forensicEvents) } : {}),
    // An opened thread is persisted in `openThreads` and stays there until an analyst closes it,
    // so a reserved id in its description outlives the finding that carried it by longer than
    // anything else here.
    threadsOpened: delta.threadsOpened.map((t) => renameProse(t, ["description"])),
    ...(delta.keyQuestions
      ? { keyQuestions: renameRefs(delta.keyQuestions).map((q) => renameProse(q, ["answer", "pointer"])) }
      : {}),
    ...(delta.nextSteps
      ? {
          nextSteps: renameRefs(delta.nextSteps).map((n) =>
            renameProse(n, ["action", "rationale", "pointer"]),
          ),
        }
      : {}),
    // The kill-chain narrative is prompted for "citing finding ids and times", and stateMerge
    // persists it verbatim — so it carries the same dangling reference the structured links no
    // longer do. The uncertainty ledger's free text can name one too.
    ...(delta.attackerPath ? { attackerPath: renameText(delta.attackerPath) } : {}),
    ...(delta.narrativeTimeline ? { narrativeTimeline: renameText(delta.narrativeTimeline) } : {}),
    // Both of these are persisted as well — `summary` becomes `lastSummary` and feeds the report
    // and the next run's prompt, `timelineNote` becomes a timeline row — so a reserved id left in
    // either outlives the finding that carried it.
    ...(delta.summary ? { summary: renameText(delta.summary) } : {}),
    ...(delta.timelineNote ? { timelineNote: renameText(delta.timelineNote) } : {}),
    ...(delta.uncertainties
      ? { uncertainties: delta.uncertainties.map((u) => renameProse(u, ["basis", "gap"])) }
      : {}),
  };
}

// A model citing an event sometimes decorates its id (#1693): it echoes the prompt row's own
// punctuation (`~[id]`, synthesisPromptEvents.ts), prefixes it (`e_cld-e1`), or changes its case.
// Every reader downstream matches ids exactly, so an undecorated miss drops the finding's evidence
// and the High backfill raises the same events again as a second, auto finding.
const MODEL_EVENT_ID_PREFIX = /^(?:e_|evt[-_]|event[-_])/i;

/**
 * A resolver from a cited id to the known event it names, or the id unchanged. Three tiers, first
 * hit wins:
 *  1. the id exactly — a real id is never rewritten, even when a stripped form also exists;
 *  2. the id without prompt punctuation (`~`, one `[...]`), exactly — the model copied the row;
 *  3. every looser reading (case-folded, prefix-stripped, both) must name ONE event. Two readings
 *     naming different events (`E_X` with `e_x` and `x` both present) is a guess, and a wrong
 *     evidence link is worse than a dangling one, so the id stays as sent.
 * The case-folded index is built once, and only when some id reaches tier 3.
 */
function citedEventIdResolver(known: ReadonlySet<string>): (cited: string) => string {
  let byLower: Map<string, string | null> | undefined;
  const folded = (id: string): string | null | undefined => {
    if (!byLower) {
      byLower = new Map();
      for (const k of known) {
        const key = k.toLowerCase();
        byLower.set(key, byLower.has(key) ? null : k); // null: two ids differ only by case
      }
    }
    return byLower.get(id.toLowerCase());
  };
  return (cited) => {
    if (known.has(cited)) return cited;
    const bare = cited
      .trim()
      .replace(/^~/, "")
      .replace(/^\[(.*)\]$/, "$1")
      .replace(/^~/, "")
      .trim();
    if (!bare) return cited;
    if (known.has(bare)) return bare;
    const unprefixed = bare.replace(MODEL_EVENT_ID_PREFIX, "");
    const readings = [folded(bare)];
    if (unprefixed && unprefixed !== bare) {
      readings.push(known.has(unprefixed) ? unprefixed : undefined, folded(unprefixed));
    }
    const hits = new Set(readings.filter((r): r is string => typeof r === "string"));
    const ambiguous = readings.some((r) => r === null);
    return hits.size === 1 && !ambiguous ? [...hits][0] : cited;
  };
}

/** The known event a single cited id names, or the id unchanged (see `citedEventIdResolver`). */
export function resolveCitedEventId(cited: string, known: ReadonlySet<string>): string {
  return citedEventIdResolver(known)(cited);
}

/**
 * Resolve every event a finding or hypothesis cites against `known` (#1693). Unresolvable ids stay
 * as sent — dangling, exactly as before — and a rewrite that duplicates a sibling is dropped.
 * Idempotent: an id already resolved matches exactly, so a second pass is a no-op. Returns the same
 * delta when nothing changed.
 */
export function resolveCitedEventIds(delta: AnalysisDelta, known: ReadonlySet<string>): AnalysisDelta {
  const resolveOne = citedEventIdResolver(known);
  let changed = false;
  const resolve = (ids: string[]): string[] => {
    const out = [...new Set(ids.map(resolveOne))];
    if (out.length !== ids.length || out.some((id, i) => id !== ids[i])) changed = true;
    return out;
  };
  const findings = delta.findings.map((f) =>
    f.relatedEventIds ? { ...f, relatedEventIds: resolve(f.relatedEventIds) } : f,
  );
  const hypotheses = delta.hypotheses?.map((h) => ({
    ...h,
    relatedEventIds: resolve(h.relatedEventIds),
    contradictingEventIds: resolve(h.contradictingEventIds),
  }));
  if (!changed) return delta;
  return { ...delta, findings, ...(hypotheses ? { hypotheses } : {}) };
}

/** True when some finding or hypothesis cites an event, so a merge seam knows resolving can matter. */
export function citesEvents(delta: AnalysisDelta): boolean {
  return (
    delta.findings.some((f) => (f.relatedEventIds?.length ?? 0) > 0) ||
    (delta.hypotheses ?? []).some((h) => h.relatedEventIds.length + h.contradictingEventIds.length > 0)
  );
}

// AI synthesis/extraction responses must never carry extractedFrom — that field asserts a stored
// source-event link, which only the deterministic importers (pipeline.ts) may set. Without this, a model
// response (or prompt-injected content it read from evidence) could fabricate the field and have it
// rendered as "linked" in the IOC provenance panel — a false trust claim. Strip it after schema
// validation, at every AI extraction/synthesis call site (never at the deterministic-importer ones,
// which build their deltas field-by-field and set extractedFrom via resolveExtractedFrom).
export function stripAiExtractedFrom(delta: AnalysisDelta): AnalysisDelta {
  // #1495/#2490: a model never asserts a rename, a collector or a principal's name.
  const {
    hostRenames: _renames,
    collectorHostnames: _collectors,
    principalNames: _names,
    namedLocations: _locations,
    ...rest
  } = delta;
  return {
    ...rest,
    // #1266: `provenance` is stripped with it. A model can neither MARK an IOC (a false "weak
    // evidence" claim) nor un-mark one — and because stateMerge.ts clears a marker only on an
    // incoming sighting that carries extractedFrom, a model restating a marked value cannot
    // silently restore its MISP to_ids flag either.
    iocs: delta.iocs.map(({ extractedFrom, provenance, note, ...rest }) => rest),
    // `origin` is trusted: it keeps a row out of host correlation and off the second-look pool
    // (#932 item 5). The schema carries it so deterministic promotion can transport a lab row, but
    // a model must never be able to assert it on a host observation — a prompt-injected or merely
    // weak response saying origin:"lab" would silently misclassify real evidence. Same reason
    // extractedFrom is stripped above: provenance is not the model's to claim.
    // `partlyReadArtifact` (#1651) likewise: a model claiming a read was incomplete would trigger
    // collection steps; one clearing it cannot happen, because the merge never clears it on absence.
    // `sourceRecords` (#2301) is provenance too: a model must never point an event at source records.
    // `timeBasis` (#2684): a model claiming "scan time" would mute a gap's tampering grade.
    // `fileIdentity` (#2731): a model-asserted signer or hash could match a client approval.
    // `transfer` (#3235), `viewFields` (#4389), `taggerRaisedFrom` (#3727): the importer's, not a model's.
    forensicEvents: (delta.forensicEvents ?? []).map(
      ({
        origin,
        assetRecord,
        partlyReadArtifact,
        sourceRecords,
        timeBasis,
        fileIdentity,
        transfer,
        viewFields,
        taggerRaisedFrom,
        aiExtraction,
        yearInferred, // #4440: a model's `false` would clear a mark; only a parser states a year
        ...rest
      }) => withoutPostureClaim(withoutModelCounters(yearInferred ? { ...rest, yearInferred } : rest)),
    ),
  };
}

type ModelCanonical = {
  exporterFlow?: unknown;
  webTransferJoin?: unknown;
  producer?: { ruleVersions?: string[]; sigmaMatches?: unknown };
};

// #3235: nfdump's exporter-flow block carries a byte counter the Data leaving rollup reads, and (#3613)
// the `sigma:` token and matched-rule record are what KEV matching trusts as a deterministic match. A
// model may assert neither, nor request IDs that could fold an evidence row away (#4172): importers do.
function withoutModelCounters<T extends { canonical?: ModelCanonical }>(e: T): T {
  const p = e.canonical?.producer;
  const claimsSigma =
    !!p && (p.sigmaMatches !== undefined || !!p.ruleVersions?.some((v) => v.startsWith("sigma:")));
  if (!e.canonical || (!e.canonical.exporterFlow && !e.canonical.webTransferJoin && !claimsSigma)) return e;
  const { exporterFlow: _dropped, webTransferJoin: _ids, ...canonical } = e.canonical;
  const producer = canonical.producer;
  if (!producer) return { ...e, canonical };
  const { sigmaMatches: _record, ruleVersions, ...rest } = producer;
  const kept = ruleVersions?.filter((v) => !v.startsWith("sigma:"));
  return {
    ...e,
    canonical: { ...canonical, producer: { ...rest, ...(kept ? { ruleVersions: kept } : {}) } },
  };
}

// Management-facing executive summary of the whole case (plain-language, no T-codes/hashes).
// Lenient like the others so a slightly-off model response still parses.
export const execSummarySchema = z.object({
  summary: z.string().catch(""),
});

export type ExecSummary = z.infer<typeof execSummarySchema>;

// Incident-specific remediation plan (#178) — a concrete, prioritized action list the IR team can
// execute, grounded in the case findings + ATT&CK mitigations. Markdown in a single string. Lenient.
export const remediationPlanSchema = z.object({
  plan: z.string().catch(""),
});

export type RemediationPlan = z.infer<typeof remediationPlanSchema>;

// Which OTHER case items (by id) likely share the same false-positive pattern as the anchor the
// analyst just marked (#227). Lenient: an id list, defaulting to empty on a malformed response.
export const fpSimilaritySchema = z.object({
  candidateIds: z.array(z.string()).catch([]),
});

export type FpSimilarityResult = z.infer<typeof fpSimilaritySchema>;

// AI explanation of a single forensic event in the context of the investigation (issue #141).
// Lenient (.catch) so a slightly-off model response still parses.
export const explainEventSchema = z.object({
  summary: z.string().catch(""),
  whyItMatters: z.string().catch(""),
  normalContext: z.string().catch(""),
  suspiciousIndicators: z.string().catch(""),
  attackMapping: z.string().catch(""),
  pivotQueries: z
    .array(
      z.object({
        platform: z.string().catch(""),
        query: z.string().catch(""),
        rationale: z.string().catch(""),
      }),
    )
    .catch([]),
  evidenceFor: z.string().catch(""),
  evidenceAgainst: z.string().catch(""),
  relatedEventIds: z.array(z.string()).catch([]),
});

export type ExplainEventResult = z.infer<typeof explainEventSchema>;

// On-demand hypothesis falsification review (issue #71): for each OPEN hypothesis, the plain-English
// evidence for and against it plus an ADVISORY recommended status. Lenient (.catch everywhere) so a
// partial/slightly-off model reply still parses; sanitizeHypothesisReviews then drops invented targets,
// coerces the status, and filters event ids. The recommendation is advisory — never auto-applied.
export const hypothesisReviewSchema = z.object({
  reviews: z
    .array(
      z.object({
        hypothesisId: z.string().catch(""),
        title: z.string().catch(""),
        supportingEvidence: z.array(z.string()).catch([]),
        refutingEvidence: z.array(z.string()).catch([]),
        recommendedStatus: z.enum(["open", "supported", "refuted", "unknown"]).catch("unknown"),
        rationale: z.string().catch(""),
        relatedEventIds: z.array(z.string()).catch([]),
      }),
    )
    .catch([]),
});

export type HypothesisReviewResponse = z.infer<typeof hypothesisReviewSchema>;
