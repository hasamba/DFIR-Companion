import type { ExcludedIocRef, IocExcludeRule } from "./iocExclude.js";
import type { HostRenameRecord } from "./hostRenameRecord.js";
import type { CanonicalEventEnvelope } from "./canonicalEvent.js";
import type { EventRevisionFields } from "./eventRevisionTypes.js";
import type { EventSourceFields, SourceRecords } from "./eventSourceTypes.js";
import type { WatsonFindingMarks, WatsonItemMark, WatsonStateMarks } from "./watsonItemTypes.js";
import type { IocAtharFields, ServiceFingerprintFields } from "./serviceFingerprintTypes.js";

export type Severity = "Critical" | "High" | "Medium" | "Low" | "Info";

// Canonical severity ranking — lower number = more severe. The single table every sort/compare on
// Severity must use (severityFloor, correlate, assetGraph, reports…). forensicGate.ts, notifications.ts
// and slashCommand.ts deliberately keep their own INVERTED (higher = more severe) encodings.
export const SEVERITY_RANK: Record<Severity, number> = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };

// Worst-wins comparator over the canonical table (ties keep `a`). The single copy every
// severity floor/rollup must use — siemImport re-exports it as `worst` for the importer tier.
export function worstSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_RANK[b] < SEVERITY_RANK[a] ? b : a;
}
export type FindingStatus = "open" | "confirmed" | "dismissed";

// Attack outcome as TWO orthogonal axes, never one verdict (#930 item 8). A blocked attack used to
// have nowhere to go: either dismissed (wrong — the detection was right) or left open at High
// (wrong — it did not succeed). #935 fixed four shipped instances of that conflation.
//
// Why two fields and not one "outcome": a finding aggregates several events, and a real chain can
// contain BOTH an execution and a later control action — a payload that ran and was then
// quarantined. One scalar forces a choice between "prevented" (false containment: it ran) and
// "observed" (loses the fact that a control acted). The IR-200 material this comes from treats
// the sequence detected → blocked/allowed/removed → retry → execution as the whole point.
//
//   execution — was the malicious action ITSELF observed? A process start supports execution, not
//               that the payload achieved its objective. `not-observed` is a claim of absence and
//               needs the coverage to back it; `unknown` is the honest default.
//   control   — what did a security control do, if anything? The five named values are the
//               source's own taxonomy for a Defender action event: detected only (none-observed),
//               blocked, allowed, removed (remediated), or unsuccessfully remediated.
//
// Authorization (was this sanctioned?) and detection correctness (did the rule misfire?) are NOT
// here — they are already the false-positive reasons `authorized-test` / `known-good-tool` and
// `detection-misfire`. Confidence stays `confidence`. Status stays `status`.
//
// The fields on Finding are MACHINE-set (a deterministic producer, recomputed every run) and are
// therefore wiped and rebuilt by synthesis like every other conclusion. The analyst's own
// statement lives in the finding-outcome side store (findingOutcome.ts) and is applied over these
// at read time — analyst wins — so a re-synthesis never erases what a human decided.
export const EXECUTION_OUTCOMES = ["observed", "not-observed", "unknown"] as const;
export type ExecutionOutcome = (typeof EXECUTION_OUTCOMES)[number];
export const CONTROL_DISPOSITIONS = [
  "blocked",
  "remediated",
  "remediation-failed",
  "allowed",
  "none-observed",
  "unknown",
] as const;
export type ControlDisposition = (typeof CONTROL_DISPOSITIONS)[number];
export type OutcomeSource = "analyst" | "machine";

// Where a row's evidence came from (#932 item 5). Absent = an observation from the incident: a host
// artifact, a log line, a cloud audit record. `lab` = produced by detonating a sample in a sandbox,
// which says what the FILE does, not what happened on any host. Lab rows never enter the forensic
// timeline: ingest appends them straight to the super-timeline, correlation refuses to union a lab
// row with a host row, and the model learns about the sample through `labIntel` on the sighting
// event that actually carries the hash. The one contamination this exists to end was a KAPE "file
// created X.exe" at Info unioned by hash with a CAPE "injects into explorer.exe" at High — the merge
// made the sandbox row primary, and a real host event was suddenly described as an injection.
// "lab": a sandbox detonation (never unioned with a host observation, correlate.ts). "wire": a
// network sensor's record of bytes in flight — a web request or a transfer (#993); a transfer
// never unions with the endpoint file that carries the same hash, the two stay side by side.
// `collector` = the case's OWN DFIR collector produced it on the host (#1477): the Velociraptor
// client's install, the tools it unpacks and runs, the PowerShell modules its artifacts execute. Set
// only by the deterministic collector rules (collectorDeployment.ts, veloDetectionNoise.ts) beside
// the Info grade they assign; the tagger never raises a row that carries it (tagger.ts), which is
// what keeps a collector-run `Add-Type … AdjPriv` from coming back as a High after import.
export type EvidenceOrigin = "lab" | "wire" | "collector";

// One sandbox detonation of one sample, as recorded in `InvestigationState.labIntel` and rendered on
// each incident event that carries the same sha256. Keyed by (sha256, source, runId).
export interface LabIntelRecord {
  sha256: string; // normalised: trimmed, lowercased, exactly 64 hex — or the record is not written
  source: string; // "CAPEv2" | "Falcon Sandbox"
  runId: string; // the report's own analysis/job id; "" when the report has none
  verdict: "malicious" | "suspicious" | "unknown";
  score: number; // the sandbox's own scale, as reported (CAPE 0-10, Falcon 0-100)
  family: string; // malware family the sandbox named, or ""
  signatures: string[]; // behavioural signature names, capped at 5, in the report's order
  detonatedAt: string; // the run's start time, normalised; "" when unknown
  importedAt: string;
}
// A dismissed finding (e.g. a confirmed false positive) keeps its ORIGINAL `severity` as an audit
// trail of what the AI/backfill pass first claimed — see the comment on Finding.severity's sibling
// grounding fields. But every severity-sorted or severity-filtered surface (dashboard panel, Markdown
// report, presentation deck, CSV export…) must stop treating a dismissed Critical as an open Critical,
// or triage-by-severity keeps surfacing resolved noise ahead of genuine open findings (INC-2026-018:
// f8, a confirmed Velociraptor.exe self-signature-collision FP, stayed severity="Critical" after
// dismissal). Call this everywhere severity drives sort order, a filter threshold, a badge, or a
// count — never read `finding.severity` directly for those purposes.
export function getEffectiveSeverity(finding: Pick<Finding, "severity" | "status">): Severity {
  return finding.status === "dismissed" ? "Info" : finding.severity;
}
export type ThreadStatus = "open" | "closed";

// One threat-intel lookup result for an IOC (VirusTotal, MalwareBazaar, AbuseIPDB…).
export interface IocEnrichment extends ServiceFingerprintFields {
  source: string; // display label, e.g. "VirusTotal" | "MalwareBazaar" | "ThreatFox"
  provider?: string; // owning provider name (e.g. "Hunting.ch") when it differs from `source` — a fan-out provider emits several sources; dedup/re-check key on this, falling back to `source`
  verdict: "malicious" | "suspicious" | "harmless" | "unknown";
  score?: string; // human summary, e.g. "52/73 detections", "100% abuse"
  detections?: number; // malicious engine count (where applicable)
  total?: number;
  tags?: string[]; // provider labels: family names mixed with context; see reports/stixMalwareFamilies.ts
  link?: string; // permalink to the report
  fetchedAt: string; // ISO time the lookup was made
  // Assertion identity and state (#1024): the provider's own record id and the digest that
  // supersession keys on; the validity the provider states; its status at the last check.
  assertionId?: string;
  providerRecordId?: string;
  validity?: { from?: string; until?: string };
  revoked?: boolean;
  status?: IntelAssertionStatus;
  /** When the stored state was last set — a hit's fetch, a miss, an error; the merge of two copies keys on it. */
  stateAt?: string;
  lastMissAt?: string; // the last successful check of this provider that did not return the assertion
  note?: string; // a provider-specific reading rule the row must carry (ThreatFox's six-month API expiry)
  licence?: string; // the licence and attribution the provider's data requires, shown in the badge's hover text
  // Geo coordinates (#133): set by the GeoIP provider so the map can plot the IOC; optional.
  lat?: number;
  lon?: number;
  country?: string;
  city?: string;
  // The provider's own DATED FACTS, each of its kind and none interchangeable (#933 item 19,
  // intelTemporal.ts). A scan date is when the verdict was measured; a submission date is when the
  // sample reached the provider — never when infrastructure came to exist; an AbuseIPDB window
  // bounds what its report count means. Absent on older hits and on providers that report none
  // ("undated"). ISO strings keep the provider's precision.
  temporal?: IocEnrichmentTemporal;
  // Lineage (#933 item 18): how the provider came to hold the claim, and who the record names as its
  // creator. `first-party` = the provider's own data (abuse.ch, CrowdStrike); `aggregate` = it sums
  // other parties' answers and is ONE origin (VirusTotal engines, AbuseIPDB reporters); `relay` = it
  // stores records another party created (MISP, OpenCTI, YETI) — `origins` is then the creator name(s)
  // the record carries, and [] / absent means NOT RECORDED, which counts as no origin (never the
  // platform's own name). Optional: pre-change records fall back to intelLineage.ts's inferred table.
  originKind?: "first-party" | "aggregate" | "relay";
  origins?: string[];
  moreOrigins?: number; // creators cut by the per-record cap, so a bounded list never reads as complete
}

export interface IocEnrichmentTemporal {
  firstSubmittedAt?: string; // VirusTotal file/url first_submission_date
  verdictMeasuredAt?: string; // VirusTotal last_analysis_date — the latest scan the verdict comes from
  recordUpdatedAt?: string; // VirusTotal ip/domain last_modification_date — any field changed; not an observation
  lastReportAt?: string; // AbuseIPDB lastReportedAt — one point
  reportCount?: number; // AbuseIPDB totalReports — counted over queryWindow only
  queryWindow?: { from: string; to: string }; // AbuseIPDB [now − maxAgeInDays, now]
  // The other providers' dated facts (#933 item 19, second half — #1024), each of its kind:
  observedFrom?: string; // MISP attribute first_seen; ThreatFox first_seen; URLhaus host/payload firstseen — an observation interval's start
  observedTo?: string; // MISP attribute last_seen; ThreatFox last_seen; URLhaus payload lastseen
  recordEditedAt?: string; // MISP attribute timestamp — creation or last edit of the record, not an observation
  eventDate?: string; // MISP Event.date — the event's stated date (date-only), not an observation
  publishedAt?: string; // MISP publish_timestamp — when the event was published
  createdAt?: string; // OpenCTI indicator `created` — object creation, not publication and not an observation
  addedAt?: string; // URLhaus date_added — when the URL entered the dataset, never when the infrastructure came to exist
  lastOnlineAt?: string; // URLhaus last_online — the provider's last successful check, when it reports one
  truncated?: boolean; // the provider's result set was cut by its own limit; the facts above cover what was returned
}

// FIRST TLP 2.0's real five labels, most to least restrictive (#933 item 21). The pure
// normalize/rank/gate functions over this type live in tlp.ts (a domain-layer file); the type
// itself lives here, alongside it, because ForensicEvent (Shared layer) needs to reference it and
// Shared may only import Shared — same reasoning as IntelAssertionStatus below.
export const TLP_LABELS = ["RED", "AMBER_STRICT", "AMBER", "GREEN", "CLEAR"] as const;
export type TlpLabel = (typeof TLP_LABELS)[number];
// A marking is either a real, recognized label, or an explicit record that a marking value WAS
// present in the source but could not be mapped to one — preserved verbatim, never silently
// dropped or defaulted to a guess (tlp.ts's own normalizeLegacyTlp()).
export type TlpMarking = { label: TlpLabel } | { label: "unrecognized"; raw: string | number };

// The state of one intel assertion at its last check (#1024). `live` is the only actionable state;
// the rest are kept as history and labelled wherever they are shown.
export type IntelAssertionStatus =
  | "live"
  | "expired" // validity.until ≤ the check time
  | "revoked" // the provider says so (OpenCTI revoked, MISP deleted)
  | "not-returned" // a later successful check of the same provider did not return it — "no hit in that query", never a withdrawal
  | "errored-last-known" // the provider (or its backend) errored on the last check; this is the last known state
  | "legacy-unverified" // recorded before assertion tracking; re-check to make it actionable
  | "superseded"; // history only: replaced by an assertion of another identity that now owns its source

// One material state of one assertion, appended to the IOC's history on change (#1024).
export interface IntelAssertionRecord {
  assertionId: string;
  provider: string; // the owning provider (Hunting.ch) — `source` is the backend / display label
  source: string;
  providerRecordId?: string;
  verdict: IocEnrichment["verdict"];
  score?: string;
  tags?: string[];
  temporal?: IocEnrichmentTemporal;
  validity?: { from?: string; until?: string };
  revoked?: boolean;
  status: IntelAssertionStatus;
  /** Digest of every material field; identical consecutive checks coalesce onto one record. */
  fingerprint: string;
  firstCheckedAt: string;
  lastCheckedAt: string;
  checkCount: number;
  /** Earlier records of this assertion compacted away under the per-assertion bound. */
  compacted?: number;
}

// The last outcome of one provider (or one backend of a fan-out provider) for one IOC (#1024):
// independent of any assertion, so a first-time backend error is remembered and retried.
export interface IntelCheckState {
  outcome: "hit" | "miss" | "error" | "not-queried";
  at: string;
  detail?: string;
  /** The check read an incomplete result set (a bound was hit); absence transitions were not applied. */
  incomplete?: boolean;
}

// The analyst's recorded decision on one item of the intel retirement review (#1024). Records a
// recommendation; changes no severity, status or deployed detection.
/** A sensitive location as the report reads it (sensitiveLocation.ts owns the full shape). */
export interface SensitiveLocationView {
  id: string;
  host: string;
  path: string;
  key: string;
  kind: "file" | "folder";
  note?: string;
  declaredAt: string;
}

/** A served location as the report reads it (servedLocation.ts owns the full shape). */
export interface ServedLocationView {
  id: string;
  host: string;
  vhost?: string;
  urlPrefix: string;
  localRoot: string;
  caseInsensitive: boolean;
  indexFiles: string[];
  public: boolean;
  sensitive: string[];
  sensitiveDigests: string[];
  note?: string;
  declaredAt: string;
}

/** What the report reads of a remediation boundary (remediationBoundary.ts owns the full shape). */
export interface RemediationBoundaryView {
  id: string;
  host: string;
  artifact: { kind: string; value: string };
  remediatedAt: string;
  windowHours: number;
  note?: string;
  status: string;
  statusSetAt?: string;
  statusNote?: string;
  statusOverrideNote?: string;
  statusReceiptId?: string;
  evidence: string[];
  receipts: {
    id: string;
    at: string;
    spellings: string[];
    window: { from: string; to: string; open: boolean };
    coverage: { store: string; source: string; rows: number; earliest: string; latest: string }[];
    families: { family: string; relevant: boolean; rowsInWindow: number; state: string }[];
    hitTotal: number;
    hitsByClass: Record<string, number>;
    truncated: boolean;
    undated: number;
    coverageGapped: boolean;
    inconsistent: boolean;
    retentionNote?: string;
    stale?: boolean;
  }[];
}

export interface IntelRetirementDecision {
  findingId: string;
  decision: "retire" | "keep";
  note?: string;
  decidedAt: string;
  /** The assertion ids the review named when the decision was recorded. */
  assertionIds: string[];
}

// #1266: set at extraction time, only when the value was read from a field the remote sender
// controls (today: emailImport.ts's X-Originating-IP / Received-hop originatingIp). Absent is NOT
// "verified" — it is "extracted the ordinary way, no known sender control", the state of every
// IOC before this field existed. A marker is cleared only by a later event-linked (extractedFrom)
// sighting of the same value; a model delta can never set or clear it (responseSchema.ts). The
// rule is a one-way ratchet: once a value has an ordinary sighting, no later marked sighting or
// analyst merge can re-attach the marker — "unmarked" means "at least one ordinary sighting
// exists", so that is correct, but it is the least obvious consequence of the asymmetry.
//
// #1459: "mentioned" — the value was read out of FREE TEXT (a script block, a command line, a
// message, a `Line`/`Content` column), not from a structured indicator column or a hash the
// collector computed. A sha256 a script assigns to a variable is evidence the author knew the hash,
// not that the file was on the host. Same ratchet: a structured (plain) sighting clears it.
export type IocProvenance = "client-reported" | "mentioned";

export interface IOC extends IocAtharFields {
  id: string;
  type: "ip" | "domain" | "hash" | "file" | "process" | "url" | "sid" | "other";
  value: string;
  firstSeen: string;
  provenance?: IocProvenance;
  enrichments?: IocEnrichment[]; // threat-intel HITS (added by the enrich pass)
  enrichedBy?: string[]; // provider names that have CHECKED this IOC (hit or not) — so a newly-enabled provider re-checks every IOC, and checked ones aren't re-queried
  // Assertion history and per-backend check state (#1024). `intelHistory` is append-only on
  // material change, bounded per assertion with compaction; `intelChecks` is keyed by
  // `provider` or `provider|backend` and remembers an error with no prior assertion.
  intelHistory?: IntelAssertionRecord[];
  intelChecks?: Record<string, IntelCheckState>;
  // Case-scoped forensic-event id(s) this IOC was authoritatively extracted from (set by the 5
  // priority importers via pipeline.ts). Absent/empty ⇒ iocProvenanceChain.ts falls back to
  // matching by value, same as before this field existed.
  extractedFrom?: string[];
  // Near-duplicate values folded onto this IOC by an analyst merge (#82, iocMerge.ts) — e.g.
  // "evil.com" merged into "www.evil.com". Kept so value-keyed lookups (assetGraph's byValue,
  // event sha256/md5/path matching) still resolve the old value onto this canonical IOC.
  aliasValues?: string[];
  // Human annotation that used to be concatenated into `value` (#177) — the host label in
  // "10.10.20.15 (DC01)", a descriptive suffix, an observed port. Split out at ingest by
  // iocValue.ts so `value` stays the bare indicator (strict consumers like MISP reject anything else) while the context survives: exports carry it in their comment/annotation field.
  note?: string;
  attribution?: "attacker" | "ours" | "responder" | "unknown"; // #2543 report projection only (filteredState.ts) — never stored in state; the label itself reaches synthesis only as #2561's per-row trusted marker
}

// Deterministic corroboration rollup for a finding (investigation-guidance #6), computed post-synthesis from
// its supporting in-scope events + related IOCs: "2 tools / 3 hosts / intel" vs "uncorroborated". It drives
// the confidence caps — an unverifiable AI-emitted number alone let one stale CTI verdict mint a Critical.
export interface FindingCorroboration {
  distinctTools: number; // union of event.sources across the finding's supporting events
  independentTools?: number; // tools that observed it independently — one record read twice counts once (#3203)
  distinctHosts: number; // distinct event.asset across them
  intelSources: number; // this finding's related IOCs carrying a malicious/suspicious intel verdict
  graphLinked: boolean; // any supporting event participates in an evidence-graph causal edge
  // Issue #61 — three more deterministic signals (groundAndScoreFindings); optional for older findings:
  verdictFirst?: boolean; // ≥1 supporting event is a graded (Low+) detection — a tool adjudicated it
  huntArtifactOnly?: boolean; // grounded, but EVERY supporting event is Info telemetry (raw collection) — penalised
  kevLinked?: boolean; // a CISA-KEV (actively-exploited) CVE appears in the finding, its events, or its IOCs
}

export interface Finding extends WatsonFindingMarks {
  id: string;
  severity: Severity;
  confidence?: number; // 0–100: AI certainty this finding is real (absent = unknown)
  confidenceReason?: string; // one-sentence why (evidence strength, source corroboration, model certainty)
  // Set post-synthesis by groundAndScoreFindings (investigation-guidance #6). `ungrounded` = no cited
  // in-scope event supports it (a hypothesis, not a fact) → confidence hard-capped + badged.
  // `corroboration` is the rollup above. Both recomputed every synthesis; persisted for display.
  ungrounded?: boolean;
  // A subtler ungroundedness than `ungrounded`: the finding cites REAL in-scope events (so the id-existence
  // check above passes), but names a specific IP address in its own title/description that never appears in
  // the text of any of those cited events — i.e. the claim's content doesn't match its own evidence. Set
  // post-synthesis by groundAndScoreFindings; High/Critical severity is floored to Medium and confidence
  // capped when this fires (investigation-guidance follow-up, veridia-deep-pass 2026-07-22).
  contentMismatch?: boolean;
  // A High/Critical LATERAL-MOVEMENT finding whose named destination host has NO independently-confirmed
  // malicious activity of its own (no High/Critical event on that host in scope) and whose cited evidence
  // is only benign authentication telemetry (no High/Critical supporting event, not graph-linked) — the
  // claim rests on an ordinary logon by a compromised-but-also-legitimate account, not on the attack.
  // Set post-synthesis by groundAndScoreFindings; High/Critical is floored to Medium and confidence capped
  // when it fires (meridian-tax-ransomware benchmark 2026-07-23: kevin.obrien's own WS-17 session and an
  // uninvolved user's WS-09 logon were both fabricated into "RDP lateral movement"; the deep pass then
  // HARDENED the WS-17 one from confidence 45 → 82 by citing the real-but-benign logon).
  lateralUnconfirmed?: boolean;
  // Every cited event is a renamed plain shell (`mimikatz.exe is really Cmd.Exe`) or its file trace — a
  // label, not a run. Set by groundAndScoreFindings (#1502); High/Critical → Medium, confidence capped.
  decoyBinary?: boolean;
  selfDisclaimed?: boolean; // #1944: own text says subject not in evidence + guesses; High/Critical → Medium
  // Every cited event is the host's own provisioning (#1529: a build-day log clear, the image's own
  // accounts, guest-driver services). Set by groundAndScoreFindings; severity floored, confidence
  // capped. Mixed evidence is not flagged; `firstSeen` moves to the earliest row not from the build.
  buildBaseline?: boolean;
  identityRisk?: string[]; // Entra ID Protection risk of the accounts named here (entraRisk.ts, #4012)
  corroboration?: FindingCorroboration;
  // Rabbit-hole detection (investigation-guidance #13). `relevance` places the finding relative to the
  // corroborated main attack path: 'connected' (on it) → a lead; 'disconnected' (evidence sits in a
  // separate graph component) → a possible rabbit hole; 'unrelated-but-real' (AI: genuine but a separate
  // issue) → parked; 'undetermined' (evidence not in the causal graph, or unscored). `connectedness` is
  // the 0–1 fraction of the finding's graph-modeled evidence that touches the main component.
  // `relevanceDiscriminator` (disconnected only) names what to look for to tie it into the attack path.
  // All recomputed every synthesis by scoreFindingsRelevance; persisted for display/grouping.
  relevance?: "connected" | "disconnected" | "unrelated-but-real" | "undetermined";
  connectedness?: number;
  relevanceDiscriminator?: string;
  title: string;
  // Stable, wording-resilient identity for cross-run matching (issue #69): dominant ATT&CK technique
  // + an order-independent noun phrase from the title, e.g. "T1059.001:encoded_powershell". Set
  // post-synthesis by groundAndScoreFindings (deriveSemanticKey); used as the primary second-opinion
  // delta key so a trivial rewording no longer registers as a new finding. Optional — findings
  // synthesized before this field existed fall back to the normalized title.
  semanticKey?: string;
  description: string;
  relatedIocs: string[]; // IOC ids
  excludedIocRefs?: ExcludedIocRef[]; // #2151: cited indicators the IOC exclude list removed
  sourceScreenshots: string[]; // screenshot filenames
  mitreTechniques: string[]; // technique ids, e.g. "T1059"
  // Forensic-event ids this finding cites as its supporting evidence (issue #222 — cited AI answers). Only
  // synthesis populates it (extraction can't know finding ids yet); optional so older findings validate.
  relatedEventIds?: string[];
  firstSeen: string;
  lastUpdated: string;
  status: FindingStatus;
  // Attack outcome axes — see the EXECUTION_OUTCOMES comment. Absent = nothing has said. Machine-set
  // here; the analyst's statement is applied over these from the side store. Provenance is PER AXIS:
  // an analyst who overrides only execution has said nothing about control, and a report that
  // attributed both to them would corrupt provenance in a forensic deliverable.
  execution?: ExecutionOutcome;
  control?: ControlDisposition;
  executionSource?: OutcomeSource;
  controlSource?: OutcomeSource;
  // Quiet commands from this finding's attack session that no finding names (#1594): a deterministic note
  // set after grading (ai/sessionCommandNotes.ts), never evidence — relatedEventIds and the description are
  // untouched. Recomputed each synthesis; shown only while its row is in the visible forensic timeline.
  sessionCommands?: SessionCommand[];
  sessionCommandsMore?: number; // #1683: notes past MAX_SESSION_COMMANDS, shown as "N more"
  simulation?: import("./findingSimulation.js").FindingSimulation; // #1595, applySimulationVerdict
}

/** One quiet command (or script/binary file write) noted on the closest finding (#1594). */
export interface SessionCommand {
  eventId: string;
  timestamp: string;
  host: string;
  kind: "process" | "file-write";
  /** The command line, or "<process> wrote <path>" for a file write. One line, capped. */
  text: string;
  accounts?: string[];
}

export interface Thread {
  id: string;
  description: string;
  status: ThreadStatus;
  openedAt: string;
  closedAt: string | null;
}

export interface TimelineEntry {
  timestamp: string;
  windowSequence: number;
  description: string;
  sourceScreenshots: string[];
}
export type { SourceRecords } from "./eventSourceTypes.js"; // #2301

// A real-world event reconstructed from the evidence (e.g. a process execution, logon, file write) with the
// time it actually happened — the chronological attack story. `revisions`: eventRevision.ts (#2141).
export interface ForensicEvent extends EventRevisionFields, EventSourceFields {
  id: string;
  timestamp: string; // the event's real time as observed in the artifact (best effort)
  description: string;
  severity: Severity;
  mitreTechniques: string[];
  relatedFindingIds: string[];
  sourceScreenshots: string[];
  // Versioned structured envelope (#374). Legacy display/correlation fields remain during the
  // incremental migration, but identity-aware consumers read this envelope so prose wording is
  // never their data contract. StateStore upgrades older events on read without removing fields.
  canonical?: CanonicalEventEnvelope;
  count?: number; // occurrences when this event aggregates many collapsed lines (e.g. 20); absent ⇒ 1
  endTimestamp?: string; // time of the last occurrence when aggregated (timestamp is the first)
  // Clock-skew projection (#228), set ONLY on read-path copies while timeline alignment is on and
  // stripped before anything derived from them is persisted (analysis/clockSkew.ts). When present,
  // `timestamp` is the aligned (virtual) time and `originalTimestamp` is what the artifact actually
  // recorded — the report and the UI must show the recorded time alongside the corrected one, since
  // only the former is evidence.
  originalTimestamp?: string;
  skewOffsetMs?: number; // correction applied: recorded − aligned
  // #1157: when this CASE actually received this record — distinct from `timestamp`, the
  // artifact's own recorded time. ISO string, matching `timestamp`'s own format. Set once, at
  // import (routes/importSettle.ts), on rows genuinely new to this case — never on a re-import of
  // an already-known row. Lets a consumer tell "fresh evidence observed since a check started"
  // apart from "old evidence that simply wasn't imported until now," and flags rows whose
  // `timestamp` itself may be an import-time fallback (some importers, e.g.
  // linuxPersistImport.ts, stamp `timestamp` with import time when the source has no time of its
  // own) rather than a genuine artifact time. ABSENT means "not tracked" — a row that predates
  // this field, or one never created through the import seam (a correlation-synthesized or
  // analysis-derived row) — never "oldest." A correlation merge (correlate.ts's `mergeGroup`)
  // keeps whichever member was chosen primary's `importedAt` and silently drops the others' — the
  // same already-accepted behavior `originalTimestamp`/`skewOffsetMs` above already have.
  importedAt?: string;
  // Which import action produced this row — an opaque id, one per settle call, shared by every row that
  // import added. Not for display, and not a join key into `importMeta.ts` (only the LAST import's summary).
  importBatchId?: string;
  // Written at insert (#2909) or with the import stamp; removed once the tagger finished on it (gradeMark.ts).
  gradePending?: true | "held";
  // WHEN promoteSuperTimeline pulled this row up (analyst, explain-event, starred report, second
  // look, remediation boundary) — on purpose, so the forensic gate never demotes a row carrying it
  // whatever its severity (#1432). The first promotion is kept; a re-promote never overwrites it.
  promotedAt?: string;
  // TRUE when the YEAR in `timestamp` was GUESSED by the importer (RFC 3164 syslog, Cisco ASA, Snort, the
  // AI log/CSV imports), not read from the record. Only these may be re-anchored by clampOutlierYears
  // (#739): a minority year read from the record is EVIDENCE, and rewriting it destroys it. FALSE when a
  // syslog or Cisco ASA line stated the year; it clears the mark in a merge (#4440). Absent says nothing.
  yearInferred?: boolean;
  // What `timestamp` said BEFORE clampOutlierYears re-anchored its year. Set only on events the
  // clamp actually rewrote, and never overwritten once set, so the adjustment stays auditable and
  // the UI can show the analyst which times are machine-adjusted rather than recorded (#739).
  yearClampedFrom?: string;
  // Structured identifiers used to CORRELATE the same real-world artifact across tools
  // (e.g. a Velociraptor alert and a THOR alert about the same downloaded file).
  sha256?: string;
  md5?: string;
  path?: string; // file path the event concerns (normalized lowercased for matching)
  asset?: string; // host/computer/FQDN this event pertains to (the affected asset)
  // The host name a Windows-log row that named no collector and is not forwarded wrote (#1495): what a
  // rename the case learns LATER re-homes from, and back if it is contradicted. Never set by a model.
  assetRecord?: string;
  callerName?: string; // the name principalNameCarry.ts inserted after a GUID caller (#2490); never a model's
  sources?: string[]; // distinct tools/imports that reported this event (corroboration)
  // Finer-grained source than `sources` ("Windows.NTFS.MFT" vs "Windows.Detection.Sigma"), set by
  // importers that know it; the super-timeline origin filter tells a raw row from its detection by it.
  artifactName?: string;
  // Identity of the ONE log record behind this event (`evtx:<channel>:<EventRecordID>`): two parsers of one
  // EVTX mint the same value, so correlate.ts merges them (#688). Never set on an aggregated event.
  sourceRecordId?: string;
  sourceRecords?: SourceRecords; // the cloud source records an event stands for (#2301)
  // Full, untruncated message (EVTX Message, ScriptBlock text) when it adds beyond `description`.
  message?: string;
  // GUI deep-link to the originating Velociraptor hunt/flow (built from gui-url config), shared per flow/hunt.
  veloUrl?: string;
  partlyReadArtifact?: string; // artifact read without its source list (#1635): qualifies, never covers (#1651)
  // A real TLP marking this event's own source carried (#933 item 21) — set only by an import
  // path that genuinely has a distribution-marking concept (currently theHiveImport.ts). Absent
  // means no such concept was ever applied to this event; see tlp.ts's own
  // requiresAnalystConfirmation() for why absence is never treated as permission to share.
  sharingMarking?: TlpMarking;
  // Process-chain fields (for RockyRaccoon parent→child validation). processName/parentName
  // are filled by importers that know them (e.g. THOR ProcessCheck); chainCheck is set by
  // the validation pass when enrichment is on.
  processName?: string;
  parentName?: string;
  // Process id of the SUBJECT process — set by importers on process-CREATION events (ECAR
  // PROCESS/CREATE, Windows Security 4688 NewProcessId, Sysmon EID 1 ProcessId). Used for
  // cross-tool correlation: the same creation seen by the EDR and the Windows log merges on
  // (asset + pid) within a time window (correlate.ts step 3), so it carries both tools as sources.
  pid?: number;
  // Full command line of the SUBJECT process on a process-creation event (Sysmon EID 1 CommandLine,
  // Security 4688 CommandLine, ECAR PROCESS/CREATE, auditd proctitle, journald _CMDLINE). Set by
  // importers that parse it; when absent, correlate.ts scrapes it from description/message as a
  // fallback. Used for cross-tool correlation of the SAME creation when the tools share no hash
  // (correlate.ts step 4, #68); two typed starts with different pids stay two rows (#4269).
  commandLine?: string;
  // Stable, TIME-INDEPENDENT identity of a process creation: a hash of
  // shortHost|processName|parentName|normalizedCommandLine. correlate.ts groups pid-bearing events by
  // this and applies the time window separately (like host+pid), so two tools reporting the same
  // creation seconds apart merge while a later re-run of the same command stays distinct. Time is
  // deliberately excluded from the signature so events straddling a bucket boundary still match. (#68)
  chainSignature?: string;
  chainCheck?: ProcessChainCheck;
  // File-lineage / network-flow fields (Phase 2 evidence-chain edges).
  // action distinguishes a file write from an execute (same hash → lineage edge) and
  // network sends/receives (srcIp/dstIp/port → network-flow edge).
  action?: "write" | "execute" | "network_send" | "network_receive";
  srcIp?: string; // source IP for network connections
  dstIp?: string; // destination IP for network connections
  port?: number; // destination port
  // Deobfuscated command line (issue #97). Set by the deterministic deobfuscation pass when the
  // event's description contains a base64-encoded or otherwise obfuscated command.
  deobfuscated?: {
    decoded: string; // the decoded/deobfuscated payload
    method: string; // the OUTERMOST layer, kept for compatibility with single-layer results
    iocs: string[]; // canonical IOC ids (i###) extracted from the decoded content
    // Every layer peeled, outermost first (#909 item 2). An analyst has to be able to see HOW a
    // payload was reached before trusting what it says.
    steps?: { method: string; detail?: string }[];
    // A limit was hit (depth, size, time) or an expression could not be folded without executing
    // it. Partial output is shown as partial — never as the final answer.
    partial?: boolean;
    // The decoder that produced this. Improving the decoder does not retroactively improve stored
    // results, so this is what lets a later pass find the stale ones and redo them deliberately.
    version?: number;
  };
  // The modification time the SOURCE ARTIFACT recorded for this file (#909 item 8).
  //
  // Structured rather than only in the description, because corroborating a timestomp means
  // comparing what two independent artifacts say about ONE file, and reading either value back out
  // of prose would be parsing a sentence to make a forensic claim. ShimCache keeps its copy in the
  // registry and the MFT keeps its own; a disagreement between them is the corroboration.
  fileModified?: string;
  // Provenance markers explaining WHY this event was pulled into the analyzed timeline by an automated
  // pass rather than a normal import — currently the second-look loop (guidance #11), which stamps
  // "[second-look: h2]" onto a raw super-timeline row it promoted to resolve an open hypothesis/question.
  // Rendered as a small chip on the timeline row so the analyst sees the row is machine-surfaced.
  provenance?: string[];
  // See EvidenceOrigin. Set by the sandbox importer on every row it emits; absent everywhere else.
  origin?: EvidenceOrigin;
  // The host's own provisioning, not the intrusion (#1529). Set at the import seam by
  // analysis/buildTimeWindow.ts on a row inside a corroborated build window: `marker` is why that
  // window reads as a build, `window` is its `<start>/<end>`, and `cappedFrom` is the severity the
  // row carried before the cap (absent when the cap changed nothing), so the pass is reversible when
  // the window is later contradicted. Never set by a model.
  buildTime?: { marker: string; window: string; cappedFrom?: Severity };
  // The lab detonations of THIS event's sample, derived at merge time from InvestigationState.labIntel
  // by sha256 — never stored as a claim of its own, cleared and recomputed on every merge. Rendered to
  // the model as a <sandbox:…> tag beside <host:…>, so it reads "the sample seen here did X in a lab".
  labIntel?: LabIntelRecord[];
}

// Result of validating a parent→child process relationship against behavioral intel
// (RockyRaccoon). `observed: false` on a real chain is an anomaly worth surfacing.
export interface ProcessChainCheck {
  observed: boolean;
  note: string; // human summary, e.g. "excel.exe → powershell.exe NOT observed"
  link?: string;
  checkedAt: string;
}

export interface Technique {
  id: string; // e.g. "T1059.001"
  name: string;
  findingIds: string[];
  // The ANALYST added this one, by accepting a second-opinion mitre_added delta.
  //
  // The projection shows a technique only while surviving evidence still backs it — a finding that
  // is still there, or an event still carrying the id (#893). An accepted addition has neither by
  // construction: it is the analyst overruling both models, so nothing in the case points at it and
  // it would vanish the moment they accepted it. Their decision IS the support.
  //
  // A record of a human choice, not derived provenance: it never has to be re-derived, kept in step
  // with the timeline, or reconciled through correlation, so it does not reintroduce what #893
  // removed. `mitre_removed` still deletes the row outright.
  analystAccepted?: true;
}

// A STRUCTURED collection directive (investigation-guidance #8). The synthesis prompt already asks the
// model to name what to collect and where — but only as free prose in `pointer`, which nothing can act
// on. This captures the same intent as fields so the UI can attach a one-click Velociraptor Deploy
// button, the playbook can task it against the right endpoint, and a later import can be matched to it.
// Every field optional/best-effort so an older state or a partial model reply still validates.
export interface CollectDirective {
  host?: string; // the endpoint to collect from (validated against the case's known endpoints before deploy)
  artifact?: string; // the artifact/tool to collect, e.g. "Windows.EventLogs" or "$MFT"
  logSource?: string; // the log source/channel/file, e.g. "Security.evtx 4624/4672", "web proxy logs"
  expectedOutcome?: string; // what a positive result would show — ties the collection to the question/hypothesis it serves
  // The case's import high-water mark when FIRST issued (stampCollectDirectives, never the model;
  // carried by target key). Only a LATER import can satisfy it (collectSatisfaction.ts): the evidence
  // that prompted a request is never its result (2026-09-14: two WMI Sigma hits "satisfied" a baseline
  // request and became a golden-image comparison). Absent (pre-field) ⇒ never satisfied.
  issuedAfterImportSeq?: number;
  seqScheme?: "prefixed"; // #3231: stamp counts `m12e4`-style ids too; absent ⇒ digit-only ids (older)
  windowStart?: string; // #3231: the UTC period asked for (collectWindow.ts) — an import satisfies only
  windowEnd?: string; // the part of it its evidence covers; the rest stays open and is named.
}

export type QuestionStatus = "answered" | "partial" | "unknown" | "unanswerable";

// A DFIR question tracked across the case: current answer plus where to confirm it (or what to collect).
export interface InvestigationQuestion {
  id: string;
  question: string; // "What was the initial access vector?"
  status: QuestionStatus;
  answer: string; // current best answer, or "" if unknown
  pointer: string; // where to look: finding ids / event times / screenshots, or what to collect next
  pinned?: boolean; // analyst- or Watson-added — preserved across synthesis, which may answer it later
  author?: "watson"; // Watson added or edited this question
  synthesisDisagrees?: { status: QuestionStatus; answer: string }; // a later synthesis disagreed with this pinned answer
  answeredBy?: "synthesis"; // a Watson question synthesis answered: not protected until Watson applies an answer
  // Finding ids this answer relies on (set by synthesis): a supporting finding later marked false-positive
  // forces the question back to "unknown", not a stale answer (applyFalsePositive/reconsiderKeyQuestions).
  relatedFindingIds?: string[];
  // Contradiction flag (investigation-guidance #3): the answer asserts an ABSENCE ("no data
  // exfiltration confirmed") but in-scope events carry the matching ATT&CK techniques. Set by
  // flagContradictedAnswers; the UI/report badge it. Absent = no contradiction.
  identityRisk?: string[]; // as on Finding (#4012)
  contradicted?: {
    techniques: string[]; // the contradicting technique ids observed in-scope
    eventIds: string[]; // the events that carry them (a few, for the pointer/badge)
  };
  // Structured collection directive for an 'unknown'/'partial' question (investigation-guidance #8):
  // where/what to collect to answer it: one-click Deploy in the UI, and a later import matches back to it.
  collect?: CollectDirective;
  // Immediate FP cascade (investigation-guidance #12): set by reconsiderKeyQuestions when the FP-mark
  // route synchronously reset this question because a supporting finding was just rejected — the answer
  // is neutralized NOW and this badges "stale — press Re-synthesize" until the next real synthesis
  // recomputes the authoritative answer (which clears the flag). Absent = current.
  staleReSynth?: boolean;
  // System coverage check (#2681) on lines a grouped row hid: burstGapQuestions.ts, never the model.
  coverageGap?: BurstCoverageGap;
  analystEdit?: import("./analystEditTypes.js").AnalystAnswerEdit; // #3215 answer written by the analyst
}
export interface BurstCoverageGap {
  kind: "burst-hidden-lines";
  representativeId: string;
  memberCount: number;
  hiddenCount: number; // every hidden distinct line, not just the listed ones
  coveredCount?: number; // hidden lines live findings cite (absent on a question saved before #2681's fix)
  hiddenEventIds: string[]; // still-uncited hidden lines, one event each, capped at the lookup limit
}
export type StepPriority = "critical" | "high" | "medium" | "low";

// A concrete, prioritized recommendation for what to do NEXT — the most valuable
// thing to validate or find out given everything currently known about the case.
export interface NextStep extends WatsonItemMark {
  id: string;
  priority: StepPriority;
  action: string; // what to do, e.g. "Pull Security.evtx 4624/4672 on ALClient07"
  rationale: string; // why it matters now — what it confirms or rules out
  pointer: string; // concrete artifact/host/finding to act on, or data to collect
  // Structured collection directive (investigation-guidance #8): the machine-actionable form of a
  // collection-type step, so the UI can attach a one-click Velociraptor Deploy and a later import can
  // be matched to it. Absent for non-collection steps (e.g. "sandbox-detonate X").
  collect?: CollectDirective;
  // Finding ids this step advances, so the playbook can link it without prose-scraping "f<n>" tokens.
  relatedFindingIds?: string[];
  // Immediate FP cascade (investigation-guidance #12): set when the FP-mark route detected this step
  // advances a finding that was just rejected — badged "stale" until the re-synthesis rewrites the list.
  staleReSynth?: boolean;
}

// Structured analytical-uncertainty status (issue #73). A DFIR analytical-safety guard: separates what
// the analysis KNOWS from what it INFERRED from what it merely SPECULATED, so an inferred conclusion is
// never read as a confirmed fact. Distinct from `hypotheses` (competing explanations to test) — an
// uncertainty is a single claim/topic with an explicit epistemic status and the gap needed to resolve it.
export const UNCERTAINTY_STATUSES = ["confirmed", "inferred", "speculated", "unknown"] as const;
export type UncertaintyStatus = (typeof UNCERTAINTY_STATUSES)[number];

export interface Uncertainty {
  topic: string; // the claim/aspect this refers to, e.g. "initial access vector"
  status: UncertaintyStatus; // confirmed (evidenced) | inferred | speculated | unknown
  basis: string; // what the current status rests on — supporting event ids / findings (prose)
  gap: string; // what is missing to raise the status (the collection/analysis needed)
}

export interface InvestigationState extends WatsonStateMarks {
  caseId: string;
  findings: Finding[];
  iocs: IOC[];
  openThreads: Thread[];
  timeline: TimelineEntry[]; // capture/analysis timeline (what was reviewed, when)
  forensicTimeline: ForensicEvent[]; // real incident events, sorted by their true time
  mitreTechniques: Technique[];
  keyQuestions: InvestigationQuestion[]; // standard DFIR questions + current answers
  nextSteps: NextStep[]; // AI-recommended next investigative actions, most important first
  uncertainties: Uncertainty[]; // structured "what we know vs inferred vs speculated" ledger (#73)
  lastSummary: string;
  attackerPath: string; // narrative reconstruction of the attacker's path
  narrativeTimeline: string; // prose story of the incident for stakeholders (re-generated on synthesis)
  analystEdits?: import("./analystEditTypes.js").AnalystEditMarks; // #3215 analyst-edited sections, kept by synthesis
  // Per-case domain/hostname (or any IOC type) exclude rules — a match is deleted from `iocs`
  // outright and never re-created by a future import/AI-synthesis delta (see mergeDelta). Distinct
  // from the global IOC Whitelist, which is reversible and merely marks a match false-positive.
  iocExcludeRules: IocExcludeRule[];
  // Sandbox detonation registry (#932 item 5), keyed by (sha256, source, runId). Optional so state
  // files written before it exist load unchanged. Carried by name through mergeDelta and unioned by
  // key in mergeConcurrentAdditions — a reducer that rebuilds the state drops what it does not name.
  labIntel?: LabIntelRecord[];
  // The renames the case has learned (#1495): every (former → current) edge a Windows-log import
  // found — from a collector identity that differed from the record's name (#1417) or from the
  // machine's own rename evidence (#1489) — with the bound each rests on, plus every collector
  // identity seen, which no rename may fold. Unioned on every merge; read by later imports and the settle
  // carry; optional so old state loads. `principalNames` (#2490): id → name facts, principalNameCarry.ts.
  hostRenames?: HostRenameRecord[];
  collectorHostnames?: string[];
  principalNames?: import("./principalNames.js").PrincipalNameRecord[];
  namedLocations?: import("./namedLocations.js").NamedLocationRecord[]; // #4011: Conditional Access
  intelRetirementDecisions?: IntelRetirementDecision[]; // #1024 review decisions by finding id, newest wins
  eventAliases?: Readonly<Record<string, string>>; // #1715 correlation lineage — see eventAliases.ts
  // READ-TIME projection only (#969): the case's remediation boundaries, loaded from their side
  // file by loadFilteredState so the report can render the analyst's recorded status. Never saved
  // with the state; absent everywhere else.
  remediationBoundaries?: RemediationBoundaryView[];
  rejectedTechniques?: string[]; // #1742: removed by an accepted second-opinion delta (rejectedTechniques.ts)
  servedLocations?: ServedLocationView[]; // READ-TIME projection only (#930 item 4), never saved
  sensitiveLocations?: SensitiveLocationView[]; // analyst-declared (#930 item 7), for the report
  cloudWeaknesses?: import("./awsAccountWeaknessTypes.js").WeaknessSummary; // read-time only (#2560)
  aiAgentRuns?: import("./aiAgentReportTypes.js").AiAgentCaseRuns; // report-time only, never saved (#2721)
  updatedAt: string;
}

export function emptyState(caseId: string): InvestigationState {
  return {
    caseId,
    findings: [],
    iocs: [],
    openThreads: [],
    timeline: [],
    forensicTimeline: [],
    mitreTechniques: [],
    keyQuestions: [],
    nextSteps: [],
    uncertainties: [],
    lastSummary: "",
    attackerPath: "",
    narrativeTimeline: "",
    iocExcludeRules: [],
    intelRetirementDecisions: [],
    updatedAt: new Date(0).toISOString(),
  };
}
