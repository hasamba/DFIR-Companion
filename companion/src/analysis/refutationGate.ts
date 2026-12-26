import type { ForensicEvent } from "./stateTypes.js";
import type { HypothesisSeed, ResolvedSubjectScope } from "./hypothesis.js";
import { resolveHost, type HostAliasIndex } from "./hostAlias.js";
import { PSTRANSCRIPT_SOURCE } from "./collectionTimeRows.js";
import { NUCLEI_SOURCE } from "./vendorGrade.js";

// The refutation gate — you cannot disprove what you never looked for.
//
// Synthesis is allowed to mark a hypothesis `refuted`. Sometimes it should: the timeline shows the
// opposite of the claim, or a dedicated collection came back clean. But a refutation is an assertion
// of ABSENCE, and absence has a precondition the model does not check — that the collection contains
// a source capable of showing the thing had it happened. Without that, "no evidence of X" is a fact
// about the collection, not about the host, and recording it as `refuted` converts a coverage gap
// into a confident negative that closes the investigative thread.
//
// This is not hypothetical. In a real case the companion marked "ransomware encryption was executed"
// as refuted with the reasoning "no T1486 evidence anywhere in the timeline" — while no Prefetch,
// ShimCache or file listing of the encryption target had been collected at all. The encryption had
// in fact happened. The evidence that would have shown it was never gathered.
//
// So: classify what evidence CLASS a claim needs, check whether the collection has any source of
// that class, and when it does not, downgrade `refuted` to `unknown` and say which class is missing.
// The gate only ever WEAKENS a claim — it never promotes one, and never touches a positive finding.
// A `supported` hypothesis rests on evidence that IS present; missing coverage elsewhere says
// nothing about it.
//
// Pure and deterministic, NO AI call.

// The evidence classes a claim can depend on. Deliberately coarse — the question is only "could this
// collection have seen it at all", not "which exact artifact".
export type EvidenceClass = "execution" | "file-activity" | "network" | "persistence";

export const EVIDENCE_CLASSES: readonly EvidenceClass[] = [
  "execution",
  "file-activity",
  "network",
  "persistence",
];

// Source-name fragments (lowercased, substring match) that indicate a collection covers each class.
// Matched against ForensicEvent.sources — the importer/artifact names, e.g.
// "Windows.Forensics.Prefetch", "DetectRaptor.Windows.Detection.MFT", "Generic.Scanner.ThorZIP".
//
// The execution list is HISTORICAL execution evidence only. A live process list (Pstree) or socket
// table (netstat) shows what is running at collection time; neither can show that a binary ran last
// week, so neither belongs here — that distinction is the whole point of the gate.
export const EVIDENCE_CLASS_SOURCES: Record<EvidenceClass, readonly string[]> = {
  // GENERAL program-execution evidence only. PowerShell command history (PSReadline, transcripts)
  // records what one interpreter was asked to do and is silent about every other binary on the box,
  // and ShellBags record folder navigation, not execution at all — neither can vouch that a dropped
  // executable did or did not run, so neither belongs here.
  //
  // SHIMCACHE AND AMCACHE WERE REMOVED, and the reason is the same one the gate exists for (#909
  // item 1). This list decides when an absence is trustworthy enough to leave a refutation standing,
  // so an entry has to be able to show the event HAD IT HAPPENED. Neither can:
  //
  //   • ShimCache (AppCompatCache) holds at most 1024 entries and evicts. From Windows 8 onward it
  //     records file metadata gathered by directory ENUMERATION as well as execution, so a row does
  //     not mean the binary ran and — the half that matters here — its absence does not mean the
  //     binary did not.
  //   • Amcache has its own coverage limits and is likewise not a complete execution record.
  //
  // Listing them let a collection containing only ShimCache count as full execution coverage, which
  // is how "no evidence it ran" becomes "it did not run" — the exact failure described at the top of
  // this file. They remain valuable POSITIVE evidence; they are simply not proof of an absence.
  //
  // SRUM, USERASSIST AND BAM WERE REMOVED FOR THE SAME REASON. Each is partial BY DESIGN, so a
  // binary can run without ever appearing in it:
  //
  //   • UserAssist records programs launched through Explorer. Anything started from a command
  //     line, a service, a scheduled task or another process is absent by design.
  //   • BAM/DAM records per-user background activity with short retention, and is scoped to
  //     sessions rather than to every execution.
  //   • SRUM meters per-application resource use. A process that ran briefly and consumed nothing
  //     measurable need not appear at all.
  //
  // Removing them makes the gate downgrade MORE refutations to "unknown". That is the safe
  // direction: the gate only ever weakens a claim, so the cost of over-caution is an analyst being
  // told to collect more, and the cost of under-caution is the tool asserting something did not
  // happen when the evidence that would have shown it was never gathered.
  execution: [
    // Process-creation logging. When it was running and retained, its silence IS meaningful — this
    // is the only category that records every execution by design.
    "sysmon",
    "4688",
    "processcreation",
    "process_creation",
    "executionhistory",
    // Prefetch. Not perfect — it can be disabled, and it evicts — but it is the DFIR-standard
    // execution artifact and a full collection of it is what an analyst means by "we checked".
    "prefetch",
  ],
  // Full file-system enumerations only. A signature scanner (THOR, YARA) reports the files that
  // matched a rule — see DETECTION_FEED_RE — and its silence about everything else is the ruleset's
  // silence, not the file system's.
  "file-activity": [
    "mft",
    // The NTFS change journal is matched by "usn" and "ntfs". The bare word "journal" is not here: it
    // also matched the Linux system log (journald, Linux.Forensics.Journal), which lists no files.
    "usn",
    "ntfs",
    "filescan",
    "filefinder",
    "glob",
    "recyclebin",
    "filesystem",
  ],
  // Historical network records only. A live socket table (netstat) is excluded by
  // SNAPSHOT_SOURCE_RE for the same reason a live process list is: it describes collection time.
  // Suricata alerts are a hit feed, so they are excluded by DETECTION_FEED_RE.
  network: [
    "pcap",
    "packetcapture",
    "zeek",
    "netflow",
    "firewall",
    "dns",
    "proxy",
    "flow",
    "connection",
    "http",
  ],
  persistence: [
    "persistence",
    "service",
    "taskscheduler",
    "scheduledtask",
    "autorun",
    "startup",
    "runkey",
    "wmievent",
    "cron",
  ],
};

// Keyword fragments (lowercased) that mark a claim as depending on each evidence class. A claim can
// need more than one — "files were encrypted by a binary that ran" needs both execution and
// file-activity, and the gate requires ALL of them, because a refutation is only sound when every
// avenue that could have shown the event was actually covered.
const CLASS_KEYWORDS: Record<EvidenceClass, readonly string[]> = {
  execution: [
    "execut",
    " ran ",
    " run ",
    "launch",
    "process",
    "binary",
    "payload",
    "malware ran",
    "detonat",
    "invoked",
  ],
  "file-activity": [
    "encrypt",
    "file",
    "deleted",
    "dropp",
    "wrote",
    "written",
    "staged",
    "archive",
    "wiped",
    "ransom",
  ],
  network: [
    "exfiltrat",
    "c2",
    "command and control",
    "beacon",
    "outbound",
    "connect",
    "network",
    "upload",
    "download",
    "lateral",
    "remote",
  ],
  persistence: ["persist", "service", "scheduled task", "autorun", "startup", "run key", "backdoor"],
};

// Source names that mark a RULE-HIT feed rather than a full artifact collection. Matched against the
// normalized (lowercased, separator-stripped) source name, so "DetectRaptor.Windows.Detection.MFT",
// "Windows.Sigma.Base" and "Generic.Scanner.ThorZIP" are all caught. A hit feed proves presence; it
// can never prove absence, because its silence is the ruleset's silence rather than the artifact's.
export const DETECTION_FEED_RE = /detection|detectraptor|sigma|chainsaw|hayabusa|thor|yara|suricata/;

// Source names that describe the host AT COLLECTION TIME rather than over the incident window: a
// live process list, the open-socket table, currently-open handles. They are excellent evidence of
// what is running now and no evidence at all about last Tuesday, so they cannot settle a claim about
// something that did or did not happen during the window.
export const SNAPSHOT_SOURCE_RE = /pstree|netstat|processlist|runningprocess|openfiles|currentsession/;

// One downgraded refutation, for reporting back to the caller (counts, logging, an analyst note).
export interface GatedRefutation {
  sourceKey: string;
  title: string;
  missing: EvidenceClass[]; // the classes with no collected source
}

export interface GateRefutedResult {
  seeds: HypothesisSeed[];
  downgraded: GatedRefutation[];
}

// Which evidence classes a claim would need before it can be soundly refuted. Empty when the claim
// is not about an observable technical event at all (e.g. "the operator was authorized") — the gate
// has no opinion on those and leaves them alone.
export function requiredEvidenceClasses(text: string): EvidenceClass[] {
  const hay = ` ${(text || "").toLowerCase()} `;
  return EVIDENCE_CLASSES.filter((c) => CLASS_KEYWORDS[c].some((k) => hay.includes(k)));
}

// Which evidence classes the collection actually covers, derived from the named sources on the
// timeline. Events with no named source (manual entry, screenshot extraction) contribute nothing —
// they cannot vouch for a class of coverage.
//
// BOTH source fields are read, and `artifactName` is the one that matters. `sources` is the coarse
// importer label: every row from a Velociraptor collection carries the single string "Velociraptor",
// whatever artifact produced it, so matching on `sources` alone sees no classes at all and the gate
// then downgrades EVERY refutation — including the ones the collection genuinely supports. The
// artifact identity ("Windows.Forensics.Prefetch", "Windows.Network.NetstatEnriched") lives in
// `artifactName`. See ForensicEvent in stateTypes.ts.
export function collectedEvidenceClasses(events: readonly ForensicEvent[]): Set<EvidenceClass> {
  const found = new Set<EvidenceClass>();
  for (const e of events) {
    // A row from a partly read artifact (#1651) is not coverage: rows under its named sources were
    // never read, so its silence proves nothing. The collection inventory reports it as partly read.
    if (e.partlyReadArtifact) continue;
    for (const c of eventEvidenceClasses(e)) found.add(c);
    if (found.size === EVIDENCE_CLASSES.length) break; // nothing left to learn
  }
  return found;
}

// Importers whose `artifactName` is not a kind of evidence (#4202): a transcript's is its file name,
// which holds the computer name, and a Nuclei row's is the name of the scan template that hit.
const NAME_IS_NOT_EVIDENCE: ReadonlySet<string> = new Set([PSTRANSCRIPT_SOURCE, NUCLEI_SOURCE]);

// The companion's own one-host collection, "Collect <artifact> on <host>" as an artifact name: the
// part from "_on_" up to the source name is the computer (and time window), not the artifact.
const ONE_HOST_COLLECTION_RE = /^(Custom\.Collect\.Companion\.Collect_[^/]*?)_on_[^/]*/;

// The names of a row that can say which evidence it is. ANY such label drops the artifact name: a
// merged row keeps one row's name and every row's label, so the name cannot be attributed.
function evidenceNames(e: ForensicEvent): string[] {
  const sources = e.sources ?? [];
  if (!e.artifactName || sources.some((s) => NAME_IS_NOT_EVIDENCE.has(s))) return [...sources];
  return [...sources, e.artifactName.replace(ONE_HOST_COLLECTION_RE, "$1")];
}

/** The classes one row's source names, whether or not its read was complete. */
export function eventEvidenceClasses(e: ForensicEvent): Set<EvidenceClass> {
  const found = new Set<EvidenceClass>();
  const norm = (s: string) => s.toLowerCase().replace(/[\s_-]+/g, "");
  for (const raw of evidenceNames(e)) {
    if (!raw) continue;
    const s = norm(raw);
    // Neither a DETECTION feed nor a point-in-time SNAPSHOT is coverage.
    // "DetectRaptor.Windows.Detection.Amcache" returns only the Amcache rows that matched a rule —
    // three hits, not the hive; "Windows.Network.NetstatEnriched" returns the sockets open right
    // now. Only a full historical collection of the underlying artifact can vouch for an absence,
    // which is the only thing this function is asked about.
    if (DETECTION_FEED_RE.test(s) || SNAPSHOT_SOURCE_RE.test(s)) continue;
    for (const c of EVIDENCE_CLASSES) {
      if (found.has(c)) continue;
      if (EVIDENCE_CLASS_SOURCES[c].some((p) => s.includes(norm(p)))) found.add(c);
    }
  }
  return found;
}

// One analyst attestation, as gateRefutedSeeds needs it to write an honest disclosure (#1111) —
// deliberately NOT importing EvidenceAttestationStore's own richer type here: this file stays a
// pure function of plain data, with no store dependency, matching every other input it takes.
export interface AttestedEvidenceClass {
  confirmedBy: string;
  confirmedAt: string;
  reason: string;
}

// Same classification as collectedEvidenceClasses, partitioned per host (#1110). An event with no
// `asset` cannot vouch for any specific host's coverage, so it contributes to NEITHER bucket — it
// still counts toward the case-wide union collectedEvidenceClasses itself computes, which stays the
// caller's fallback for a case with no host attribution at all. `asset` and every scope's own host
// spellings are resolved through the SAME aliasIndex, so "ws-01" and "ws-01.corp.local" collapse to
// one bucket instead of silently missing each other.
export function collectedEvidenceClassesByHost(
  events: readonly ForensicEvent[],
  aliasIndex: HostAliasIndex,
): Map<string, Set<EvidenceClass>> {
  const byHost = new Map<string, ForensicEvent[]>();
  for (const e of events) {
    const raw = (e.asset ?? "").trim();
    if (!raw) continue;
    const host = resolveHost(aliasIndex, raw);
    if (!byHost.has(host)) byHost.set(host, []);
    byHost.get(host)!.push(e);
  }
  const out = new Map<string, Set<EvidenceClass>>();
  for (const [host, hostEvents] of byHost) out.set(host, collectedEvidenceClasses(hostEvents));
  return out;
}

// Evidence classes collected on EVERY one of the given hosts — never "any one of them". A
// refutation claiming an absence across several hosts is only sound when none of those hosts could
// have shown it, so a class counts only when it is missing from ALL of them; a class that appears
// in the intersection is provably present in every named host's own coverage. Always a subset of
// the union collectedEvidenceClasses(events) would compute over the same events, so scoping to an
// explicit host set can only ever downgrade MORE refutations than the old case-wide behavior, never
// fewer.
function intersectAcrossHosts(
  hosts: Iterable<string>,
  byHost: ReadonlyMap<string, Set<EvidenceClass>>,
): Set<EvidenceClass> {
  let result: Set<EvidenceClass> | null = null;
  for (const host of hosts) {
    const classes: ReadonlySet<EvidenceClass> = byHost.get(host) ?? new Set<EvidenceClass>();
    if (result === null) {
      result = new Set(classes);
    } else {
      const kept: EvidenceClass[] = [...result].filter((c) => classes.has(c));
      result = new Set(kept);
    }
    if (result.size === 0) break; // nothing left to learn
  }
  return result ?? new Set<EvidenceClass>();
}

// A seed's own effective coverage, from its resolved subject scope (#1110):
//   - "hosts": the intersection across every EXPLICITLY named host — never inferred.
//   - "caseWide": intersection across EVERY known host in the case — a true case-wide absence claim
//     needs coverage on all of them, not a union of whatever any one host happened to have. When
//     NO host is known at all (every event in the case is hostless — several importers, e.g. KAPE's
//     MFT/Recycle Bin, do not stamp `asset` today), this is the EMPTY set, not the old case-wide
//     union: a single hostless Prefetch row proves Prefetch was collected SOMEWHERE, but not that it
//     covers every host a case-wide claim concerns, and the gate's own invariant is to weaken a
//     claim rather than assume coverage it cannot confirm (Codex code review finding #1110-H1 — a
//     union fallback here was found to reintroduce exactly the unscoped-coverage problem #1101's own
//     review first identified). A case built entirely from asset-less importers will see every
//     case-wide refutation downgrade after this change; the real fix is those importers stamping
//     `asset`, a separate, already-known gap, not something this PR is positioned to paper over.
//   - "unknown" (omitted, malformed, or a scope with any unresolved host): the EMPTY set. This is
//     the fail-closed default — a claim whose own subject could not be established forces every
//     evidence-class-dependent refutation on it to downgrade, rather than assuming the old,
//     unscoped case-wide coverage applied.
//   - no scope at all (a seed built before this field existed): treated the same as "caseWide" —
//     genuine intersection across every known host, same as an explicit "caseWide" claim, not a
//     free pass. A pre-#1110 case with events on multiple hosts never had its refutations checked
//     per-host at all; this is a strictly SAFER read of that old data, never a regression.
//
// A seed's own `scope.hosts` is re-resolved through `aliasIndex` here rather than trusted as
// already canonical: `sanitizeHypotheses` resolves it at generation time against WHATEVER alias
// index existed then, but a STORED hypothesis can outlive that index — an analyst merging two host
// spellings afterward must not leave an old seed's scope silently mismatched against `byHost`'s own
// (freshly resolved) keys.
export function collectedForScope(
  scope: ResolvedSubjectScope | undefined,
  byHost: ReadonlyMap<string, Set<EvidenceClass>>,
  knownHosts: ReadonlySet<string>,
  aliasIndex: HostAliasIndex,
): ReadonlySet<EvidenceClass> {
  const kind = scope?.kind ?? "caseWide";
  if (kind === "unknown") return new Set<EvidenceClass>();
  if (kind === "hosts" && scope?.kind === "hosts") {
    const resolved = scope.hosts.map((h) => resolveHost(aliasIndex, h));
    return intersectAcrossHosts(resolved, byHost);
  }
  return intersectAcrossHosts(knownHosts, byHost);
}

const EMPTY_ALIAS_INDEX: HostAliasIndex = { canonicalOf: new Map(), aliasesOf: new Map() };

// Apply the gate. A `refuted` seed whose claim needs an evidence class its own scope does not cover
// AND neither the collection nor an analyst's own attestation makes up for becomes `unknown`, with
// the missing class named in its description so the analyst knows exactly what to collect or attest
// to settle it. Everything else passes through untouched — EXCEPT a refutation that stands ONLY
// because of an attestation (not automatic detection), which gets an honest disclosure appended
// rather than looking identically "clean" to one resting on hard evidence (#1111's own guardrail: a
// refutation must never hide that a human's own say-so, not an importer, is what kept it standing).
// `aliasIndex` defaults to an empty index (host names compared as given, trimmed/lowercased) so
// every existing caller keeps working without building one.
export function gateRefutedSeeds(
  seeds: readonly HypothesisSeed[],
  events: readonly ForensicEvent[],
  aliasIndex: HostAliasIndex = EMPTY_ALIAS_INDEX,
  attested: ReadonlyMap<EvidenceClass, AttestedEvidenceClass> = new Map(),
): GateRefutedResult {
  const byHost = collectedEvidenceClassesByHost(events, aliasIndex);
  const knownHosts = new Set(byHost.keys());
  const downgraded: GatedRefutation[] = [];
  const out = seeds.map((seed) => {
    if (seed.status !== "refuted") return seed;
    const required = requiredEvidenceClasses(`${seed.title} ${seed.description}`);
    if (required.length === 0) return seed;
    const collected = collectedForScope(seed.subjectScope, byHost, knownHosts, aliasIndex);
    // Attestation can only ADD coverage on top of automatic detection, never remove it — it can
    // only let a refutation stand that automatic detection alone would have withheld, and only
    // for a class an identified analyst explicitly vouched for.
    const effectivelyCollected = (c: EvidenceClass): boolean => collected.has(c) || attested.has(c);
    const missing = required.filter((c) => !effectivelyCollected(c));
    if (missing.length > 0) {
      downgraded.push({ sourceKey: seed.sourceKey, title: seed.title, missing });
      const list = missing.join(" and ");
      const note =
        `Refutation withheld: settling this claim needs ${list} evidence, and no source of that kind was ` +
        `collected — so the absence of supporting artifacts is a fact about the collection, not about the ` +
        `host. Collect ${list} coverage for the relevant window, then re-assess.`;
      return {
        ...seed,
        status: "unknown" as const,
        description: seed.description ? `${seed.description} ${note}` : note,
      };
    }
    // Standing, but check whether an ATTESTATION (not automatic detection) is load-bearing for any
    // required class — that must be disclosed even though the refutation itself is not downgraded.
    const attestedOnly = required.filter((c) => !collected.has(c) && attested.has(c));
    if (attestedOnly.length === 0) return seed;
    const disclosures = attestedOnly.map((c) => {
      const a = attested.get(c)!;
      return `${c} (attested by ${a.confirmedBy} on ${a.confirmedAt}: ${a.reason})`;
    });
    const note =
      `This refutation relies on analyst-attested coverage, not automatically observed evidence, ` +
      `for: ${disclosures.join("; ")}.`;
    return { ...seed, description: seed.description ? `${seed.description} ${note}` : note };
  });
  return { seeds: out, downgraded };
}
