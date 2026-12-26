// Auto-detect which importer an uploaded file should route to, so the dashboard can offer a
// single "Import" button. A cheap sniff: structural (JSON object/array/NDJSON vs CSV vs plain
// log), then key/header signatures mirroring each importer's own classifier — most-specific
// first. Returns a kind mapping 1:1 to a pipeline import method, shown to the analyst so a mis-route is visible, not silent.

import { isObject, getCI, getPath, str, parseConcatenatedJson } from "./siemImport.js";
import { detectCloudJson } from "./cloudJsonDetect.js";
import { azureConfigSnapshotRootLabel } from "./azureConfigSnapshot.js";
import { cloudExportCsvKind } from "./cloudExportDetect.js";
import { isAwsFlowLogLine } from "./awsFlowLogImport.js";
import { isDiskImageLog } from "./diskImageAcquisitionLog.js";
import { isBulkExtractorUrlFeatureFile } from "./bulkExtractorUrlImport.js";
import { isBulkExtractorCarvedFeatureFile } from "./bulkExtractorCarvedImport.js";
import { isFlossResult } from "./flossResultImport.js";
import { isCapaResult, capaUnsupportedFlavorReason } from "./capaResultImport.js";
import { isOlevbaResult } from "./olevbaResultImport.js";
import { isMobsfReport, isMobsfIosReport } from "./mobsfPermissionImport.js";
import { isNfdumpFlowRecord } from "./exporterFlowImport.js";
import { isWerReport } from "./werImport.js";
import { looksLikeHayabusaNamedExport } from "./hayabusaImport.js";
import { isRekallCommandList, looksLikeVolatilityText, looksLikeMemprocfsFindevil } from "./memoryImport.js";
import { isPeSieveReport } from "./pesieveImport.js";
import { isRunEnvelopeUpload } from "./memoryRunEnvelope.js";
import { isIntactMemoryFile, looksLikeIntactPrefix } from "./intactImport.js";
import { parseCsv } from "./csvImport.js";
import { looksLikeJournald } from "./journaldImport.js";
import { looksLikeSysdig } from "./sysdigImport.js";
import { looksLikeNuclei } from "./nucleiImport.js";
import { looksLikeWinEventXml } from "./evtxXmlImport.js";
import { looksLikeBashHistory } from "./bashHistoryImport.js";
import { looksLikePsTranscriptFile, looksLikePsTranscriptRow } from "./psTranscriptImport.js";
import { isEcarRecord } from "./ecarImport.js";
import { isCrowdstrikeRecord, isCrowdstrikeWrapper, crowdstrikeCsvSig } from "./crowdstrikeImport.js";
import { isCrowdstrikeAlertFile } from "./crowdstrikeAlert.js";
import { looksLikeSnort } from "./snortImport.js";
import { looksLikeYara } from "./yaraImport.js";
import { looksLikeCombinedLog } from "./combinedLogImport.js";
import { looksLikeCiscoAsa } from "./ciscoAsaImport.js";
import { firewallKind } from "./firewallDetect.js";
import { isKapeCopyLog, isKapeSkipLog } from "./kapeAcquisitionLog.js";
import { looksLikeSyslog } from "./syslogImport.js";
import { looksLikeZeekTsv } from "./zeekTsv.js";
import { looksLikeMdeHunting } from "./mdeHuntingImport.js";
import { mdeHuntingCsvSig } from "./mdeHuntingCsvDetect.js";
import { looksLikeSentinelLinux } from "./sentinelLinuxImport.js";
import { IMPORT_KINDS } from "./importerSpec.js";
import type { EngineDetectContext } from "./declarativeImporter.js";
// Newer-source detectors live in importDetectSources.ts — this file is at the 800-line limit.
import {
  isOkta,
  isGoogleWorkspace,
  isHindsight,
  isMacosFamily,
  macosQuarantineCsvSig,
  hindsightCsvSig,
  fsEventsTsvSig,
  spotlightStoreCsvSig,
  isAuditd,
  looksLikeLinuxPersist,
  looksLikeMacosPersist,
  looksLikeRcloneEvidence,
  looksLikeVelociraptorFile,
  sqliteRowStateCsvSig,
  isVolatilityMap,
} from "./importDetectSources.js";
import { isVeloArtifactMap } from "./veloArtifactMap.js";

// The kind list lives in importerSpec.ts, where a custom importer id is checked against it — one array, so the union and the shadow-guard can never drift.
export type ImportKind = (typeof IMPORT_KINDS)[number];

type Row = Record<string, unknown>;

// `entries`: a Cloud Logging entries:list response page, as the GCP collector saves it (#2314).
const CONTAINER_KEYS = [
  "Records",
  "data",
  "events",
  "records",
  "results",
  "logs",
  "value",
  "alerts",
  "entries",
];

function firstObj(arr: unknown[]): Row | null {
  for (const el of arr) if (isObject(el)) return el;
  return null;
}

// Parse the file as JSON (whole, or first NDJSON line) and unwrap one representative record.
function jsonSample(text: string): { root: unknown; sample: Row | null; whole?: true } {
  const t = text.trim();
  let root: unknown;
  if (t[0] === "{" || t[0] === "[") {
    try {
      root = JSON.parse(t);
    } catch {
      root = undefined;
    }
  }
  // The whole text parsed as one value — never an NDJSON line or the first of concatenated values.
  const whole = root !== undefined ? { whole: true as const } : {};
  if (root === undefined) {
    // NDJSON: first parseable object line.
    for (const line of t.split(/\r\n|\r|\n/)) {
      const l = line.trim();
      if (!l || (l[0] !== "{" && l[0] !== "[")) continue;
      try {
        root = JSON.parse(l);
        break;
      } catch {
        /* keep scanning */
      }
    }
  }
  if (root === undefined && (t[0] === "{" || t[0] === "[")) {
    // Concatenated pretty-printed JSON values (Hayabusa `json-timeline` default) — sample the first.
    root = parseConcatenatedJson(t)[0];
  }
  if (Array.isArray(root)) return { root, sample: firstObj(root), ...whole };
  if (isObject(root)) {
    const hits = getPath(root, "hits.hits");
    if (Array.isArray(hits)) return { root, sample: firstObj(hits), ...whole };
    for (const k of CONTAINER_KEYS) {
      const arr = getCI(root, k);
      if (Array.isArray(arr)) return { root, sample: firstObj(arr), ...whole };
    }
    return { root, sample: root, ...whole };
  }
  return { root, sample: null };
}

// An Azure configuration snapshot (#3731) is never imported: it takes only the unconfident SIEM
// fallback's place, so every specific importer keeps first claim; the skip sentence is in importKindHints.
// Only a strictly parsed whole document (`whole`) is judged: a partial read never skips a file.
function fallbackOrSkip(kind: ImportKind, sample: Row, root: unknown, whole?: true): ImportKind {
  if (kind !== "siem" || isSiem(sample) || !whole) return kind;
  return azureConfigSnapshotRootLabel(root) ? "unknown" : kind;
}

// ───────────────────────────── JSON record signatures (ordered) ─────────────────────────────

function isSandbox(s: Row): boolean {
  return (
    (!!getCI(s, "info") && (!!getCI(s, "signatures") || !!getCI(s, "target"))) ||
    (getCI(s, "verdict") != null &&
      (getCI(s, "threat_score") != null ||
        !!getCI(s, "mitre_attcks") ||
        !!getCI(s, "vx_family") ||
        !!getCI(s, "submit_name"))) ||
    !!getCI(s, "CAPE") ||
    getCI(s, "malscore") != null
  );
}
// Kubernetes API-server audit Event (`audit.k8s.io`): the strong tell is the apiVersion; failing
// that, a `verb` + `objectRef` + the audit-specific `requestReceivedTimestamp`/`stage` fields (which no other JSON feed carries). Claimed ahead of the SIEM/Velociraptor catch-alls.
function isK8sAudit(s: Row): boolean {
  if (/audit\.k8s\.io/i.test(str(getCI(s, "apiVersion")))) return true;
  return (
    !!getCI(s, "verb") &&
    isObject(getCI(s, "objectRef")) &&
    (getCI(s, "requestReceivedTimestamp") != null ||
      getCI(s, "stageTimestamp") != null ||
      (getCI(s, "stage") != null && isObject(getCI(s, "user"))))
  );
}
// osquery scheduled-query result log: a `name` (query/pack) + a result payload (`columns` object or
// `snapshot` array) + an osquery-specific marker (`action` added/removed/snapshot, or hostIdentifier/
// calendarTime/unixTime). Distinctive enough to claim ahead of the SIEM catch-all.
function isOsquery(s: Row): boolean {
  if (!getCI(s, "name") || !(isObject(getCI(s, "columns")) || Array.isArray(getCI(s, "snapshot"))))
    return false;
  const action = str(getCI(s, "action")).toLowerCase();
  return (
    action === "added" ||
    action === "removed" ||
    action === "snapshot" ||
    getCI(s, "hostIdentifier") != null ||
    getCI(s, "calendarTime") != null ||
    getCI(s, "unixTime") != null
  );
}
function isM365(s: Row): boolean {
  return (
    !!getCI(s, "Operation") ||
    !!getCI(s, "Operations") ||
    !!getCI(s, "AuditData") ||
    (!!getCI(s, "userPrincipalName") &&
      (!!getCI(s, "riskState") || !!getCI(s, "riskLevelDuringSignIn") || !!getCI(s, "status"))) ||
    (!!getCI(s, "activityDisplayName") && (!!getCI(s, "initiatedBy") || !!getCI(s, "targetResources")))
  );
}

function isChainsaw(s: Row): boolean {
  // Chainsaw hunt (embedded document/rule) or a raw evtx_dump record ({ Event: { System } }).
  if (
    !!getCI(s, "document") ||
    !!getCI(s, "documents") ||
    (isObject(getCI(s, "Event")) && isObject(getPath(s, "Event.System")))
  )
    return true;
  // Chainsaw's flattened Sigma-mapping JSON (a VR artifact shelling out to Chainsaw): verdict at top level (Detection/Severity), flat EventID/Channel/SystemData instead of Event.System.
  return (
    typeof getCI(s, "Detection") === "string" &&
    typeof getCI(s, "Severity") === "string" &&
    getCI(s, "EventID") != null &&
    (!!getCI(s, "Channel") || isObject(getCI(s, "SystemData")))
  );
}
// A Velociraptor notebook export (#2705): no artifact stamp, a NESTED Detection object, EventData
// flattened beside Channel/EventID. The client id `C.<16 hex>` is Velociraptor's own, but one more
// Velociraptor column must agree so a SIEM's unrelated `ClientId` column is never claimed.
const VR_CLIENT_ID = /^C\.[0-9a-f]{16}$/;
function isVeloNotebookRow(s: Row): boolean {
  if (VR_CLIENT_ID.test(str(getCI(s, "ClientId")))) {
    if (/^F\./.test(str(getCI(s, "FlowId")))) return true;
    if (getCI(s, "Fqdn") != null || getCI(s, "EventTime") != null || getCI(s, "OSPath") != null) return true;
  }
  const det = getCI(s, "Detection");
  return isObject(det) && typeof getCI(det, "Name") === "string" && isObject(getCI(s, "EventData"));
}
function isVelociraptor(s: Row, root: unknown): boolean {
  return isVeloRow(s) || isVeloArtifactMap(root, CONTAINER_KEYS, isVeloRow); // map: key or row evidence (#3695)
}
// Velociraptor's own row fields — also run on a map's bucket rows, which jsonSample does not unwrap.
function isVeloRow(s: Row): boolean {
  // `_Source` is Velociraptor's stamp: a STRING naming the artifact. Elasticsearch's `_source` is the
  // hit wrapper: an OBJECT holding the document. The case-insensitive lookup cannot tell the keys
  // apart, so the value's type does — an object here is an ES hit and belongs to the SIEM importer, which checks `_source` itself (#1022).
  if (typeof getCI(s, "_Source") === "string" && !!getCI(s, "_Source")) return true;
  if (!!getCI(s, "Artifact") || !!getCI(s, "_Artifact")) return true;
  // Velociraptor data indexed into Elasticsearch (pushed from Kibana): the upload artifact names the
  // index `artifact_<name>`, and nested VQL columns are flattened to dotted keys with `.keyword` multi-fields (Artifact.keyword, Detection.StringHit, EventData.ScriptBlockText, …).
  if (/^artifact[_-]/i.test(str(getCI(s, "_index")))) return true;
  if (Object.keys(s).some((k) => k === "Artifact" || /^(?:Artifact|Detection|_Event)\./.test(k))) return true;
  const rule = getCI(s, "Rule");
  if (typeof rule === "string" && (!!getCI(s, "Strings") || !!getCI(s, "Meta") || !!getCI(s, "Namespace")))
    return true;
  if (isObject(getCI(s, "System")) && !!getCI(s, "EventData")) return true; // VR parsed-evtx (no Event wrapper)
  // Velociraptor pslist/pstree: CallChain (process-ancestor string) is specific to VR's pslist artifact family and absent from Windows event logs / SIEM exports.
  if (!!getCI(s, "CallChain") && (getCI(s, "Pid") != null || getCI(s, "Ppid") != null)) return true;
  // Velociraptor Windows.Network.Netstat: Laddr/Lport/Status combination is specific to VR's netstat
  if (getCI(s, "Laddr") != null && getCI(s, "Lport") != null && getCI(s, "Status") != null) return true;
  // Bare single-artifact exports (a plain row array, no _Source / not an artifact-map): recognize
  // distinctive column sets of common raw host artifacts so they route to Velociraptor (artifactName
  // stamped) instead of the SIEM catch-all (MFT/USN were mis-detected as SIEM) — conservative,
  // distinctive columns only, so genuine SIEM rows aren't claimed.
  // Windows.NTFS.MFT: OSPath + an NTFS $STANDARD_INFO/$FILE_NAME timestamp column (Created0x10/…).
  if (
    getCI(s, "OSPath") != null &&
    (getCI(s, "Created0x10") != null ||
      getCI(s, "LastModified0x10") != null ||
      getCI(s, "Created0x30") != null)
  )
    return true;
  // Windows.Forensics.Usn (journal): Usn record number + Reason bitmask are unique to the USN journal.
  return getCI(s, "Usn") != null && getCI(s, "Reason") != null;
}
// Security Onion Console events (Alerts / Hunt), as the browser extension pushes them or as a raw SOC API export. Claimed BEFORE isVelociraptor: the extension stamps `_Source` on every row, and isVelociraptor treats any `_Source` as its own — so SO rows would otherwise mis-route there and lose their `event.severity_label` verdict. Specific enough to claim ahead of the SIEM catch-all.
function isSecurityOnion(s: Row): boolean {
  // (1) Extension push from the SOC native UI: every row is stamped _Source "Security Onion <view>".
  if (/^security onion\b/i.test(str(getCI(s, "_Source")))) return true;
  // (2) SO ECS alert doc (e.g. pushed from SO's bundled Kibana via the elastic adapter):
  // `event.severity_label` is a Security Onion convention — standard ECS carries only the numeric
  // `event.severity`, and Elastic Security alerts use `kibana.alert.severity`. Paired with a rule/module/dataset, it's an SO alert. Claimed here so its label-severity isn't lost to SIEM.
  if (
    getCI(s, "event.severity_label") != null &&
    (getCI(s, "rule.name") != null || getCI(s, "event.module") != null || getCI(s, "event.dataset") != null)
  ) {
    return true;
  }
  // (3) Raw SOC API export / Kibana doc on a Security Onion data-stream index (.ds-logs-<module>-so-<date>, optionally cross-cluster-prefixed "so:").
  const idx = str(getCI(s, "_index") ?? getCI(s, "source"));
  const soIndex = /^so:/i.test(idx) || /(?:^|[.\-_])logs-[a-z0-9_]+-so[.\-]/i.test(idx);
  if (!soIndex) return false;
  // Require an SO/ECS alert signal so an arbitrary doc on an SO-named index isn't claimed.
  return (
    getCI(s, "event.module") != null ||
    getCI(s, "rule.name") != null ||
    getCI(s, "event.severity_label") != null ||
    getCI(s, "event.dataset") != null
  );
}
// SO-CRATES (dougburks/so-crates) data, as the browser extension pushes it or as a raw export. Claimed BEFORE isVelociraptor: the extension stamps `_Source: "SO-CRATES"` on every row, and isVelociraptor treats any `_Source` as its own. Three shapes: an extension push (any _Source "SO-CRATES"), a YARA filealert (the SO-CRATES-specific synthetic eve.json `event_type`), or a Sigma alert (rule_title + rule_id). A plain Suricata eve.json with no SO-CRATES marker is left to isNetwork on purpose.
function isSocrates(s: Row): boolean {
  if (/^so-crates\b/i.test(str(getCI(s, "_Source")))) return true;
  if (str(getCI(s, "event_type")).toLowerCase() === "filealerts" || isObject(getCI(s, "filealerts")))
    return true;
  if (!!getCI(s, "rule_title") && !!getCI(s, "rule_id")) return true;
  return false;
}
function isHayabusaJson(s: Row): boolean {
  if (getCI(s, "RuleTitle")) return true;
  if (!!getCI(s, "Level") && (!!getCI(s, "MitreTactics") || !!getCI(s, "MitreTags"))) return true;
  // Velociraptor's `Windows.Hayabusa.Rules` artifact emits Hayabusa VERDICT rows: a rule `Title`
  // + `Level` over a Windows `Channel`/`EID`/`RecordID` (it uses `Title`, not `RuleTitle`, and
  // carries no Mitre columns). A raw SIEM event has no rule `Title`, so this is specific enough to
  // claim here — ahead of the `Channel`-based `isSiem` catch-all — and the Hayabusa importer maps
  // it verdict-first instead of mislabeling each row "SIEM event:".
  if (
    !!getCI(s, "Title") &&
    !!getCI(s, "Level") &&
    (!!getCI(s, "Channel") || getCI(s, "EID") != null || getCI(s, "RecordID") != null)
  )
    return true;
  return false;
}
// Zeek logs exported as PER-STREAM JSON (one file per log type: conn.json, dns.json, http.json,
// ssl.json, x509.json, files.json, notice.json …) carry NO `_path` field — the stream is implied
// by the filename. Identify them by the Zeek epoch `ts` plus a Zeek-idiomatic connection/file/cert
// key (the literal dotted keys `id.orig_h` / `certificate.*`, or `uid`/`fuid`, or a `note`). This is
// conservative (requires both `ts` AND a Zeek marker) so it can't claim arbitrary `{ts:…}` records.
function isZeekStream(s: Row): boolean {
  const ts = getCI(s, "ts");
  const hasTs = typeof ts === "number" || (typeof ts === "string" && /^\d{9,}(?:\.\d+)?$/.test(ts.trim()));
  if (!hasTs) return false;
  if (getCI(s, "uid") != null || getCI(s, "fuid") != null || getCI(s, "note") != null) return true;
  if (getCI(s, "id.orig_h") != null || getCI(s, "id.resp_h") != null) return true;
  return Object.keys(s).some((k) => k.startsWith("id.") || k.startsWith("certificate."));
}
function isNetwork(s: Row): boolean {
  return !!getCI(s, "event_type") || !!getCI(s, "_path") || isZeekStream(s);
}
// Cyber Triage timeline JSONL: every row carries `epoch_timestamp` + (`timestamp_desc` | `timestamp_description`) +
// `message`, with a Cyber Triage `score`/`scoreDescription` verdict. Specific enough to claim ahead of the `message`-based SIEM catch-all.
function isCybertriage(s: Row): boolean {
  return (
    getCI(s, "epoch_timestamp") != null &&
    (getCI(s, "timestamp_desc") != null || getCI(s, "timestamp_description") != null) &&
    (getCI(s, "message") != null || getCI(s, "score") != null || getCI(s, "scoreDescription") != null)
  );
}
function isWazuh(s: Row, root: unknown): boolean {
  // Wazuh alert: requires rule.level + rule.description + agent.name (also matches the API export envelope).
  const checkRecord = (r: Row): boolean => {
    const rule = getCI(r, "rule");
    if (!isObject(rule)) return false;
    return getCI(rule, "level") != null && !!getCI(rule, "description") && !!getCI(r, "agent");
  };
  if (checkRecord(s)) return true;
  // API export envelope: { data: { affected_items: [{ rule, agent, ... }] } }
  if (isObject(root)) {
    const data = getCI(root, "data");
    if (isObject(data)) {
      const items = getCI(data, "affected_items");
      if (Array.isArray(items)) {
        const first = items.find(isObject);
        if (first && checkRecord(first)) return true;
      }
    }
  }
  return false;
}
function isThor(s: Row): boolean {
  return !!getCI(s, "module") && !!getCI(s, "message") && !!getCI(s, "level");
}
function isSiem(s: Row): boolean {
  return (
    !!getCI(s, "event_id") ||
    !!getCI(s, "EventID") ||
    !!getCI(s, "winlog") ||
    !!getCI(s, "log_name") ||
    !!getCI(s, "Channel") ||
    !!getCI(s, "channel") ||
    !!getCI(s, "@timestamp") ||
    !!getCI(s, "message") ||
    !!getCI(s, "_source")
  );
}
// Volatility 3 JSON renderer rows: the TreeGrid tags every node with `__children`, and the columns
// are distinctive (ImageFileName+PID+PPID = pslist/psscan/pstree; LocalAddr+ForeignAddr = netscan;
// Protection+Tag/Disasm = malfind). Specific enough to claim ahead of the `message`-less SIEM
// fallback (a memory dump has no @timestamp/message/channel, so isSiem misses it).
function isVolatility(s: Row): boolean {
  const hasChildren = Object.prototype.hasOwnProperty.call(s, "__children");
  if (
    hasChildren &&
    (getCI(s, "PID") != null || getCI(s, "ImageFileName") != null || getCI(s, "Process") != null)
  )
    return true;
  if (getCI(s, "ImageFileName") != null && getCI(s, "PID") != null && getCI(s, "PPID") != null) return true;
  if (getCI(s, "LocalAddr") != null && getCI(s, "ForeignAddr") != null) return true;
  if (
    getCI(s, "Protection") != null &&
    getCI(s, "PID") != null &&
    (getCI(s, "Tag") != null || getCI(s, "Disasm") != null || getCI(s, "Hexdump") != null)
  )
    return true;
  return false;
}
// TheHive 5 case/alert export: a record with `_type: "case"` or `_type: "alert"`, OR an array
// of observable objects (each carrying `dataType` + `data`).
// Elasticsearch guard: any record with a `_source` field is an ES hit wrapper — not TheHive.
function looksLikeTheHive(s: Row, root: unknown): boolean {
  if (getCI(s, "_source") != null) return false; // Elasticsearch hit wrapper
  const t = str(getCI(s, "_type")).toLowerCase();
  if (t === "case" || t === "alert") return true;
  // Observable array: every record has `dataType` + `data` (and no `_type` on the wrapper itself)
  if (Array.isArray(root)) {
    const first = root.find(isObject);
    if (
      first &&
      getCI(first, "dataType") != null &&
      getCI(first, "data") != null &&
      getCI(first, "_source") == null
    )
      return true;
  }
  return false;
}

function detectJson(root: unknown, sample: Row): ImportKind {
  if (getCI(sample, "DFIRCompanionAIAgent") != null) return "velociraptor"; // AI Agent Forensics rows (#2690): own marker, own mapper
  // Intact (trimmed VolWeb) — FIRST: its `{plugins:{…},yara:[…]}` wrapper would fall through to the SIEM catch-all, and its YARA rows carry no field any other signature claims (#776).
  if (isIntactMemoryFile(root, sample)) return "memory";
  // A Volatility run envelope or a bundle of them (#1016): the discriminator decides, never the shape.
  if (isRunEnvelopeUpload(root)) return "memory";
  if (isVolatilityMap(root)) return "memory";
  if (isPeSieveReport(root)) return "memory"; // #933 item 15 — verified against every check below for no field collision
  if (isFlossResult(root)) return "flossresult";
  if (isCapaResult(root)) return "caparesult";
  if (isOlevbaResult(root)) return "olevbaresult";
  if (isMobsfReport(root)) return "mobsfpermission";
  if (isMobsfIosReport(root)) return "mobsfpermission"; // #1136: same kind, ingest dispatches internally
  if (isNfdumpFlowRecord(sample)) return "exporterflow";
  if (looksLikePsTranscriptRow(sample)) return "pstranscript"; // #3694: Log Analytics transcript-line rows
  // Nuclei findings (#3637): before the network/SIEM catch-alls their host/ip/port would trip.
  if (looksLikeNuclei(sample)) return "nuclei";
  // Falcon (#2592): sensor rows, API alerts/detects, and LogScale rows wrapping third-party data.
  if (isCrowdstrikeRecord(sample) || isCrowdstrikeAlertFile(root, sample) || isCrowdstrikeWrapper(sample))
    return "crowdstrike";
  if (isSandbox(sample)) return "sandbox";
  const cloud = detectCloudJson(root, sample); // cloudJsonDetect.ts: flow logs first, then activity/audit/storage
  if (cloud) return cloud;
  if (isOkta(sample)) return "okta";
  if (isGoogleWorkspace(sample, root)) return "gws";
  if (isHindsight(sample)) return "hindsight";
  if (isMacosFamily(root)) return "macos";
  if (isM365(sample)) return "m365";
  // Defender XDR advanced hunting (#2097): after M365 (UAL rows keep Operation/AuditData at top level), before Velociraptor.
  if (looksLikeMdeHunting(sample)) return "mdehunting";
  // Sentinel Syslog (Sysmon-for-Linux XML / AUOMS) and VMConnection rows (#2098) — before Velociraptor and the SIEM catch-all.
  if (looksLikeSentinelLinux(sample)) return "sentinellinux";
  if (isK8sAudit(sample)) return "k8s";
  if (isOsquery(sample)) return "osquery";
  // ECAR EDR telemetry — the (timestamp_ms + object + action) triple is distinctive; checked early so the generic SIEM/network catch-alls can't claim it.
  if (isEcarRecord(sample)) return "ecar";
  if (isChainsaw(sample)) return "chainsaw";
  if (isSecurityOnion(sample)) return "securityonion";
  if (isSocrates(sample)) return "socrates";
  if (isVelociraptor(sample, root)) return "velociraptor";
  if (isHayabusaJson(sample)) return "hayabusa";
  if (looksLikeTheHive(sample, root)) return "thehive";
  if (isCybertriage(sample)) return "cybertriage";
  if (isNetwork(sample)) return "network";
  if (isVolatility(sample)) return "memory";
  if (isWazuh(sample, root)) return "wazuh";
  // Linux runtime/host sources — before the THOR/SIEM catch-alls. journald entries carry a
  // `MESSAGE` field that the case-insensitive SIEM `message` check would otherwise claim.
  if (looksLikeSysdig(sample)) return "sysdig";
  if (looksLikeJournald(sample)) return "journald";
  if (isThor(sample)) return "thor";
  // A notebook export carries the hunt's ClientId/FlowId/Fqdn on rows of ANY tool — a Hayabusa or
  // THOR result keeps its own importer — so this signature claims only what every specific check
  // above has passed on, and only ahead of the SIEM catch-all (#2705).
  if (isVeloNotebookRow(sample)) return "velociraptor";
  if (isSiem(sample)) return "siem";
  // Capa-shaped but unsupported (e.g. flavor "dynamic", #1124) — refuse right before the
  // unconditional SIEM fallback, after every specific importer above has had first claim.
  if (capaUnsupportedFlavorReason(root)) return "unknown";
  return "siem"; // any other event-shaped JSON → the SIEM importer's field auto-detection
}

// ───────────────────────────── CSV header signatures ─────────────────────────────

const has = (h: Set<string>, ...keys: string[]): boolean => keys.every((k) => h.has(k.toLowerCase()));

function m365CsvSig(h: Set<string>): boolean {
  return h.has("auditdata") || (h.has("operations") && h.has("recordtype"));
}
function plasoSig(h: Set<string>): boolean {
  return (
    (h.has("datetime") && h.has("message")) ||
    (h.has("date") && h.has("time") && h.has("timezone") && (h.has("desc") || h.has("short")))
  );
}
function hayabusaCsvSig(h: Set<string>): boolean {
  return (h.has("ruletitle") || h.has("rule title")) && h.has("level");
}
function cybertriageCsvSig(h: Set<string>): boolean {
  // Cyber Triage timeline CSV header: event_timestamp,epoch_timestamp,message,timestamp_description,item_type,threat_level
  return h.has("event_timestamp") && h.has("epoch_timestamp") && h.has("timestamp_description");
}
function memprocfsTimelineCsvSig(h: Set<string>): boolean {
  // timeline_all.csv: Time,Type,Action,PID,Value32,Value64,Text,Pad
  return h.has("value32") && h.has("value64") && h.has("time") && h.has("action") && h.has("type");
}
function memprocfsFindevilCsvSig(h: Set<string>): boolean {
  // findevil.csv: PID,ProcessName,Type,Address,Description — MemProcFS finding report as CSV.
  return (
    h.has("pid") &&
    h.has("processname") &&
    h.has("type") &&
    h.has("address") &&
    h.has("description") &&
    !h.has("matchindex")
  ); // guard against YARA CSV which also has these columns
}
function memprocfsYaraCsvSig(h: Set<string>): boolean {
  // yara.csv: MatchIndex,…,MemoryType,MemoryTag,MemoryBaseAddress,…,ProcessName,…
  return (
    h.has("matchindex") &&
    h.has("memorytype") &&
    h.has("memorytag") &&
    h.has("processname") &&
    h.has("memorybaseaddress")
  );
}
// Velociraptor/DetectRaptor data exported from Elastic Discover as CSV: dotted columns + `.keyword`
// multi-fields, the artifact in `_index`/`_Source`/`Artifact`. Requires an Elastic marker AND a
// Velociraptor-specific column so an arbitrary Elastic CSV (e.g. MemProcFS mp_timeline) isn't claimed.
function velociraptorElasticCsvSig(h: Set<string>): boolean {
  const elastic = h.has("_index") || h.has("_source") || h.has("_source.keyword");
  const velo =
    h.has("artifact") ||
    h.has("artifact.keyword") ||
    h.has("detection.name") ||
    h.has("detection.name.keyword") ||
    h.has("detection.stringhit");
  return elastic && velo;
}
function kapeSig(h: Set<string>): boolean {
  return (
    has(h, "executablename", "runcount") ||
    has(h, "fullpath", "sha1") ||
    has(h, "fullpath", "filekeylastwritetimestamp") ||
    // ShimCache: require the executed/cacheentryposition discriminator the real ShimCache PROFILE
    // match in kapeImport.ts needs. Without it, a generic CSV with just path + lastmodifiedtimeutc
    // (common column names) was claimed as KAPE, dispatched to parseKapeCsv, found NO matching
    // profile, and returned 0 events — silently dropping every row. It never reached the AI CSV
    // analyzer (the `csv` fallback) because `kape` is a "confident" deterministic kind (#28).
    (h.has("path") && h.has("lastmodifiedtimeutc") && (h.has("executed") || h.has("cacheentryposition"))) ||
    has(h, "updatereasons", "updatetimestamp") ||
    (has(h, "parentpath", "filename") && (h.has("created0x10") || h.has("lastmodified0x10"))) ||
    has(h, "bytessent", "bytesreceived") ||
    has(h, "deletedon", "filename") ||
    (h.has("absolutepath") && (h.has("lastinteracted") || h.has("firstinteracted"))) ||
    has(h, "targetcreated", "arguments") ||
    (h.has("appid") && h.has("path") && h.has("targetcreated"))
  );
}

function detectCsv(text: string, filename: string): ImportKind {
  // Tab-delimited, checked against the raw text before the comma-based header parse below (which
  // would otherwise read the whole TSV header line as one garbled field).
  if (fsEventsTsvSig(text)) return "macfsevent";
  const { headers, rows } = parseCsv(text);
  if (headers.length === 0) return "unknown";
  const h = new Set(headers.map((x) => x.trim().toLowerCase()));
  if (crowdstrikeCsvSig(h)) return "crowdstrike"; // #2592 — ahead of the generic AI CSV importer
  if (macosQuarantineCsvSig(h)) return "macos";
  if (sqliteRowStateCsvSig(h)) return "sqliterowstate";
  if (spotlightStoreCsvSig(h)) return "macspotlightusage";
  if (hindsightCsvSig(h)) return "hindsight";
  if (m365CsvSig(h)) return "m365";
  const cloudCsv = cloudExportCsvKind(h); // Log Analytics / MES / CloudTrail console CSVs (#2302)
  if (cloudCsv) return cloudCsv;
  if (cybertriageCsvSig(h)) return "cybertriage";
  if (plasoSig(h)) return "plaso";
  if (hayabusaCsvSig(h)) return "hayabusa";
  if (kapeSig(h) || isKapeCopyLog(headers) || isKapeSkipLog(headers)) return "kape";
  if (memprocfsTimelineCsvSig(h)) return "memory";
  if (memprocfsYaraCsvSig(h)) return "memory";
  if (memprocfsFindevilCsvSig(h)) return "memory";
  if (velociraptorElasticCsvSig(h)) return "velociraptor";
  if (mdeHuntingCsvSig(headers, rows)) return "mdehunting"; // the portal's Export (#3714)
  // A comma-delimited table with data rows → the generic (AI) CSV importer.
  if (headers.length >= 2 && rows.length > 0) return "csv";
  // One column is still a table — but ONLY when the file says so on three counts at once (this is
  // the last fallback before `log`, and a comma-less log line parses as a one-column row too):
  // require the .csv/.tsv extension, the depth a real export has, AND whitespace-free single-token
  // values — the IOC-list shape this exists for (a header plus a run of hashes/IPs/domains), which
  // no prose or log line survives.
  if (headers.length === 1 && rows.length >= 10 && /\.(?:csv|tsv)$/i.test(filename)) {
    const token = (v: string): boolean => v !== "" && !/\s/.test(v);
    // 50 rows is enough to tell a value list from a log; scanning all of a 500k-line file is not.
    if (token(headers[0]) && rows.slice(0, 50).every((r) => r.length === 1 && token(r[0]))) return "csv";
  }
  return "log";
}

// ───────────────────────────── email (.eml / .msg) signatures ─────────────────────────────

// Header names that are essentially email-only as a line-start — they never lead a line in a
// CSV/syslog/generic log, so one is enough to claim an .eml ahead of the generic log fallback.
const EMAIL_SPECIFIC =
  /^(message-id|mime-version|dkim-signature|authentication-results|return-path|delivered-to|x-originating-ip|received-spf):/i;
// A header-shaped line ("Name: value" — printable name, no spaces).
const HEADER_LINE = /^[\x21-\x39\x3b-\x7e]+:(\s|$)/;

// A `.msg` file forced through UTF-8 text decoding keeps its MAPI stream-name markers as ASCII;
// the filename is a strong secondary hint (its binary body sniffs as nothing else).
function looksLikeMsg(filename: string, text: string): boolean {
  return (
    /\.msg$/i.test(filename) ||
    text.includes("__substg1.0_") ||
    text.includes("__properties_version1.0") ||
    text.includes("__nameid_version1.0")
  );
}

// An .eml is a leading RFC 822 header block: ≥2 header-shaped lines including ≥1 email-only header.
function isEmail(filename: string, text: string): boolean {
  if (looksLikeMsg(filename, text)) return true;
  const head = text.replace(/\r\n/g, "\n").split("\n").slice(0, 80);
  let headers = 0;
  let hasSpecific = false;
  for (const line of head) {
    if (line.trim() === "") {
      if (headers > 0) break;
      else continue;
    } // blank ends the header block
    if (/^[ \t]/.test(line)) continue; // folded continuation
    if (HEADER_LINE.test(line)) {
      headers++;
      if (EMAIL_SPECIFIC.test(line)) hasSpecific = true;
    } else break; // a non-header line before any blank → not an email header block
  }
  return hasSpecific && headers >= 2;
}

// ───────────────────────────── top-level ─────────────────────────────

export function detectImportKind(filename: string, text: string): ImportKind {
  const t = (text ?? "").trim();
  if (!t) return "unknown";

  // Windows Error Reporting (#909 item 5). Early, or the generic log path claims a Report.wer and
  // reads none of its structure. isWerReport needs EventType AND a WER marker, so an INI does not match.
  if (isWerReport(t)) return "wer";

  // Persistence collections and rclone/MEGAsync evidence (#908 items 5, 6, 9). Ahead of the JSON
  // sniff, not just the line formats: a systemd unit and an rclone.conf both open with `[`, which
  // sent them to the JSON path and returned "unknown" — a 400 for a file already accepted. The
  // signatures live in importDetectSources.ts; macOS is asked before Linux, which is a superset.
  if (looksLikeMacosPersist(filename, t)) return "macospersist";
  if (looksLikeLinuxPersist(filename, t)) return "linuxpersist";
  if (looksLikeRcloneEvidence(t)) return "rclone";

  // LEAPP TSVs carry no in-content marker; the filename is the only signal. See the explicit
  // POST /cases/:id/import-leapp route for files LEAPP named after the artifact instead.
  if (/\b[ia]leapp\b/i.test(filename) && /\.(tsv|csv|txt)$/i.test(filename)) return "leapp";

  // A Velociraptor Windows.Hayabusa.Rules export goes to the native Hayabusa importer, not the generic
  // Velociraptor signature — see looksLikeHayabusaNamedExport (shared with the pull paths, #1756).
  if (looksLikeHayabusaNamedExport(filename, t)) return "hayabusa";

  // A Velociraptor-named export that only matched the generic SIEM fallback is better served by
  // the Velociraptor importer (a more-specific content match — sandbox/hayabusa/… — always wins).
  const vrHint = (k: ImportKind): ImportKind =>
    k === "siem" && looksLikeVelociraptorFile(filename) ? "velociraptor" : k;

  // Windows Event Log exported as XML (Event Viewer "Save As XML" / `wevtutil qe /f:xml` /
  // `Get-WinEvent … ToXml()`). Checked first: it starts with `<`, so it can't collide with the
  // JSON/NDJSON/CSV/log sniffs below, and the `<Events><Event>` envelope is unambiguous.
  if (looksLikeWinEventXml(t)) return "evtxxml";

  // JSON / NDJSON.
  if (t[0] === "{" || t[0] === "[") {
    const { root, sample, whole } = jsonSample(t);
    // Rekall's JSON renderer is a list of [directive, payload] statements (arrays, not objects), so
    // jsonSample finds no representative object — detect it from the root shape first.
    if (isRekallCommandList(root)) return "memory";
    // Intact's wrapper by PREFIX — ABOVE the structural checks, which a truncated payload defeats; its pattern is exact enough to claim nothing else (#776).
    if (looksLikeIntactPrefix(t)) return "memory";
    if (sample) return vrHint(fallbackOrSkip(detectJson(root, sample), sample, root, whole));
    // No representative object — but a Velociraptor-named file is still Velociraptor, so route it to
    // that importer rather than rejecting the whole file. This is what saved DetectRaptor's
    // HijackLibsMFT pack (a `{HijackLibInfo:{…}}` NDJSON shape jsonSample could not sample): the auto
    // route returned "unknown" → HTTP 400 → the DLL-sideload detections were dropped outright.
    if (looksLikeVelociraptorFile(filename)) return "velociraptor";
    return "unknown"; // looked like JSON but unparseable / not an object
  }
  // NDJSON that doesn't start with a brace is unusual; still try a first-line parse.
  const firstLine = t.split(/\r\n|\r|\n/, 1)[0]?.trim() ?? "";
  if (firstLine[0] === "{") {
    const { root, sample } = jsonSample(t);
    if (sample) return vrHint(detectJson(root, sample));
  }

  if (looksLikeZeekTsv(t)) return "network"; // Zeek classic TSV: `#separator` + `#fields` header (#2094)
  // Linux auditd records (`type=… msg=audit(…)`) or an `aureport` table under its heading (#4274).
  if (isAuditd(t)) return "auditd";
  if (isBulkExtractorCarvedFeatureFile(t)) return "bulkextractorcarved"; // before url: structural, name-agnostic (#1116)
  if (isBulkExtractorUrlFeatureFile(t)) return "bulkextractorurl"; // both header anchors required

  // AWS VPC Flow Log default (v2) format — 14 fields, specific enough not to collide below.
  if (isAwsFlowLogLine(t.split(/\r\n|\r|\n/, 1)[0] ?? "")) return "awsflowlog";

  if (looksLikePsTranscriptFile(filename, t)) return "pstranscript"; // #3694: a PowerShell transcript .txt
  // Linux/Unix shell history — by filename, or the bash `#<epoch>`/zsh extended-history signature.
  if (looksLikeBashHistory(filename, t)) return "bashhistory";

  // Email artifact (.eml RFC 822 header, or a best-effort .msg) — before the CSV/log fallback.
  if (isEmail(filename, t)) return "email";

  // MemProcFS `findevil` report — a space-separated finding table (# PID Process Type Address Desc).
  // Checked before Volatility text (both are text tables, but findevil has no tabs and a distinct header).
  if (looksLikeMemprocfsFindevil(t)) return "memory";

  // Volatility 3 TEXT/grid renderer (the default `vol <plugin>` output, no -r json) — a banner +
  // TAB-separated table; checked before the CSV/log fallback so the hexdump/disasm isn't mistaken for a generic log.
  if (looksLikeVolatilityText(t)) return "memory";

  // Snort / Suricata "fast" alert log (`MM/DD-HH:MM:SS [**] [gid:sid:rev] … [Priority: N]`) — a real
  // IDS verdict feed; checked before the generic log fallback so it's parsed deterministically, not
  // sent to the AI line-triage.
  if (looksLikeSnort(t)) return "snort";

  // Cisco ASA firewall syslog (`%ASA-#-######: Built/Teardown/Deny …`) — telemetry, not a
  // detection feed, but a well-known deterministic grammar; parsed without an AI call or year-guessing.
  if (looksLikeCiscoAsa(t)) return "asa";
  const fw = firewallKind(t); // FortiGate / PAN-OS (#3237), before the generic syslog/CSV/log fallbacks
  if (fw) return fw;

  // Apache/Nginx/Squid combined access log (web server or forward-proxy access log) — checked before the generic log fallback so it's parsed deterministically instead of relying on AI line-triage, which silently drops rare/high-signal lines on a large, mostly-benign real log (see logAggregate.ts's truncation-bias fix for the general case; this importer sidesteps it entirely for the two most common web/proxy formats).
  if (looksLikeCombinedLog(filename, t)) return "combinedlog";

  // Plain Linux/Unix syslog (RFC 5424 / RFC 3164) — telemetry, parsed deterministically instead of sent to the AI line-triage, which silently drops the rare high-signal line (e.g. a secret spilled into a one-off syslog message) on a large, mostly-benign host log. Checked after ASA (also syslog-framed but claimed by its `%ASA` tag) and combined-log, before the generic log fallback.
  if (looksLikeSyslog(t)) return "syslog";

  // YARA CLI scan output (`<Rule> [tags] [meta] <file>` + `-s` `0xOFF:$id:` lines) — a real detector
  // verdict, parsed deterministically instead of AI log-triage. LAST of the line-format checks: its
  // header heuristic (identifier + path-ish tail) is fuzzy and can shadow the more specific formats
  // above (e.g. a BSD syslog line), so those claim first. (The external-tools run path sets the kind
  // directly and never relies on this.)
  if (looksLikeYara(t)) return "yara";

  // A full-disk-imaging tool's own acquisition/verification log (FTK Imager's `.txt` sidecar, or
  // dc3dd's own `log=`/`hlog=` output, #1102) — structured free text, checked before the generic
  // log fallback so it's parsed deterministically instead of via AI log-triage.
  if (isDiskImageLog(t)) return "diskimagelog";

  // Tabular (CSV / EZ / Plaso / Hayabusa-csv / M365-csv) vs a line-oriented log.
  const csvKind = detectCsv(t, filename);
  if (csvKind !== "unknown" && csvKind !== "log") return csvKind;
  // No CSV signature and no comma-table → treat as a generic log (AI line triage).
  return "log";
}

// ───────────────────────────── custom-importer seam ─────────────────────────────

export type DetectContext = EngineDetectContext;

// Compute the shared detection context ONCE for custom importers (mirrors detectImportKind's own
// structural sniff): a representative JSON record sample and/or the lowercased CSV header set.
export function buildDetectContext(filename: string, text: string): DetectContext {
  const t = (text ?? "").trim();
  let root: unknown;
  let sample: Row | null = null;
  if (t[0] === "{" || t[0] === "[") {
    const s = jsonSample(t);
    root = s.root;
    sample = s.sample;
  } else {
    const firstLine = t.split(/\r\n|\r|\n/, 1)[0]?.trim() ?? "";
    if (firstLine[0] === "{") {
      const s = jsonSample(t);
      root = s.root;
      sample = s.sample;
    }
  }
  let csvHeaders: Set<string> | null = null;
  if (!sample) {
    try {
      const { headers } = parseCsv(t);
      if (headers.length) csvHeaders = new Set(headers.map((h) => h.trim().toLowerCase()));
    } catch {
      /* not CSV */
    }
  }
  return { filename, text: t, root, sample, csvHeaders };
}

// Like detectImportKind, but also reports whether the match was a CONFIDENT specific importer vs a
// generic fallback. csv/log are inherently generic buckets; a "siem" result is confident only when a
// real SIEM signature matched (not the event-shaped catch-all). Used to decide whether a custom
// importer is allowed to claim the file under builtin-first precedence.
export function detectImportKindEx(filename: string, text: string): { kind: ImportKind; confident: boolean } {
  const kind = detectImportKind(filename, text);
  if (kind === "csv" || kind === "log" || kind === "unknown") return { kind, confident: false };
  if (kind === "siem") {
    const { sample } = jsonSample((text ?? "").trim());
    return { kind, confident: sample ? isSiem(sample) : false };
  }
  return { kind, confident: true };
}
