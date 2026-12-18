// Deterministic importer for AWS CloudTrail logs — cloud IR. The ninth deterministic ingest
// path; no AI call.
//
// CloudTrail delivers JSON: the native `{ "Records": [ … ] }` envelope, NDJSON (CloudTrail
// Lake / Athena), or a plain array. Each record is an API call with no maliciousness score,
// so — like the SIEM/M365 importers — severity is DERIVED from the action: a curated table of
// high-risk `eventName`s (IAM persistence/priv-esc, CloudTrail/GuardDuty/flow-log tampering,
// S3 exposure, secrets access, AMI/snapshot sharing) maps to High/Medium + MITRE. On top of
// that, a present `errorCode` (AccessDenied / UnauthorizedOperation = a probe/attempt) bumps
// severity, `userIdentity.type == Root` is treated as notable, and a failed ConsoleLogin is a
// brute-force signal. The caller `sourceIPAddress` becomes an IOC; the principal is surfaced
// in the description. NOT a detection engine — the same deterministic mapping pattern.

import type { Severity } from "./stateTypes.js";
import { createCanonicalEvent, sourceArtifactHash, stampSourceArtifactHash } from "./canonicalEvent.js";
import { boundedAggKey } from "./aggKey.js";
import { decodeSsmCall, renderSsmDescription } from "./ssmExecution.js";
import { decodeIamChange, renderAwsDescription } from "./iamChange.js";
import { readAwsIdentity, readCredentialIssuance } from "./awsIdentity.js";
import { readAwsAuthSignal } from "./awsAuthSignals.js";
import { mergeReplicaGroups, type ReplicaCandidate } from "./awsReplicas.js";
import { sigmaMatchesFor, unionSigmaMatches, type SigmaGradingSnapshot } from "./sigmaImportGrade.js";
import type { SigmaRuleRef } from "./sigmaRuleSet.js";
import { gradeCloudTrailRows } from "./cloudTrailRowGrade.js";
import { awsLineages, AWS_LINEAGE_MAX } from "./awsLineage.js";
import { UPLOAD_SCOPE, type SummaryScope } from "./summaryScope.js";
import { awsComputeLifecycles, AWS_COMPUTE_MAX } from "./awsCompute.js";
import { awsCloudTrailCoverage } from "./cloudCoverageBuilders.js";
import type { CloudCoverageDraft } from "./cloudCoverage.js";
import type { WeaknessFile } from "./awsAccountWeakness.js";
import { awsWeaknessDraft } from "./awsAccountWeaknessFold.js";
import { decodeCloudTrailLogging, renderLoggingDescription } from "./loggingChange.js";
import { clientHint, shownUserAgent } from "./awsClientHint.js";
import { decodeAwsConfigLogging } from "./awsConfigLogging.js";
import { awsRecordExposure } from "./awsExposure.js";
import { failedCallIsProbe, genericFloor } from "./awsServiceGrade.js";
import { addAwsIdentityIocs, awsPrincipal } from "./awsIocCandidates.js";
import {
  aggregateEvents,
  cleanIp,
  addIoc,
  worst,
  str,
  isObject,
  getCI,
  getPath,
  firstStr,
  oneLine,
  type MappedEvent,
  type SiemEvent,
  type SiemIoc,
  maxEventsDefault,
} from "./siemImport.js";
import { normalizeTimeOrEmpty, recordLeftUndated } from "./undatedTime.js";
import type { ImportDebugRecorder } from "./importDebug.js";
import { gateRecords, gateRows, isDuplicateRecord, type CloudRecordParseOptions } from "./cloudRecordGate.js";
import { readCloudRecords, cloudTrailConsoleRow } from "./cloudRecords.js";
import type { JsonRepairs } from "./tolerantJson.js";

type Row = Record<string, unknown>;

export interface AwsImportOptions extends CloudRecordParseOptions {
  aggregate?: boolean;
  minSeverity?: Severity;
  maxEvents?: number;
  maxIocs?: number;
  /** This attempt's import debug recorder (#1736): decisions and counts only, never row content. */
  debug?: ImportDebugRecorder;
  /** This import's Sigma snapshot (#2202, #2204); absent → no Sigma grading, the pre-#2202 output. */
  sigma?: SigmaGradingSnapshot;
}

export interface AwsParseResult {
  events: SiemEvent[];
  iocs: SiemIoc[];
  total: number;
  kept: number;
  dropped: number;
  groups: number;
  /** Derived summary rows appended after the source-row cap (the credential lineages #979, the compute lifecycles #931 item 8) — not in `kept`. */
  summaries: number;
  format: string; // "cloudtrail" | "empty"
  /** Rows a Sigma rule matched (#2204), for the import note; 0 without a snapshot. */
  sigmaRowsMatched?: number;
  /** Per-upload coverage drafts (#1063) — never part of the timeline; consumed once by the caller and stored outside InvestigationState. */
  coverage: CloudCoverageDraft[];
  /** Per-upload AWS account weaknesses (#2560) — never part of the timeline; folded per case by the caller. */
  weaknesses?: WeaknessFile;
  /** What the tolerant reader repaired to read the file (#2302), disclosed in the import note. */
  repairs?: JsonRepairs;
  /** The mapped rows, unaggregated — only with `rowsOnly` (#2303). */
  mapped?: MappedEvent[];
  /** For each `mapped` row, the index (in this batch) of the record it came from. */
  rowRecords?: number[];
  /** Records kept with an unreadable `eventTime`, left undated (#3806). */
  undatedTimes?: number;
}

export interface ActionDef {
  /**
   * The services (eventSource without `.amazonaws.com`) the call is graded for. A name alone is not
   * enough: `CreateUser` is also a Transfer Family / WorkMail / Identity Store call, `CreateFunction`
   * a CloudFront / AppSync one, `CreatePolicyVersion` an IoT one (#2358).
   */
  sources: readonly string[];
  severity: Severity;
  mitre?: string[];
}

// Curated high-risk CloudTrail actions → derived severity + MITRE. Keys are the lowercased eventName;
// read them through lookupAwsAction, which also checks the service.
export const AWS_ACTIONS: Record<string, ActionDef> = {
  consolelogin: { sources: ["signin"], severity: "Info", mitre: ["T1078.004"] },
  // IAM persistence / privilege escalation
  createuser: { sources: ["iam"], severity: "Medium", mitre: ["T1136.003"] },
  createaccesskey: { sources: ["iam"], severity: "High", mitre: ["T1098.001"] },
  createloginprofile: { sources: ["iam"], severity: "High", mitre: ["T1098"] },
  updateloginprofile: { sources: ["iam"], severity: "High", mitre: ["T1098"] },
  attachuserpolicy: { sources: ["iam"], severity: "High", mitre: ["T1098.003"] },
  attachrolepolicy: { sources: ["iam"], severity: "High", mitre: ["T1098.003"] },
  attachgrouppolicy: { sources: ["iam"], severity: "High", mitre: ["T1098.003"] },
  putuserpolicy: { sources: ["iam"], severity: "High", mitre: ["T1098.003"] },
  putrolepolicy: { sources: ["iam"], severity: "High", mitre: ["T1098.003"] },
  putgrouppolicy: { sources: ["iam"], severity: "High", mitre: ["T1098.003"] },
  addusertogroup: { sources: ["iam"], severity: "Medium", mitre: ["T1098"] },
  createrole: { sources: ["iam"], severity: "Medium" },
  updateassumerolepolicy: { sources: ["iam"], severity: "High", mitre: ["T1098"] },
  createpolicyversion: { sources: ["iam"], severity: "High", mitre: ["T1098.003"] },
  setdefaultpolicyversion: { sources: ["iam"], severity: "High", mitre: ["T1098.003"] },
  // Lambda-based execution/persistence — from the IAM-priv-esc skill
  // (Anthropic-Cybersecurity-Skills `detecting-aws-iam-privilege-escalation`, Apache-2.0).
  //
  // NO `passrole` ENTRY. `iam:PassRole` is a PERMISSION evaluated during another call, not an API
  // that CloudTrail records under its own `eventName` — so a `passrole` key here could never match
  // a real record. It sat in this table (and in a test that fabricated the impossible record) until
  // the #931 review. Detecting role-passing means reading the assigned role out of the request
  // parameters of the call that passes it (RunInstances, CreateFunction, ...), which #931 item 6
  // proposes and this table cannot express.
  createfunction: { sources: ["lambda"], severity: "Medium", mitre: ["T1648"] },
  deactivatemfadevice: { sources: ["iam"], severity: "High", mitre: ["T1556"] },
  deletevirtualmfadevice: { sources: ["iam"], severity: "High", mitre: ["T1556"] },
  // Defense evasion — disabling logging / detection
  deletetrail: { sources: ["cloudtrail"], severity: "High", mitre: ["T1562.008"] },
  stoplogging: { sources: ["cloudtrail"], severity: "High", mitre: ["T1562.008"] },
  updatetrail: { sources: ["cloudtrail"], severity: "High", mitre: ["T1562.008"] },
  puteventselectors: { sources: ["cloudtrail"], severity: "High", mitre: ["T1562.008"] },
  deleteflowlogs: { sources: ["ec2"], severity: "High", mitre: ["T1562.008"] },
  deletedetector: { sources: ["guardduty"], severity: "High", mitre: ["T1562.001"] },
  updatedetector: { sources: ["guardduty"], severity: "High", mitre: ["T1562.001"] },
  // Exfil / exposure
  putbucketpolicy: { sources: ["s3"], severity: "High", mitre: ["T1530"] },
  putbucketacl: { sources: ["s3"], severity: "High", mitre: ["T1530"] },
  putobjectacl: { sources: ["s3"], severity: "Medium", mitre: ["T1530"] },
  putbucketpublicaccessblock: { sources: ["s3"], severity: "Medium", mitre: ["T1530"] },
  modifysnapshotattribute: { sources: ["ec2"], severity: "High", mitre: ["T1537"] },
  modifyimageattribute: { sources: ["ec2"], severity: "High", mitre: ["T1537"] },
  // NO `sharesnapshot` ENTRY (#2358): no service records a CloudTrail event of that name. EBS snapshot
  // sharing is ModifySnapshotAttribute, above.
  // Credential access / recon / compute
  getsecretvalue: { sources: ["secretsmanager"], severity: "Medium", mitre: ["T1552.001"] },
  batchgetsecretvalue: { sources: ["secretsmanager"], severity: "High", mitre: ["T1552.001"] },
  getcalleridentity: { sources: ["sts"], severity: "Info", mitre: ["T1087"] },
  assumerole: { sources: ["sts"], severity: "Info", mitre: ["T1078.004"] },
  // AssumeRoot is graded by the issuance reader (awsIdentity.ts): High on success, Medium when
  // denied — a table entry would make a denied attempt High too.
  getfederationtoken: { sources: ["sts"], severity: "Low", mitre: ["T1078.004"] },
  getsessiontoken: { sources: ["sts"], severity: "Low", mitre: ["T1078.004"] }, // STS token minting (cryptomining/priv-esc skills)
  // NOTE: S3 object-level ops (GetObject/CopyObject/DeleteObject) are deliberately NOT graded here —
  // they are extremely high-volume in normal operation, so grading each would flood the timeline
  // (same signal-to-noise discipline as logAggregate). Bucket-policy/ACL exposure above is the signal.
  authorizesecuritygroupingress: { sources: ["ec2"], severity: "Medium", mitre: ["T1562.007"] },
  runinstances: { sources: ["ec2"], severity: "Low", mitre: ["T1578.002"] },
  importkeypair: { sources: ["ec2"], severity: "Medium", mitre: ["T1098.004"] },
};

// Lambda records its API version in the eventName: `CreateFunction20150331`, `...20150331v2`.
const LAMBDA_VERSION_SUFFIX = /\d{8}(?:v\d+)?$/;

/** The table entry for a call, only when the service that recorded it is one the entry names. */
export function lookupAwsAction(eventSource: string, eventName: string): ActionDef | undefined {
  const service = shortSource(eventSource).toLowerCase();
  let name = eventName.toLowerCase();
  if (service === "lambda") name = name.replace(LAMBDA_VERSION_SUFFIX, "");
  const def = Object.hasOwn(AWS_ACTIONS, name) ? AWS_ACTIONS[name] : undefined;
  return def?.sources.includes(service) ? def : undefined;
}

function truthy(v: unknown): boolean {
  return v === true || /^(true|1|yes)$/i.test(str(v).trim());
}

function shortSource(eventSource: string): string {
  return eventSource.replace(/\.amazonaws\.com$/i, "");
}

/** A record's action; null when it lacks an eventName or eventSource — such a record never maps (#1736). */
function trailAction(rec: Row): { name: string; source: string } | null {
  const name = str(getCI(rec, "eventName"));
  const source = str(getCI(rec, "eventSource"));
  return name && source ? { name, source } : null;
}

function mapRecord(rec: Row, sink: Map<string, SiemIoc>, recordIndex = 0): ReplicaCandidate | null {
  const action = trailAction(rec);
  if (!action) return null;
  const { name, source } = action;

  const readOnly = truthy(getCI(rec, "readOnly"));
  const def = lookupAwsAction(source, name);
  // Who called, in the record's words (#931 item 5): the kind, the credential, the session's
  // issuer and attributes, the accounts — and, for an STS call, what it issued.
  const who2 = readAwsIdentity(rec);
  let severity: Severity = def?.severity ?? genericFloor(readOnly, who2.kind); // #2542
  const mitre = [...(def?.mitre ?? [])];
  // Systems Manager remote execution (#931 item 7): the phase, target, document, id, status and
  // payload are the evidence; see ssmExecution.ts for what is and is not claimed.
  const ssm = decodeSsmCall(
    source,
    name,
    getCI(rec, "requestParameters"),
    getCI(rec, "responseElements"),
    str(getCI(rec, "errorCode")),
    str(getCI(rec, "eventID")).trim(),
  );
  if (ssm) {
    // The decoder's phase grade IS the baseline for a recognised SSM call (a TerminateSession is
    // Info, not the generic mutating-call Low); the denied and root rules below still raise it.
    severity = ssm.severity;
    for (const t of ssm.mitre) if (!mitre.includes(t)) mitre.push(t);
  }
  // IAM changes and role bindings (#931 item 6): the posture, the object, the document's own words,
  // the role a service call passes. The table grade stands; the decoder only supplies floors.
  const iam = decodeIamChange(
    source,
    name,
    getCI(rec, "requestParameters"),
    getCI(rec, "responseElements"),
    str(getCI(rec, "errorCode")),
    str(getCI(rec, "errorMessage")),
    str(getCI(rec, "recipientAccountId")).trim(),
    // A document that has no digest of its own keys on the record; an exported record without an
    // eventID still has its position in the file.
    str(getCI(rec, "eventID")).trim() || `record:${recordIndex}`,
    getCI(rec, "userIdentity"),
  );
  if (iam) {
    if (iam.severityFloor) severity = worst(severity, iam.severityFloor);
    for (const t of iam.mitre) if (!mitre.includes(t)) mitre.push(t);
  }
  // A logging-configuration call is read for the STATE its request establishes (#931 item 14):
  // the reading's grade replaces the table's blanket High — StartLogging is not StopLogging.
  // AWS Config recorder calls (#1071) are a second, disjoint decoder in their own file — no
  // record can match both, so this is a simple `??` fallback, never a merge.
  const logging =
    decodeCloudTrailLogging(
      source,
      name,
      getCI(rec, "requestParameters"),
      str(getCI(rec, "errorCode")),
      getCI(rec, "responseElements"),
    ) ?? decodeAwsConfigLogging(source, name, getCI(rec, "requestParameters"), str(getCI(rec, "errorCode")));
  if (logging) {
    severity = logging.severity;
    mitre.length = 0;
    mitre.push(...logging.mitre);
  }
  const issuance = readCredentialIssuance(
    name,
    getCI(rec, "requestParameters"),
    getCI(rec, "responseElements"),
    str(getCI(rec, "errorCode")),
    rec,
    recordIndex,
  );
  if (issuance?.severity) severity = worst(severity, issuance.severity);
  for (const t of issuance?.mitre ?? []) if (!mitre.includes(t)) mitre.push(t);

  // A snapshot share / public bucket ACL or policy, as the request states it (#2306). A snapshot
  // un-share (#2338) or a bucket policy for AWS services / this account only (#2542) lowers the
  // table's base grade — before the failed-call/root floors below.
  const {
    posture: exposure,
    grade: exposureGrade,
    object: exposureObject,
    keySegment: exposureKey,
  } = awsRecordExposure(name, rec, who2.accounts.recipient);
  if (exposureGrade) severity = issuance?.severity ? worst(exposureGrade, issuance.severity) : exposureGrade;
  const identity = awsPrincipal(getCI(rec, "userIdentity"));
  const { name: who, isRoot } = identity;
  const region = str(getCI(rec, "awsRegion"));
  const errorCode = str(getCI(rec, "errorCode"));
  // AWS CloudTrail's own field, recorded by AWS's own control-plane infrastructure at call time —
  // edge-observed, not client-asserted (#1184 audit).
  const rawIp = str(getCI(rec, "sourceIPAddress"));
  const ip = cleanIp(rawIp); // AWS-service callers ("ec2.amazonaws.com") yield no IP

  // Console-login failure → brute-force signal; root console login is notable.
  let failed = !!errorCode;
  if (/^consolelogin$/i.test(name)) {
    const res = str(getPath(rec, "responseElements.ConsoleLogin"));
    if (/fail/i.test(res) || /failed authentication/i.test(str(getCI(rec, "errorMessage")))) {
      severity = worst(severity, "Medium");
      if (!mitre.includes("T1110")) mitre.push("T1110");
      failed = true;
    }
    if (isRoot) severity = worst(severity, "High");
  }
  // A console sign-in without MFA, an SSM read with decryption: graded by the parameter (#2604).
  const auth = readAwsAuthSignal(source, name, rec, who2, failed);
  if (auth) severity = worst(severity, auth.severity);
  for (const t of auth?.mitre ?? []) if (!mitre.includes(t)) mitre.push(t);
  // A denied/failed mutating call is a probe / privilege test — but a logging row already owns
  // its OWN severity from `logging.severity` above (Low for a positively-identified not-found,
  // #1081), and this blanket bump would otherwise silently re-elevate it back to Medium, since a
  // not-found logging call necessarily has a non-empty errorCode (self-found during #1081's own
  // implementation, same class of bug as Codex's design-review finding #2 for GCP's head text).
  // Not for an AWS service acting on its own, nor a read-only "not found" answer (awsServiceGrade.ts).
  if (!logging && failedCallIsProbe(errorCode, readOnly, who2.kind)) severity = worst(severity, "Medium");
  // Root doing anything mutating is worth a look.
  if (isRoot && !readOnly) severity = worst(severity, "Medium");

  if (ip) addIoc(sink, "ip", ip);

  // The CLIENT, in a marker the bulk-read pass reads back. The issue names the user agent as one of
  // the five dimensions to aggregate on, and CloudTrail records it on every call — but nothing kept
  // it, so two different clients under one identity merged into a single group and a fifty-object
  // threshold could be reached by two twenty-five-object sessions that had nothing to do with each
  // other. Trimmed hard: a full user agent is long and this is a marker, not the raw field.
  const client = str(getCI(rec, "userAgent")).trim();
  // The RAW field decides the Terraform note (#2607); the echo has its brackets swapped so it cannot forge it.
  const [hint, shown] = [clientHint(getCI(rec, "userAgent")), shownUserAgent(oneLine(client), 80)];
  const from = ip || (rawIp && rawIp !== "AWS Internal" ? rawIp : "");
  // Every AWS row is composed with reserved slots (awsDescription.ts): the head, the caller's
  // identity words, the posture (an STS issuance here), the tail — and the identity yields to the
  // evidence slots, never the other way round.
  // The description is a FUNCTION of an optional replica notice (awsReplicas.ts): when the two
  // records of one cross-account action merge, the kept row is re-rendered with the notice as a
  // reserved slot of its own renderer — never spliced into a finished string.
  const head = `AWS ${name} (${shortSource(source)})${who ? ` by ${oneLine(who).slice(0, 50)}` : ""}${from ? ` from ${from}` : ""}${region ? ` in ${region}` : ""}`;
  const render = (notice = ""): string => {
    // An SSM row is composed with fixed, individually bounded slots so the document, id, status
    // and target always survive the clip — a long principal, user agent or tag selector cannot
    // push them out.
    if (ssm)
      return renderSsmDescription(ssm, {
        name,
        source: shortSource(source),
        who: oneLine(who),
        from: ip || (rawIp && rawIp !== "AWS Internal" ? rawIp : ""),
        region,
        client: shown,
        hint,
        root: isRoot,
        errorCode,
        identity: who2.words,
        notice,
      });
    // A logging-configuration row: the state sentence is the posture, the quoted fields the
    // object, the "prior configuration not in this record" note a qualifier that never clips.
    if (logging)
      return renderLoggingDescription(
        `${head}${notice ? ` ${notice}` : ""}`,
        who2.words,
        logging,
        `${client ? `[ua: ${shown.slice(0, 30)}]` : ""}${isRoot ? " [root]" : ""}${errorCode ? ` [${errorCode.slice(0, 30)}]` : ""}`,
        hint,
      );
    // An IAM row likewise: reserved budgets, the outcome next to the posture, the qualifiers last
    // but never clipped away (awsDescription.ts).
    if (iam)
      return renderAwsDescription({
        head,
        identity: who2.words,
        posture: iam.posture,
        outcome: iam.outcome,
        object: iam.object,
        optional: [iam.reading || iam.note, iam.trust, iam.bindingsText],
        tail: `${client ? `[ua: ${shown.slice(0, 30)}]` : ""}${isRoot ? " [root]" : ""}${errorCode ? ` [${errorCode.slice(0, 30)}]` : ""}`,
        qualifiers: iam.qualifiers,
        notice,
        hint,
      });
    return renderAwsDescription({
      head,
      identity: who2.words,
      posture: issuance?.posture ?? (exposure || auth?.posture || ""),
      outcome: issuance?.outcome ?? "",
      object: issuance?.detail ?? (exposureObject || auth?.object || ""),
      optional: [],
      tail: `${client ? `[ua: ${shown}]` : ""}${isRoot ? " [root]" : ""}${errorCode ? ` [${errorCode}]` : ""}`,
      qualifiers: [],
      notice,
      hint,
    });
  };
  const description = render().slice(0, 600);
  const observedTimestamp = str(getCI(rec, "eventTime"));
  const normalizedTimestamp = normalizeTimeOrEmpty(observedTimestamp);
  const request = getCI(rec, "requestParameters");
  // An object read names BOTH a bucket and a key, and firstStr returns whichever it meets first —
  // so `cloud.resource` was the bucket alone and the object was thrown away. That is not a cosmetic
  // loss: bulk-read correlation (#908 item 8) counts DISTINCT OBJECTS, so with the key gone every
  // group had an object count of zero and the pass could never fire on real CloudTrail. Both are
  // kept, joined the way the rest of the codebase writes an object path.
  const bucket = isObject(request) ? firstStr(request, ["bucketName"]) : "";
  const objectKey = isObject(request) ? firstStr(request, ["key"]) : "";
  const resource =
    bucket && objectKey
      ? `${bucket}/${objectKey}`
      : isObject(request)
        ? firstStr(request, [
            "resource",
            "resourceName",
            "userName",
            "roleName",
            // roleArn is how AssumeRole names the role it issued. Without it the role-assumption
            // correlation in cloudBulkRead had nothing to match a bulk reader's session against.
            "roleArn",
            "bucketName",
            "key",
          ]) ||
          // The IAM decoder's UNTRUNCATED primary resource: the group or policy a call names that
          // the list above does not, or a binding's destination (the function, the instances).
          (iam?.resource ?? "")
        : (iam?.resource ?? "");
  const canonical = createCanonicalEvent({
    event: {
      category: "cloud",
      type: "api",
      action: name,
      // An STS issuance whose response is unavailable establishes only a request: its outcome is
      // unknown in the envelope too, not a success by absence of an error. A logging row can
      // conclude a failure with NO top-level errorCode at all (DeleteFlowLogs' own per-item
      // responseElements.unsuccessful, #1095) — `logging.block.failure` is checked too, so the
      // envelope's own event.outcome never says "success" while loggingChange.state says
      // "requested" (Codex code review finding #3).
      outcome: issuance
        ? issuance.result === "issued"
          ? "success"
          : issuance.result === "denied"
            ? "failed"
            : "unknown"
        : failed || logging?.block.failure
          ? "failed"
          : "success",
    },
    // The actor exists whenever the record names the caller by name OR by id: an Identity Center
    // record with no `type` has no display name but a composite immutable id.
    ...(who || identity.id
      ? {
          actor: {
            kind: "cloud_principal",
            ...(who ? { name: who } : {}),
            ...(identity.id ? { id: identity.id } : {}),
          },
        }
      : {}),
    // An STS issuance row: the OBJECT is the role (or federated user) the credentials were issued
    // for, the TARGET the credential itself — its key id is what a later row can be matched on.
    ...(issuance && issuance.result === "issued" && (issuance.role?.arn || issuance.federatedUser?.arn)
      ? {
          object: {
            kind: "cloud_principal",
            id: issuance.role?.arn || issuance.federatedUser?.arn,
            ...(issuance.role?.assumedArn || issuance.federatedUser?.arn
              ? { name: issuance.role?.assumedArn || issuance.federatedUser?.arn }
              : {}),
          },
        }
      : {}),
    ...(issuance?.issuedKey
      ? { target: { kind: "other", id: issuance.issuedKey, name: "temporary credential" } }
      : resource
        ? { target: { kind: "other", name: resource } }
        : {}),
    ...(ip ? { network: { source: { address: ip, provenance: "edge-observed" } } } : {}),
    // The credential and the session issuer, typed (#931 item 5): a later row that used the
    // credential an issuance minted is matched on `credentialId`, never on a display name.
    ...(who2.credentialIdentity || who2.issuer?.arn || who2.protocol || who2.kind !== "Unknown"
      ? {
          authentication: {
            ...(who2.session.signInSessionArn ? { sessionId: who2.session.signInSessionArn } : {}),
            ...(who2.credential.accessKeyId || who2.credential.credentialId
              ? { credentialId: who2.credential.accessKeyId || who2.credential.credentialId }
              : {}),
            ...(who2.issuer?.arn ? { issuer: who2.issuer.arn } : {}),
            ...(who2.kind !== "Unknown" ? { mechanism: who2.kind } : {}),
            ...(who2.protocol ? { protocol: who2.protocol } : {}),
          },
        }
      : {}),
    // The SSM command payload is a command line: the process-lifetime and tradecraft passes read
    // it there. No canonical host target for the instance — host identity for cloud instances is
    // #931 item 5's lineage work; the instance is in the description, the key and cloud.resource.
    ...(ssm?.commandLine ? { process: { commandLine: ssm.commandLine } } : {}),
    ...(logging ? { loggingChange: logging.block } : {}),
    cloud: {
      provider: "aws",
      ...(identity.id ? { principalId: identity.id } : {}),
      ...(who2.kind !== "Unknown"
        ? { principalType: who2.kind }
        : identity.type
          ? { principalType: identity.type }
          : {}),
      // `accountId` is the CALLER's account; `recipientAccountId` the account the record was
      // delivered to — they differ on a cross-account action.
      ...(identity.accountId ? { accountId: identity.accountId } : {}),
      ...(who2.accounts.recipient ? { recipientAccountId: who2.accounts.recipient } : {}),
      ...(region ? { region } : {}),
      ...(ssm?.target ? { resource: ssm.target } : resource ? { resource } : {}),
    },
    time: { observed: observedTimestamp, normalized: normalizedTimestamp },
    evidence: {
      rawRecords: [
        {
          source: "aws-cloudtrail",
          locator: `record:${recordIndex}`,
          ...(str(getCI(rec, "eventID")).trim() ? { recordId: str(getCI(rec, "eventID")).trim() } : {}),
        },
      ],
    },
    producer: {
      importer: "aws-cloudtrail",
      parserVersion: "1",
      mappingVersion: "cloudtrail-v1",
      ruleVersions: ["cloudtrail-action-severity-v1"],
    },
    rawFieldMap: {
      "event.action": ["eventName"],
      "event.outcome": ["errorCode", "responseElements.ConsoleLogin"],
      "time.observed": ["eventTime"],
      ...(who ? { "actor.name": ["userIdentity.userName", "userIdentity.arn", "userIdentity.type"] } : {}),
      ...(identity.id
        ? {
            "actor.id":
              who2.kind === "IdentityCenterUser"
                ? ["userIdentity.onBehalfOf.identityStoreArn", "userIdentity.onBehalfOf.userId"]
                : ["userIdentity.principalId", "userIdentity.userId"],
          }
        : {}),
      ...(ip ? { "network.source.address": ["sourceIPAddress"] } : {}),
      "cloud.provider": ["eventSource"],
      ...(region ? { "cloud.region": ["awsRegion"] } : {}),
      ...(resource ? { "cloud.resource": ["requestParameters"] } : {}),
    },
  });

  const event: MappedEvent = {
    timestamp: normalizedTimestamp,
    description,
    severity,
    mitre,
    canonical,
    // The OBJECT is part of the key for a data-plane read. Without it, three hundred GetObject
    // calls on three hundred different files collapsed into ONE aggregated event with a count of
    // 300, and every downstream question about WHICH objects were read — bulk-read correlation
    // (#908 item 8) above all — had nothing left to read. Management-plane calls keep the old key:
    // a hundred DescribeInstances by one principal genuinely are one thing.
    // Identities, not labels (#931 prerequisite): the service (a same-named API in two services is
    // two things), the account and principal id (an organisation trail holds identically named
    // roles in many accounts), the COMPUTED outcome (ConsoleLogin reports failure in
    // responseElements with no errorCode at all), the region (RunInstances in a new region is the
    // rogue-compute signal). Bounded fields first, the object key last, bounded with a digest.
    // The credential and the session issuer join the key (#931 item 5): a reused session name
    // under two access keys is two rows. The recipient account does NOT — the two records of one
    // cross-account action share a sharedEventID and are merged into one row before aggregation.
    // A replica group keys on its sharedEventID so two distinct cross-account actions that share
    // every other dimension never fold under the optional aggregation.
    aggKey: boundedAggKey(
      who2.replicaId
        ? `aws|shared:${who2.replicaId}`.toLowerCase()
        : `aws|${source}|${name}|${identity.accountId ?? ""}|${identity.id || identity.arn || who}|${failed ? "failed" : "ok"}|${errorCode}|${region}|${ip || rawIp}${ssm?.keySegment ?? ""}${iam?.keySegment ?? ""}${logging?.keySegment ?? ""}${who2.keySegment}${issuance?.keySegment ?? ""}${exposureKey}${auth?.keySegment ?? ""}|${client}${objectKey ? `|${resource}` : ""}`.toLowerCase(),
    ),
    sources: ["AWS CloudTrail"],
  };
  return {
    event,
    render,
    replicaId: who2.replicaId,
    informative: !["AWSAccount", "AWSService", "Unknown"].includes(who2.kind),
    recipientAccountId: who2.accounts.recipient,
  };
}

// The record identities and flags of every replica a merged cross-account row carries.
function withReplicaRecords(event: MappedEvent, members: ReadonlyArray<{ event: MappedEvent }>): MappedEvent {
  // One entry per distinct (identity, payload) pair, so each kept payload stays traceable (#2301).
  const pairs = new Map<string, [string, string | undefined]>();
  for (const c of members)
    (c.event.recordRefs ?? []).forEach((ref, i) => {
      const hash = c.event.recordHashes?.[i];
      pairs.set(`${ref}\n${hash ?? ""}`, [ref, hash]);
    });
  if (!pairs.size) return event;
  const refs = [...pairs.values()].map(([ref]) => ref);
  const hashes = [...pairs.values()].map(([, hash]) => hash ?? "");
  const conflict = members.some((c) => c.event.recordConflict);
  const hashed = members.some((c) => c.event.recordHashIdentified);
  return {
    ...event,
    recordRefs: refs,
    recordHashes: hashes,
    ...(conflict ? { recordConflict: true } : {}),
    ...(hashed ? { recordHashIdentified: true } : {}),
  };
}

// JSON (tolerant) or the console "Event history" CSV, its rows rebuilt as CloudTrail records (#2302).
export function parseCloudTrail(text: string, opts: AwsImportOptions = {}): AwsParseResult {
  // Pre-read by the ingest layer (#2301) or read here; either way the same reader (#2302).
  const { records, repairs } = opts.records
    ? { records: opts.records, repairs: opts.repairs }
    : readCloudTrailRecords(text);
  return { ...parseTrailRecords(records, text, opts), repairs };
}

/** The upload's CloudTrail records: JSON (tolerant) or the console CSV rebuilt as records. */
export function readCloudTrailRecords(text: string): ReturnType<typeof readCloudRecords> {
  return readCloudRecords(text, cloudTrailConsoleRow);
}

/**
 * The whole-upload summary rows, built from the raw records alone (never from the mapped rows).
 * The credential lineages (#979): built over every record of this upload, appended AFTER the
 * source-row cap under their own bound — `maxEvents` bounds source rows, a summary never evicts
 * one, and `kept` / `dropped` / `groups` count source rows alone. Then the compute lifecycles
 * (#931 item 8), keyed with this upload's identity so an identical re-import folds and two uploads
 * about one instance stay two rows. The order is part of the result: event ids are positional.
 */
function trailSummaries(
  fresh: Row[],
  uploadId: string,
  opts: AwsImportOptions,
  scope: SummaryScope = UPLOAD_SCOPE,
): SiemEvent[] {
  return [
    ...aggregateEvents(awsLineages(fresh, scope), {
      aggregate: opts.aggregate,
      minSeverity: opts.minSeverity,
      maxEvents: AWS_LINEAGE_MAX + 1,
    }).events,
    ...aggregateEvents(awsComputeLifecycles(fresh, uploadId, scope), {
      aggregate: opts.aggregate,
      minSeverity: opts.minSeverity,
      maxEvents: AWS_COMPUTE_MAX + 1,
    }).events,
  ];
}

/**
 * The summary rows a streamed import builds over its summary window (#2362): exactly
 * `parseCloudTrail("", { records }).events.slice(kept)`, without mapping, Sigma-grading and
 * aggregating every window record only to throw those rows away. Same early return — no record that
 * maps, no summaries — and the same stamp of the empty text's hash (the caller restamps it). A live
 * collection's summary step (#2482) passes its scope: the rows say "this collection" and key their
 * compute lifecycles to the collection.
 */
export function cloudTrailSummaries(records: Row[], scope: SummaryScope = UPLOAD_SCOPE): SiemEvent[] {
  if (!records.some((rec) => trailAction(rec))) return [];
  const uploadId = scope.kind === "collection" ? scope.uploadId : sourceArtifactHash("");
  return stampSourceArtifactHash(trailSummaries(records, uploadId, {}, scope), "");
}

function parseTrailRecords(records: Row[], text: string, opts: AwsImportOptions): AwsParseResult {
  const maxIocs = opts.maxIocs ?? 5000;
  const total = records.length;
  const gate = opts.recordGate;
  if (total === 0) {
    return {
      events: [],
      iocs: [],
      total: 0,
      kept: 0,
      dropped: 0,
      groups: 0,
      summaries: 0,
      format: "empty",
      coverage: [],
    };
  }

  // Coverage (#1063): every record this upload states about itself, regardless of whether it
  // mapped to a timeline row — the coverage question is about the export, not the grading.
  const uploadId = sourceArtifactHash(text);
  const coverage: CloudCoverageDraft[] = awsCloudTrailCoverage(records).map((d) => ({ ...d, uploadId }));

  const iocSink = new Map<string, SiemIoc>();
  const candidates: Array<ReplicaCandidate & { sigma: SigmaRuleRef[]; recordIndex: number }> = [];
  const onIncomplete = (n: number) => opts.debug?.observed("sigma_incomplete", n);
  let undatedTimes = 0;
  for (const [recordIndex, rec] of records.entries()) {
    if (isDuplicateRecord(gate, recordIndex)) continue; // already in the case (#2301)
    const m = mapRecord(rec, iocSink, (opts.recordIndexBase ?? 0) + recordIndex);
    // Sigma reads the RAW record (#2202): the rules are written against CloudTrail's own fields.
    if (m) {
      const [event] = gateRows(gate, recordIndex, [m.event]);
      if (recordLeftUndated(str(getCI(rec, "eventTime")), [event])) undatedTimes++; // #3806
      candidates.push({
        ...m,
        event,
        sigma: sigmaMatchesFor(opts.sigma, "aws-cloudtrail", rec, onIncomplete),
        recordIndex,
      });
    }
    // No eventName or eventSource: the record is never mapped (#1736).
    else opts.debug?.skipped("missing_required_field");
  }
  // Account weaknesses (#2560) read each row beside its OWN record, before the replica merge.
  const weaknesses = awsWeaknessDraft(
    candidates.map((c) => ({ event: c.event, record: records[c.recordIndex] })),
  );
  // The two records of one cross-account action are one row (awsReplicas.ts), before and
  // independent of the optional aggregation. The Sigma matches of EVERY replica of a row are
  // applied after the merge, so a match on the replica the merge did not keep is not lost and the
  // merge's re-rendered description cannot overwrite the rule title.
  const merged = mergeReplicaGroups(candidates).map((g) => ({
    // A merged cross-account pair stands for every replica record it carries (#2301).
    event: g.members.length > 1 ? withReplicaRecords(g.event, g.members) : g.event,
    sigma: unionSigmaMatches(g.members.map((c) => c.sigma)),
    recordIndex: g.members[0].recordIndex,
  }));
  // Sigma, the ATT&CK veto and the in-context precursor raise (#2542, cloudTrailRowGrade.ts).
  const mapped = gradeCloudTrailRows(merged, records, opts.sigma);
  addAwsIdentityIocs(
    iocSink,
    mapped,
    merged.map((g) => records[g.recordIndex]),
  ); // principals, keys, created names (#2543)
  const sigmaRows = merged.filter((g) => g.sigma.length > 0).length;
  if (sigmaRows) opts.debug?.observed("sigma_match", sigmaRows);
  if (candidates.length > mapped.length)
    opts.debug?.omitted("merged_replica", candidates.length - mapped.length);
  if (opts.rowsOnly) {
    const iocs = [...iocSink.values()].slice(0, maxIocs);
    const base = {
      events: [],
      iocs,
      total,
      kept: 0,
      dropped: 0,
      groups: 0,
      summaries: 0,
      coverage,
      weaknesses,
    };
    const rowRecords = merged.map((g) => g.recordIndex);
    return { ...base, format: "cloudtrail", sigmaRowsMatched: sigmaRows, mapped, rowRecords, undatedTimes };
  }
  if (mapped.length === 0) {
    return {
      events: [],
      iocs: [],
      total,
      kept: 0,
      dropped: total,
      groups: 0,
      summaries: 0,
      format: "empty",
      coverage,
      weaknesses,
    };
  }

  const { events, groups } = aggregateEvents(mapped, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
    provenance: opts.provenance,
  });
  const fresh = gateRecords(gate, records); // summaries read new records only (#2301)
  const summaries = trailSummaries(fresh, uploadId, opts);
  const finalEvents = stampSourceArtifactHash([...events, ...summaries], text);

  // A merged cross-account action is ONE event that represents every replica record it carries
  // (its raw-record pointers): those records are on the row, not dropped.
  const represented = events.reduce(
    (n, e) => n + (e.count ?? 1) * Math.max(1, e.canonical?.evidence.rawRecords.length ?? 1),
    0,
  );
  return {
    events: finalEvents,
    iocs: [...iocSink.values()].slice(0, maxIocs),
    total,
    kept: events.length,
    dropped: Math.max(0, total - represented),
    groups,
    summaries: summaries.length,
    format: "cloudtrail",
    coverage,
    weaknesses,
    sigmaRowsMatched: sigmaRows,
    undatedTimes,
  };
}
