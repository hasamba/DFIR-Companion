// One GCP audit row from one reading (#931 item 12): the existing head (`GCP <method> (<svc>) by
// <principal> from <ip> on <resource>`), then the action's posture and object when the record
// is a binding delta, a credential fact or a key step, then the identity facts every row
// carries, each slot bounded — and the canonical envelope with the `gcp` block. The table grade
// and the denied bump stay the importer's; a reading only raises or, for a removal, states Low.

import type { Severity } from "./stateTypes.js";
import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import type { GcpBlock } from "./canonicalGcp.js";
import {
  delegationWords,
  identityWords,
  readDelegation,
  readPrincipal,
  readProjects,
} from "./gcpIdentity.js";
import { decodeGcpAction, type GcpActionReading } from "./gcpIamRecord.js";
import type { GkeCall } from "./gcpK8s.js";
import { getCI, normalizeTime, str, type MappedEvent } from "./siemImport.js";

type Row = Record<string, unknown>;

const RANK: Record<Severity, number> = { Critical: 4, High: 3, Medium: 2, Low: 1, Info: 0 };
const BASIS =
  "this record only; capabilities are the role's documented permissions, nominal; no effective permission is evaluated";
const HEAD_MAX = 300;
const POSTURE_MAX = 220;
const OBJECT_MAX = 330;
/** Beside a delegation chain: the room that names the object's role or key, and the least it is cut to. */
const OBJECT_NAMED = 80;
const OBJECT_MIN = 40;
const IDENTITY_MAX = 320;
const QUALIFIERS_MAX = 200;
const TOTAL_MAX = 600;

export interface GcpRowInput {
  rec: Row;
  pp: Row;
  method: string;
  service: string;
  // GCP's own Cloud Audit Log field (protoPayload.requestMetadata.callerIp), recorded by GCP's
  // own infrastructure at call time — edge-observed, not client-asserted (#1184 audit).
  ip: string;
  resource: string;
  statusCode: number;
  head: string;
  /** mapGcp's own " [DENIED: …]" for a non-zero status code — kept SEPARATE from `head` so it can
   * be omitted for a logging reading (below) rather than baked into `head` before either is
   * bounded (#1081, Codex code review — appending, then truncating an already-appended bracket,
   * could split it mid-string on a long head, stranding a mangled fragment). "" when the call
   * succeeded. */
  statusBracket: string;
  severity: Severity;
  mitre: string[];
  baseKey: string;
  locator: string;
  /** A Kubernetes API call of a GKE cluster (#4304), already read and graded. */
  gke?: GkeCall | null;
}

const clip = (s: string, max: number): string => (s.length <= max ? s : `${s.slice(0, max - 1)}…`);

/** Every row of one GCP record: one per action reading, or the one generic row with the identity facts appended. */
export function gcpRows(input: GcpRowInput): MappedEvent[] {
  const { rec, pp, method, service } = input;
  const principal = readPrincipal(pp);
  const delegation = readDelegation(pp);
  const projects = readProjects(rec, pp);
  const identity = identityWords(principal, delegation, projects);
  const readings = input.gke ? [input.gke.reading ?? []].flat() : decodeGcpAction(pp, rec, method, service);
  const base: GcpBlock = { principal, delegation, projects, basis: BASIS };
  if (readings.length === 0) return [row(input, null, identity, base)];
  return readings.map((r) => row(input, r, identity, base));
}

/**
 * The object, the delegation chain and the identity facts share the room the reserved parts leave. A row
 * without a chain keeps the text it always had (a Sigma re-grade pairs stored rows by it). With a chain,
 * the chain names who acted (#4258): it is reserved before the identity facts, drops the pools' fixed
 * paths when the object would lose its first words, and the object it shortens keeps a digest.
 */
function shareRoom(
  room: number,
  object: string,
  delegation: GcpBlock["delegation"],
  facts: string,
): { objectWords: string; chain: string; identity: string } {
  const spaceOf = (s: string): number => (s ? s.length + 3 : 0);
  const limit = (max: number, left: number): number => Math.max(0, Math.min(max, left - 3));
  if (!delegation.length) {
    const objectWords = clip(object, limit(OBJECT_MAX, room));
    const identity = clip(facts, limit(IDENTITY_MAX, room - spaceOf(objectWords)));
    return { objectWords, chain: "", identity };
  }
  const whole = delegationWords(delegation);
  const tight = room - spaceOf(whole) < Math.min(spaceOf(object), OBJECT_NAMED + 3);
  const chain = tight ? delegationWords(delegation, true) : whole;
  const left = room - spaceOf(chain);
  const objectWords = boundedTextTo(object, Math.max(OBJECT_MIN, limit(OBJECT_MAX, left)));
  const identityMax = limit(IDENTITY_MAX, left - spaceOf(objectWords));
  return { objectWords, chain, identity: identityMax ? clip(facts, identityMax) : "" };
}

function row(
  input: GcpRowInput,
  reading: GcpActionReading | null,
  identityFacts: string[],
  base: GcpBlock,
): MappedEvent {
  const { rec, pp, method, statusCode, locator } = input;
  // A binding delta says more than the table and its grade replaces the blanket SetIamPolicy
  // grade; any other reading only raises the table grade.
  const severity: Severity = reading
    ? reading.replacesTableGrade
      ? reading.severity
      : RANK[reading.severity] > RANK[input.severity]
        ? reading.severity
        : input.severity
    : input.severity;
  // A reading that replaces the table grade replaces the table's techniques too; any other
  // reading adds its own beside them.
  const mitre = [
    ...new Set([...(reading?.mitre ?? []), ...(reading?.replacesTableGrade ? [] : input.mitre)]),
  ];
  // The head, the posture and the qualifiers (a condition, a denial, a differing copy) are
  // reserved; the object and the identity facts share what is left, the object first.
  // The head keeps a digest of what its clip removed (#940): two object reads never fold by text.
  // A LOGGING reading's own posture already states denied/not-found/failed precisely (#1081), so
  // mapGcp's own status bracket is never appended for one — every OTHER GCP row type gets it
  // appended here, then the COMBINED string is bounded ONCE, never bounded once in mapGcp and
  // again here (which could split the bracket mid-string on a long head).
  const head = boundedTextTo(
    reading?.kind === "logging" ? input.head : `${input.head}${input.statusBracket}`,
    HEAD_MAX,
  );
  const posture = reading ? clip(reading.posture, POSTURE_MAX) : "";
  const qualifiers = clip((reading?.qualifiers ?? []).filter(Boolean).join("; "), QUALIFIERS_MAX);
  const reserved =
    head.length + (posture ? posture.length + 3 : 0) + (qualifiers ? qualifiers.length + 3 : 0);
  const { objectWords, chain, identity } = shareRoom(
    TOTAL_MAX - reserved,
    reading?.object ?? "",
    base.delegation,
    identityFacts.join("; "),
  );
  const parts = [
    head,
    posture,
    objectWords.length > 8 ? objectWords : "",
    chain,
    identity.length > 8 ? identity : "",
  ].filter(Boolean);
  const description = boundedTextTo(`${parts.join(" — ")}${qualifiers ? ` [${qualifiers}]` : ""}`, TOTAL_MAX);
  const block: GcpBlock = {
    ...base,
    ...(reading?.binding ? { binding: reading.binding } : {}),
    ...(reading?.credential ? { credential: reading.credential } : {}),
    ...(reading?.key ? { key: reading.key } : {}),
    ...(reading?.attachment ? { attachment: reading.attachment } : {}),
  };
  const observed = str(getCI(rec, "timestamp")) || str(getCI(rec, "receiveTimestamp"));
  const type = reading
    ? reading.kind === "binding"
      ? "iam-binding"
      : reading.kind === "credential"
        ? "credential"
        : reading.kind === "logging"
          ? "logging-change"
          : reading.kind === "attachment"
            ? "workload-attachment"
            : reading.kind === "kubernetes"
              ? "api-call"
              : "service-account-key"
    : "api-call";
  const actorEmail = base.principal.email ?? "";
  const actorKind =
    base.principal.kind === "service-account" || base.principal.kind === "service-agent"
      ? "cloud_principal"
      : "account";
  const firstDelegation = delegationSubject(base);
  const sa = reading?.serviceAccount;
  const object =
    sa && (sa.email || sa.uniqueId)
      ? {
          kind: "cloud_principal" as const,
          ...(sa.uniqueId ? { id: sa.uniqueId } : {}),
          ...(sa.email ? { name: sa.email } : {}),
        }
      : undefined;
  const resource = str(getCI(pp, "resourceName")).trim();
  return {
    timestamp: normalizeTime(observed),
    description,
    severity,
    mitre,
    aggKey: boundedAggKey(`${input.baseKey}${reading?.keySegment ?? ""}`.toLowerCase()),
    sources: ["GCP Audit"],
    canonical: createCanonicalEvent({
      event: { category: "cloud", type, action: method, outcome: statusCode !== 0 ? "failure" : "success" },
      ...(actorEmail
        ? { actor: { kind: actorKind, name: actorEmail } }
        : base.principal.subject
          ? { actor: { kind: "cloud_principal", id: base.principal.subject.value } }
          : {}),
      ...(firstDelegation ? { subject: { kind: "account", name: firstDelegation } } : {}),
      ...(object ? { object } : {}),
      ...(input.ip ? { network: { source: { address: input.ip, provenance: "edge-observed" } } } : {}),
      cloud: {
        provider: "gcp",
        ...(base.projects.log?.namespace === "projects" ? { tenant: base.projects.log.value } : {}),
        ...(actorEmail ? { principalId: actorEmail } : {}),
        ...(base.principal.kind !== "none" ? { principalType: base.principal.kind } : {}),
        ...(resource ? { resource } : {}),
      },
      time: { observed, normalized: normalizeTime(observed) },
      evidence: {
        rawRecords: [
          {
            source: "gcp-audit",
            locator,
            ...(str(getCI(rec, "insertId")).trim() ? { recordId: str(getCI(rec, "insertId")).trim() } : {}),
          },
        ],
      },
      producer: {
        importer: "gcp-audit",
        parserVersion: "1",
        mappingVersion: "gcp-identity-v1",
        ruleVersions: ["gcp-identity-v1"],
      },
      rawFieldMap: {
        "event.action": ["protoPayload.methodName"],
        "event.outcome": ["protoPayload.status.code"],
        "time.observed": ["timestamp"],
        ...(actorEmail
          ? { "actor.name": ["protoPayload.authenticationInfo.principalEmail"] }
          : base.principal.subject
            ? { "actor.id": ["protoPayload.authenticationInfo.principalSubject"] }
            : {}),
        ...(firstDelegation
          ? {
              "subject.name": [
                "protoPayload.authenticationInfo.serviceAccountDelegationInfo[].firstPartyPrincipal.principalEmail",
              ],
            }
          : {}),
        ...(object?.id ? { "object.id": ["protoPayload.resourceName", "resource.labels.unique_id"] } : {}),
        ...(object?.name
          ? {
              "object.name": [
                "protoPayload.request.name",
                "resource.labels.email_id",
                "protoPayload.resourceName",
              ],
            }
          : {}),
        ...(input.ip ? { "network.source.address": ["protoPayload.requestMetadata.callerIp"] } : {}),
        "cloud.provider": ["protoPayload.serviceName"],
        ...(base.projects.log?.namespace === "projects"
          ? { "cloud.tenant": ["logName", "resource.labels.project_id"] }
          : {}),
        ...(actorEmail ? { "cloud.principalId": ["protoPayload.authenticationInfo.principalEmail"] } : {}),
        ...(resource ? { "cloud.resource": ["protoPayload.resourceName"] } : {}),
      },
      derivationMap: {
        ...(base.principal.kind !== "none"
          ? {
              "cloud.principalType":
                "gcp-identity-v1: typed only by a documented service-account address shape; anything else is user-or-unknown",
            }
          : {}),
      },
      gcp: block,
      ...(reading?.loggingChange ? { loggingChange: reading.loggingChange } : {}),
    }),
  };
}

/** The first recorded delegation authority when it is a first-party principal — the record's own first entry, not a selected impersonator. */
function delegationSubject(base: GcpBlock): string {
  const first = base.delegation[0];
  return first && first.kind === "first-party" && first.value ? first.value : "";
}
