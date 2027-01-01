// The structured record of one Kubernetes audit row (#4418): who called, what they did and how it ended,
// so synthesis can tell one account's action from another's. Before it, these were only in the row text.
//
// Category `other`, never `cloud`: a `cloud` row makes a Kubernetes-only case read as cloud-only. No
// `network.source.address` either: the first of `sourceIPs` can be written by the caller (#4029), so the
// addresses stay in `labelAddresses` only.

import {
  createCanonicalEvent,
  type CanonicalEventEnvelope,
  type CreateCanonicalEventInput,
} from "./canonicalEvent.js";
import { oneLine, type SiemEvent } from "./siemImport.js";

export interface K8sRowFacts {
  verb: string;
  /** `resource` or `resource/subresource`. */
  resource: string;
  namespace: string;
  name: string;
  username: string;
  /** The account of a `kubectl --as` call, else "". */
  impersonated: string;
  /** The response status code, 0 when the log holds none. */
  code: number;
  /** `requestReceivedTimestamp`, else `stageTimestamp`, as written. */
  observed: string;
  normalized: string;
  auditId: string;
  /** The record's place in the file. */
  index: number;
}

const SERVICE_ACCOUNT_PREFIX = "system:serviceaccount:";

function entity(username: string): CanonicalEventEnvelope["actor"] {
  const name = oneLine(username);
  return { kind: name.startsWith(SERVICE_ACCOUNT_PREFIX) ? "cloud_principal" : "account", name };
}

function outcomeOf(code: number): "success" | "failure" | undefined {
  if (code >= 400) return "failure";
  return code >= 100 ? "success" : undefined;
}

/**
 * The record as a draft: every stated field, without the schema check and the per-field provenance.
 * An audit log has a record per API call and most of them collapse, so only a row that is kept pays
 * for those two (`completeK8sRow`). Grouping reads nothing but the locator.
 */
export function k8sRowDraft(facts: K8sRowFacts): CanonicalEventEnvelope {
  const outcome = outcomeOf(facts.code);
  const target = [facts.namespace, facts.name].some(Boolean) ? `${facts.namespace}/${facts.name}` : "";
  const draft: CreateCanonicalEventInput = {
    event: {
      category: "other",
      type: "api-call",
      action: `${facts.verb} ${facts.resource}`,
      ...(outcome ? { outcome } : {}),
    },
    ...(facts.username ? { actor: entity(facts.username) } : {}),
    ...(facts.impersonated ? { subject: entity(facts.impersonated) } : {}),
    ...(target ? { target: { kind: "other" as const, name: target } } : {}),
    time: { observed: facts.observed, normalized: facts.normalized },
    evidence: {
      rawRecords: [
        {
          source: "k8s-audit",
          locator: `record:${facts.index}`,
          ...(facts.auditId ? { recordId: facts.auditId } : {}),
        },
      ],
    },
    producer: { importer: "k8s-audit", parserVersion: "1", mappingVersion: "k8s-audit-v1" },
  };
  return draft as CanonicalEventEnvelope;
}

/** A kept row with its draft made into the full, checked record. */
export function completeK8sRow(row: SiemEvent): SiemEvent {
  return row.canonical ? { ...row, canonical: createCanonicalEvent(row.canonical) } : row;
}
