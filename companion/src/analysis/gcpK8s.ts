// GKE's Kubernetes API calls in Google Cloud audit logs (`serviceName: k8s.io`), graded by the same rules as
// the API server's own audit log (k8sGrade.ts, #4304). GKE writes the call as a method with a reversed API
// group (`io.k8s.core.v1.pods.exec.create`), the object as a path (`core/v1/namespaces/<ns>/pods/<name>/exec`)
// and the result as a gRPC code. The ACTION is read from the method only; the path gives the namespace and the
// name, and only when it is about the same resource. Pure.

import type { Severity } from "./stateTypes.js";
import type { GcpActionReading } from "./gcpIamRecord.js";
import { gcpCaller, seg, show } from "./gcpIdentity.js";
import { matchGcpRule } from "./gcpSeverityRules.js";
import {
  ANON_USERS,
  classify,
  grantsClusterAdmin,
  isRefused,
  type K8sCall,
  type K8sGrade,
} from "./k8sGrade.js";
import {
  hostAccessFacts,
  hostAccessWords,
  isRoutineWorkloadWrite,
  SYSTEM_NAMESPACE,
} from "./k8sHostAccess.js";
import type { SigmaVeto } from "./sigmaImportGrade.js";
import { getCI, getPath, isObject, str } from "./siemImport.js";

type Row = Record<string, unknown>;

export interface GkeCall {
  severity: Severity;
  mitre: string[];
  /** Tells this row from another cluster's, namespace's or target's, for the aggregation key. */
  keySegment: string;
  /** The result of a call no rule grades; a graded call carries its result in `reading`. */
  statusBracket: string;
  /** What a graded or refused call does, for the row's words. */
  reading?: GcpActionReading;
}

/** google.rpc.Code → the HTTP code the shared rules read. Only 7 and 16 are refusals. */
const HTTP_OF_GRPC = new Map([
  [0, 0],
  [5, 404],
  [6, 409],
  [7, 403],
  [10, 409],
  [16, 401],
]);
const OTHER_FAILURE = 500;

const API_VERSION = /^v\d+(?:(?:alpha|beta)\d+)?$/;
const SUBJECTS_SHOWN = 3;
const NAME_SHOWN = 80;
const MESSAGE_SHOWN = 60;

interface Target {
  verb: string;
  /** The API group; a custom resource keeps its reversed name, which matches no built-in group. */
  group: string;
  resource: string;
  subresource: string;
  namespace: string;
  name: string;
}

/** The action of a method; a request to a plain URL (`io.k8s.post`) has only the verb. */
function actionOf(method: string): Pick<Target, "verb" | "group" | "resource" | "subresource"> {
  const parts = method.split(".");
  const verb = parts.at(-1) ?? "";
  const version = parts.reduce((last, part, i) => (API_VERSION.test(part) ? i : last), -1);
  if (version < 0) return { verb, group: "", resource: "", subresource: "" };
  const [resource = "", ...rest] = parts.slice(version + 1, -1);
  const named = parts.slice(0, version).join(".");
  const group = named.replace(/^io\.k8s\./, "").replace(/^core$/, "");
  return { verb, group, resource, subresource: rest.join("/") };
}

function targetOf(pp: Row, method: string): Target {
  const action = actionOf(method);
  const body = [getCI(pp, "request"), getCI(pp, "response")];
  const fromBody = (key: string): string =>
    body.map((b) => str(getPath(isObject(b) ? b : {}, `metadata.${key}`)).trim()).find(Boolean) ?? "";
  const path = str(getCI(pp, "resourceName")).split("/");
  const version = path.findIndex((p) => API_VERSION.test(p));
  const rest = version < 0 ? [] : path.slice(version + 1);
  const inNamespace = rest[0] === "namespaces" && action.resource !== "namespaces";
  const [resource, name = ""] = inNamespace ? rest.slice(2) : rest;
  if (!action.resource || resource !== action.resource) return { ...action, namespace: "", name: "" };
  return { ...action, namespace: inNamespace ? (rest[1] ?? "") : "", name: name || fromBody("name") };
}

// ───────────────────────────── routine calls ─────────────────────────────

const GKE_ROBOT = /^service-\d+@container-engine-robot\.iam\.gserviceaccount\.com$/;
/** The accounts that create the pods of a workload someone else defined. */
const POD_CREATOR =
  /^system:(?:cluster-autoscaler|serviceaccount:kube-system:(?:daemon-set|replicaset|statefulset|job|replication)-controller)$/;

/** A part of the cluster itself. A workload's own service account is not one. */
function isControlPlane(user: string): boolean {
  if (GKE_ROBOT.test(user)) return true;
  if (!user.startsWith("system:") || ANON_USERS.has(user)) return false;
  const account = /^system:serviceaccount:([^:]+):/.exec(user);
  return !account || SYSTEM_NAMESPACE.test(account[1]);
}

/**
 * A call the rules grade that this exact account makes all the time on this kind of object. Each rule names
 * the account, the action and the object: no account is exempt from the rules as a whole.
 */
function isRoutine(user: string, t: Target, path: string): boolean {
  if (t.subresource) return false;
  if (t.resource === "pods" && t.verb === "create")
    return POD_CREATOR.test(user) && SYSTEM_NAMESPACE.test(t.namespace);
  if (isRoutineWorkloadWrite(t, user, t.namespace)) return true;
  // The API server sets up its own `system:` roles at each start.
  if (/^(?:cluster)?role(?:binding)?s$/.test(t.resource))
    return (
      user === "system:apiserver" && /^(?:create|update|patch)$/.test(t.verb) && t.name.startsWith("system:")
    );
  if (t.resource === "secrets")
    return /^system:(?:apiserver|kube-controller-manager)$/.test(user) && /^(?:get|list|watch)$/.test(t.verb);
  // The health and version pages every cluster shows to anonymous callers.
  return !t.resource && ANON_USERS.has(user) && /^\/?(?:healthz|livez|readyz|version)(?:\/|$)/.test(path);
}

// ───────────────────────────── the row's words ─────────────────────────────

const RBAC = /^(?:cluster)?role(?:binding)?s$/;
const SECRET_WORDS: Readonly<Record<string, string>> = {
  get: "secret read",
  list: "secrets listed with their values",
  watch: "secrets watched with their values",
  delete: "secret deleted",
};

function actionWords(t: Target, user: string, hostAccess: boolean): string {
  if (t.subresource === "exec" || t.subresource === "attach")
    return t.subresource === "exec" ? "command run in a container" : "attached to a running container";
  if (t.resource === "secrets") return SECRET_WORDS[t.verb] ?? "secret changed";
  if (hostAccess) return hostAccessWords(t);
  if (RBAC.test(t.resource)) return t.resource.endsWith("bindings") ? "role binding changed" : "role changed";
  return ANON_USERS.has(user) ? "anonymous API request" : "";
}

interface BindingFacts {
  /** The role and who receives it; past SUBJECTS_SHOWN the rest are counted. */
  words: string;
  /** Every recipient, so two grants that differ only in one the text counts stay two rows. */
  key: string;
}

/** The role a binding gives and who receives it, as the request states them; null for any other object. */
function bindingFacts(t: Target, request: unknown): BindingFacts | null {
  if (!t.resource.endsWith("rolebindings")) return null;
  if (!isObject(request))
    return { words: "request body not recorded, so the role and who receives it are unknown", key: "" };
  const ref = getCI(request, "roleRef");
  const role = isObject(ref) ? `${str(getCI(ref, "kind"))} ${str(getCI(ref, "name"))}` : "";
  const listed = getCI(request, "subjects");
  const subjects = (Array.isArray(listed) ? listed : []).filter(isObject).map((s) => {
    const ns = str(getCI(s, "namespace"));
    return `${str(getCI(s, "kind"))} ${ns ? `${ns}/` : ""}${str(getCI(s, "name"))}`;
  });
  const named = subjects.slice(0, SUBJECTS_SHOWN).map((s) => show(s, NAME_SHOWN));
  const more = subjects.length > SUBJECTS_SHOWN ? ` +${subjects.length - SUBJECTS_SHOWN} more` : "";
  const words = [
    role ? `role ${show(role, NAME_SHOWN)}` : "",
    named.length ? `to ${named.join(", ")}${more}` : "",
  ];
  return { words: words.filter(Boolean).join(" "), key: [role, ...[...subjects].sort()].map(seg).join("") };
}

const resultWords = (code: number, refused: boolean, message: string): string =>
  code === 0 ? "" : `${refused ? "DENIED" : "FAILED"}${message ? `: ${show(message, MESSAGE_SHOWN)}` : ""}`;

// ───────────────────────────── one call ─────────────────────────────

/** Null for a record of any other Google Cloud service. */
export function readGkeCall(rec: Row, pp: Row, method: string, service: string): GkeCall | null {
  if (service !== "k8s.io") return null;
  const user = gcpCaller(pp).id;
  const grpc = Number(getPath(pp, "status.code")) || 0;
  const code = HTTP_OF_GRPC.get(grpc) ?? OTHER_FAILURE;
  const refused = isRefused(code);
  const request = getCI(pp, "request");
  const t = targetOf(pp, method);
  const response = refused ? undefined : getCI(pp, "response");
  const hostAccess = hostAccessFacts({ ...t, request, response });
  const call: K8sCall = {
    verb: t.verb,
    resource: t.resource,
    subresource: t.subresource,
    username: user,
    hostAccess,
    clusterAdminGrant: grantsClusterAdmin(t.verb, t.resource, request),
  };
  const result = resultWords(grpc, refused, str(getPath(pp, "status.message")));
  const label = (k: string): string => str(getPath(rec, `resource.labels.${k}`)).trim();
  const cluster = label("cluster_name");
  const place = [label("project_id"), label("location"), cluster, t.namespace].map(seg).join("");
  const target = seg([t.resource, t.name, t.subresource].join("/"));

  const routine = !refused && isRoutine(user, t, str(getCI(pp, "resourceName")));
  // The cluster's own write of a workload with host access stays Info, but says which object and why (#4315).
  const named = routine && hostAccess.length > 0 && isRoutineWorkloadWrite(t, user, t.namespace);
  const grade: K8sGrade = named ? { severity: "Info", mitre: [] } : classify(call, code);
  if (!named && (routine || (!refused && grade.severity === "Info"))) {
    const quiet = routine || isControlPlane(user);
    const table = matchGcpRule(method);
    return {
      severity: quiet ? "Info" : (table?.severity ?? "Low"),
      mitre: quiet ? [] : (table?.mitre ?? []),
      // One row per object would fill an import with lease and status updates, so a routine row has no target.
      keySegment: `|gke|${place}${quiet ? "" : target}`,
      statusBracket: result ? ` [${result}]` : "",
    };
  }

  const words = actionWords(t, user, hostAccess.length > 0);
  const binding = bindingFacts(t, request);
  const object = [
    binding?.words || hostAccess.join(", "),
    cluster ? `cluster ${show(cluster, NAME_SHOWN)}` : "",
    t.namespace ? `namespace ${show(t.namespace, NAME_SHOWN)}` : "",
    t.name ? `${show(t.resource, NAME_SHOWN)} ${show(t.name, NAME_SHOWN)}` : "",
  ];
  const keySegment = `|gke|${place}${target}${seg(binding?.key ?? [...hostAccess].sort().join(","))}`;
  return {
    ...grade,
    keySegment,
    statusBracket: "",
    reading: {
      kind: "kubernetes",
      severity: grade.severity,
      mitre: grade.mitre,
      posture: words && code !== 0 ? `attempted: ${words}` : words,
      object: object.filter(Boolean).join(", "),
      qualifiers: [result],
      keySegment: "",
      replacesTableGrade: true,
    },
  };
}

/** The record is a GKE call the API server refused. */
export function isRefusedGkeCall(rec: Row): boolean {
  const pp = getCI(rec, "protoPayload");
  if (!isObject(pp) || str(getCI(pp, "serviceName")) !== "k8s.io") return false;
  return isRefused(HTTP_OF_GRPC.get(Number(getPath(pp, "status.code")) || 0) ?? OTHER_FAILURE);
}

/** A rule about the action must not raise an attempt to the grade of the action. */
export const REFUSED_GKE_VETO: SigmaVeto = {
  mayGrade: () => false,
  note: "the Kubernetes API server refused this call, so it is an attempt",
};
