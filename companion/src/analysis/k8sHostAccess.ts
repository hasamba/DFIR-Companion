// Whether a Kubernetes API call puts pods with host access on the cluster: a pod created that way, or a
// workload (DaemonSet, Deployment, CronJob…) whose pod template says so (#4308). Shared by every importer
// that reads such calls. Pure.

import { getCI, getPath, isObject, str } from "./siemImport.js";

type Row = Record<string, unknown>;

const STRONG_CAPABILITY = /^(sys_admin|all|net_admin|sys_ptrace)$/i;

function truthy(v: unknown): boolean {
  return v === true || /^(true|1|yes)$/i.test(str(v).trim());
}

/** What makes a pod spec able to reach the host: privileged, a host namespace, a hostPath, a strong capability. */
function podSpecFacts(spec: unknown): string[] {
  if (!isObject(spec)) return [];
  const facts = ["hostPID", "hostNetwork", "hostIPC"].filter((k) => truthy(getCI(spec, k)));
  for (const g of ["containers", "initContainers", "ephemeralContainers"]) {
    const list = getCI(spec, g);
    for (const c of Array.isArray(list) ? list : []) {
      const sc = isObject(c) ? getCI(c, "securityContext") : undefined;
      if (!isObject(sc)) continue;
      if (truthy(getCI(sc, "privileged"))) facts.push("privileged container");
      if (truthy(getCI(sc, "allowPrivilegeEscalation"))) facts.push("privilege escalation allowed");
      const caps = getPath(sc, "capabilities.add");
      for (const cap of Array.isArray(caps) ? caps : [])
        if (STRONG_CAPABILITY.test(str(cap))) facts.push(`capability ${str(cap).toUpperCase()}`);
    }
  }
  const volumes = getCI(spec, "volumes");
  if (Array.isArray(volumes) && volumes.some((v) => isObject(v) && getCI(v, "hostPath") != null))
    facts.push("hostPath volume");
  return [...new Set(facts)];
}

// ───────────────────────────── workloads ─────────────────────────────

interface Workload {
  kind: string;
  group: string;
  /** Where the object keeps the template of the pods it creates. */
  template: string;
}
const TEMPLATE = "spec.template";
const WORKLOADS: ReadonlyMap<string, Workload> = new Map([
  ["daemonsets", { kind: "DaemonSet", group: "apps", template: TEMPLATE }],
  ["deployments", { kind: "Deployment", group: "apps", template: TEMPLATE }],
  ["statefulsets", { kind: "StatefulSet", group: "apps", template: TEMPLATE }],
  ["replicasets", { kind: "ReplicaSet", group: "apps", template: TEMPLATE }],
  ["replicationcontrollers", { kind: "ReplicationController", group: "", template: TEMPLATE }],
  ["jobs", { kind: "Job", group: "batch", template: TEMPLATE }],
  ["cronjobs", { kind: "CronJob", group: "batch", template: `spec.jobTemplate.${TEMPLATE}` }],
]);
/** Where DaemonSets, Deployments and ReplicaSets lived before `apps`. */
const OLD_GROUP = "extensions";

export interface K8sWrite {
  verb: string;
  resource: string;
  subresource: string;
  /** The API group as the record states it: "" is the core group, undefined is not recorded. */
  group?: string;
  request: unknown;
  /** The object the call resulted in, when the log holds it. */
  response?: unknown;
}

/** The workload a call names; a custom resource can reuse a plural such as `jobs`, so its group must match. */
function workloadOf(call: Pick<K8sWrite, "resource" | "group">): Workload | undefined {
  const w = WORKLOADS.get(call.resource.toLowerCase());
  const known = call.group === undefined || call.group === w?.group || call.group === OLD_GROUP;
  return known ? w : undefined;
}

/** The kind of object a call writes, as an analyst names it: `DaemonSet`, `pod`. */
export const hostAccessKind = (call: Pick<K8sWrite, "resource" | "group">): string =>
  workloadOf(call)?.kind ?? "pod";

/** One write of a JSON Patch as the partial object it makes: `/a/0/b` = v is `{a: [{b: v}]}`. */
function patchFragment(op: unknown): unknown {
  if (!isObject(op) || !/^(?:add|replace)$/.test(str(getCI(op, "op")))) return undefined;
  return str(getCI(op, "path"))
    .split("/")
    .slice(1)
    .reduceRight<unknown>((v, key) => (/^(?:\d+|-)$/.test(key) ? [v] : { [key]: v }), getCI(op, "value"));
}

/** What the request states: the object, a partial object, or each write of a JSON Patch list. */
const statedParts = (request: unknown): Row[] =>
  (Array.isArray(request) ? request.map(patchFragment) : [request]).filter(isObject);

function touchesTemplate(request: unknown, template: string): boolean {
  if (!Array.isArray(request)) return isObject(request) && getPath(request, template) !== undefined;
  const at = `/${template.replaceAll(".", "/")}`;
  return request.some((op) => {
    const path = isObject(op) && str(getCI(op, "op")) !== "test" ? getCI(op, "path") : undefined;
    // An empty path is the whole object, so it is above the template like `/spec` is.
    return typeof path === "string" && (`${path}/`.startsWith(`${at}/`) || at.startsWith(`${path}/`));
  });
}

/**
 * What gives the pods of this call access to the host; [] when nothing does or the log does not say. A
 * workload is read from the object the call resulted in, since a patch states only what it changes.
 */
export function hostAccessFacts(call: K8sWrite): string[] {
  const verb = call.verb.toLowerCase();
  if (call.resource.toLowerCase() === "pods")
    return /^(?:create|update)$/.test(verb) && isObject(call.request)
      ? podSpecFacts(getCI(call.request, "spec"))
      : [];
  const workload = workloadOf(call);
  if (!workload || call.subresource || !/^(?:create|update|patch)$/.test(verb)) return [];
  if (verb === "patch" && !touchesTemplate(call.request, workload.template)) return [];
  const result = isObject(call.response) ? getPath(call.response, workload.template) : undefined;
  if (isObject(result)) return podSpecFacts(getCI(result, "spec"));
  const spec = `${workload.template}.spec`;
  return [...new Set(statedParts(call.request).flatMap((part) => podSpecFacts(getPath(part, spec))))];
}

// ───────────────────────────── the cluster's own changes ─────────────────────────────

export const SYSTEM_NAMESPACE = /^(?:kube-system|gmp-system|gke-gmp-system|gke-managed-[a-z0-9-]+)$/;
/** The accounts that install and update a cluster's own add-ons. */
const ADDON_INSTALLER = /^(?:system|eks):addon-manager$/;
const DEPLOYMENT_CONTROLLER = "system:serviceaccount:kube-system:deployment-controller";
const CRONJOB_CONTROLLER = "system:serviceaccount:kube-system:cronjob-controller";
/** `<account> <verb> <resource>` of the writes a controller makes for a workload someone else defined. */
const CONTROLLER_WRITES: ReadonlySet<string> = new Set([
  `${DEPLOYMENT_CONTROLLER} create replicasets`,
  `${DEPLOYMENT_CONTROLLER} update replicasets`,
  `${DEPLOYMENT_CONTROLLER} update deployments`,
  `${CRONJOB_CONTROLLER} create jobs`,
]);

/** A workload change this exact account makes all the time, in a namespace of the cluster itself. */
export function isRoutineWorkloadWrite(
  call: Omit<K8sWrite, "request">,
  user: string,
  namespace: string,
): boolean {
  if (!workloadOf(call) || call.subresource || !SYSTEM_NAMESPACE.test(namespace)) return false;
  const verb = call.verb.toLowerCase();
  if (ADDON_INSTALLER.test(user)) return /^(?:create|update|patch)$/.test(verb);
  return CONTROLLER_WRITES.has(`${user} ${verb} ${call.resource.toLowerCase()}`);
}
