// The grade of one Kubernetes API call from its verb, resource and result. One rule set for every importer
// that reads such calls: the API server's own audit log (k8sAuditImport.ts) and GKE's calls in Google Cloud
// audit logs (gcpK8s.ts, #4304), so the same action never gets two grades. Result codes are HTTP codes.

import type { Severity } from "./stateTypes.js";
import { getCI, getPath, isObject, str } from "./siemImport.js";

const STRONG_CAPABILITY = /^(sys_admin|all|net_admin|sys_ptrace)$/i;
const RBAC_RESOURCES = new Set(["clusterroles", "clusterrolebindings", "roles", "rolebindings"]);
export const ANON_USERS = new Set(["system:anonymous", "system:unauthenticated"]);
const WRITE_VERBS = new Set(["create", "update", "patch", "delete", "deletecollection"]);

function truthy(v: unknown): boolean {
  return v === true || /^(true|1|yes)$/i.test(str(v).trim());
}

/** What makes a pod spec able to reach the host: privileged, a host namespace, a hostPath, a strong capability. */
export function privilegeFacts(reqObj: unknown): string[] {
  const spec = isObject(reqObj) ? getCI(reqObj, "spec") : undefined;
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

// 101 is how an exec, attach or port-forward that worked answers (protocol upgrade); 0 is no recorded result.
export const succeeded = (code: number): boolean => code === 0 || code === 101 || (code >= 200 && code < 300);
export const isRefused = (code: number): boolean => code === 401 || code === 403;

// The request itself names ClusterRole cluster-admin. A record without a body, or with a JSON Patch list
// (roleRef cannot be patched), does not say which role it is, so it is never guessed.
export function grantsClusterAdmin(verb: string, resource: string, reqObj: unknown): boolean {
  if (!/^(?:create|update|patch)$/i.test(verb) || !/^(?:cluster)?rolebindings$/i.test(resource)) return false;
  const roleRef = isObject(reqObj) ? getCI(reqObj, "roleRef") : undefined;
  return (
    isObject(roleRef) &&
    str(getCI(roleRef, "kind")) === "ClusterRole" &&
    str(getCI(roleRef, "name")) === "cluster-admin"
  );
}

export interface K8sGrade {
  severity: Severity;
  mitre: string[];
}

// The grade of a call, by its result (#4303). A refused call is an attempt: Low, with the techniques of the
// action it tried, so repeated attempts stay visible. A refused cluster-admin grant is Medium.
export function classify(call: K8sCall, code: number): K8sGrade {
  const anonymous = ANON_USERS.has(call.username.toLowerCase());
  if (isRefused(code)) {
    const mitre = anonymous ? ["T1078"] : classifyAction(call).mitre;
    return { severity: call.clusterAdminGrant ? "Medium" : "Low", mitre };
  }
  // Anonymous / unauthenticated API access that SUCCEEDED — a serious exposure (T1078).
  if (anonymous) return { severity: succeeded(code) ? "High" : "Low", mitre: ["T1078"] };
  return classifyAction(call);
}

export interface K8sCall {
  verb: string;
  resource: string;
  subresource: string;
  username: string;
  reqObj: unknown;
  clusterAdminGrant: boolean;
}

// Curated (verb, resource, subresource) → severity + MITRE. Everything not matched is Info evidence.
function classifyAction(call: K8sCall): K8sGrade {
  const v = call.verb.toLowerCase();
  const r = call.resource.toLowerCase();
  const sub = call.subresource.toLowerCase();

  // Shell into a running container (kubectl exec/attach) — T1609 Container Administration Command.
  if (sub === "exec" || sub === "attach") return { severity: "High", mitre: ["T1609"] };
  // Cluster secret access — T1552.007. Bulk (list) / destructive (delete) rank above a single read.
  if (r === "secrets") {
    return v === "list" || v === "delete" || v === "watch"
      ? { severity: "High", mitre: ["T1552.007"] }
      : { severity: "Medium", mitre: ["T1552.007"] };
  }
  // RBAC grant/modification — T1098. Cluster-wide roles/bindings outrank namespaced ones.
  if (RBAC_RESOURCES.has(r) && WRITE_VERBS.has(v)) {
    return r.startsWith("cluster")
      ? { severity: "Critical", mitre: ["T1098", "T1098.003"] }
      : { severity: "High", mitre: ["T1098.003"] };
  }
  // Privileged-pod creation (privileged container / host namespace / hostPath) — container escape.
  if (r === "pods" && (v === "create" || v === "update") && privilegeFacts(call.reqObj).length > 0) {
    return { severity: "High", mitre: ["T1610", "T1611"] };
  }
  return { severity: "Info", mitre: [] };
}
