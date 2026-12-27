import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseCloudActivity } from "../../src/analysis/cloudActivityImport.js";
import { parseK8sAudit } from "../../src/analysis/k8sAuditImport.js";
import { gcpServiceAccountJoins } from "../../src/analysis/gcpServiceAccountJoin.js";
import { loadBundledSigmaRuleSet } from "../../src/analysis/sigmaBundledRules.js";
import { createSigmaImportGrader } from "../../src/analysis/sigmaImportGrade.js";
import { applyToForensicEvent, runTagger } from "../../src/analysis/tagger.js";
import { compileText } from "../../src/analysis/taggerStore.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// GKE's Kubernetes API calls in Google Cloud audit logs (#4304). Every record is synthetic.

type Row = Record<string, unknown>;
const { set } = loadBundledSigmaRuleSet();
const sigma = createSigmaImportGrader(set).snapshot();
const sigmaMedium = createSigmaImportGrader(set, { minLevel: () => "medium" }).snapshot();
const tags = compileText(readFileSync(new URL("../../data/tags.yaml", import.meta.url), "utf8"));

const USER = "user.synth@corp.example";
let n = 0;
/** One GKE audit record. `labels` overrides the cluster, `pp` anything in the payload. */
const gke = (method: string, resourceName: string, pp: Row = {}, who = USER, labels: Row = {}): Row => ({
  insertId: `syn-${n++}`,
  timestamp: "2026-01-02T03:00:00Z",
  logName: "projects/proj-syn/logs/cloudaudit.googleapis.com%2Factivity",
  resource: {
    type: "k8s_cluster",
    labels: { project_id: "proj-syn", location: "loc-syn", cluster_name: "cl-syn", ...labels },
  },
  protoPayload: {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    serviceName: "k8s.io",
    methodName: method,
    resourceName,
    authenticationInfo: { principalEmail: who },
    requestMetadata: { callerIp: "203.0.113.9" },
    ...pp,
  },
});
const status = (code: number, message = "") => ({ status: { code, message } });
const parse = (records: Row[], opts: object = {}) => parseCloudActivity(JSON.stringify(records), opts).events;
const one = (record: Row, opts: object = {}) => {
  const events = parse([record], opts);
  expect(events).toHaveLength(1);
  return events[0];
};

const POD = "core/v1/namespaces/ns-syn/pods/pod-syn";
const CRB = "io.k8s.authorization.rbac.v1.clusterrolebindings.create";
const CRB_PATH = "rbac.authorization.k8s.io/v1/clusterrolebindings/crb-syn";
const PRIVILEGED = {
  metadata: { name: "pod-syn", namespace: "ns-syn" },
  spec: { hostPID: true, containers: [{ name: "c", securityContext: { privileged: true } }] },
};
const binding = (role = "cluster-admin", subject = "user-syn"): Row => ({
  roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: role },
  subjects: [{ kind: "User", name: subject }],
});

interface Pair {
  name: string;
  gcp: [string, string, Row?];
  verb: string;
  ref: Row;
  body?: Row;
}
const PAIRS: Pair[] = [
  ...["create", "get"].flatMap((verb) =>
    ["exec", "attach"].map((sub) => ({
      name: `${sub} with ${verb}`,
      gcp: [`io.k8s.core.v1.pods.${sub}.${verb}`, `${POD}/${sub}`] as [string, string],
      verb,
      ref: { resource: "pods", subresource: sub, namespace: "ns-syn", name: "pod-syn" },
    })),
  ),
  {
    name: "cluster role binding",
    gcp: [CRB, CRB_PATH, { request: binding() }],
    verb: "create",
    ref: { resource: "clusterrolebindings", name: "crb-syn" },
    body: binding(),
  },
  {
    name: "role binding",
    gcp: [
      "io.k8s.authorization.rbac.v1.rolebindings.create",
      "rbac.authorization.k8s.io/v1/namespaces/ns-syn/rolebindings/rb-syn",
      { request: binding("view") },
    ],
    verb: "create",
    ref: { resource: "rolebindings", namespace: "ns-syn", name: "rb-syn" },
    body: binding("view"),
  },
  {
    name: "privileged pod",
    gcp: ["io.k8s.core.v1.pods.create", POD, { request: PRIVILEGED }],
    verb: "create",
    ref: { resource: "pods", namespace: "ns-syn", name: "pod-syn" },
    body: PRIVILEGED,
  },
  {
    name: "all secrets listed",
    gcp: ["io.k8s.core.v1.secrets.list", "core/v1/secrets"],
    verb: "list",
    ref: { resource: "secrets" },
  },
  {
    name: "one secret read",
    gcp: ["io.k8s.core.v1.secrets.get", "core/v1/namespaces/ns-syn/secrets/secret-syn"],
    verb: "get",
    ref: { resource: "secrets", namespace: "ns-syn", name: "secret-syn" },
  },
];
const native = (p: Pair, code: number) =>
  parseK8sAudit(
    JSON.stringify({
      kind: "Event",
      apiVersion: "audit.k8s.io/v1",
      stage: "ResponseComplete",
      verb: p.verb,
      user: { username: USER },
      sourceIPs: ["203.0.113.9"],
      objectRef: p.ref,
      responseStatus: { code },
      ...(p.body ? { requestObject: p.body } : {}),
      requestReceivedTimestamp: "2026-01-02T03:00:00Z",
    }),
  ).events[0];
/** As a stored event after the content tagger: what the analyst sees. */
const tagged = (e: object): ForensicEvent => {
  const stored = { relatedFindingIds: [], sourceScreenshots: [], ...e, id: "e1" } as unknown as ForensicEvent;
  const result = runTagger([stored], tags).perEvent.find((r) => r.eventId === "e1");
  return result ? applyToForensicEvent(stored, result) : stored;
};
const RANK = ["Info", "Low", "Medium", "High", "Critical"];

describe("GKE calls get the grades of the Kubernetes importer", () => {
  it.each(PAIRS)("$name: same grade and techniques when it worked and when it was refused", (p) => {
    for (const [grpc, http] of [
      [0, 200],
      [7, 403],
      [16, 401],
    ]) {
      const [method, path, pp] = p.gcp;
      const got = tagged(one(gke(method, path, { ...pp, ...status(grpc, "forbidden") }), { sigma }));
      const want = tagged(native(p, http));
      expect(got.severity).toBe(want.severity);
      expect([...got.mitreTechniques].sort()).toEqual([...want.mitreTechniques].sort());
      expect(got.description.includes("[DENIED")).toBe(grpc !== 0);
    }
  });

  it.each(PAIRS)("$name: a refusal never ranks above the same call when it worked", ({ gcp }) => {
    const [method, path, pp] = gcp;
    const worked = one(gke(method, path, { ...pp }), { sigma: sigmaMedium });
    const refused = one(gke(method, path, { ...pp, ...status(7) }), { sigma: sigmaMedium });
    expect(RANK.indexOf(refused.severity)).toBeLessThan(RANK.indexOf(worked.severity));
  });
});

describe("what a GKE row says", () => {
  it("names the cluster, namespace and target of an exec", () => {
    const d = one(gke("io.k8s.core.v1.pods.exec.get", `${POD}/exec`)).description;
    for (const word of ["cl-syn", "ns-syn", "pod-syn", "command run in a container", USER])
      expect(d).toContain(word);
  });

  it("names the role and who receives it, and says when the body was not recorded", () => {
    const d = one(gke(CRB, CRB_PATH, { request: binding() })).description;
    expect(d).toContain("ClusterRole cluster-admin");
    expect(d).toContain("User user-syn");
    expect(one(gke(CRB, CRB_PATH)).description).toContain("request body not recorded");
  });

  it("says what makes a pod privileged", () => {
    const d = one(gke("io.k8s.core.v1.pods.create", POD, { request: PRIVILEGED })).description;
    expect(d).toContain("hostPID");
    expect(d).toContain("privileged container");
  });

  it("words a refused call as an attempt and keeps the result with long names", () => {
    const path = `core/v1/namespaces/${"n".repeat(63)}/pods/${"p".repeat(253)}/exec`;
    const message = `pods is forbidden: ${"x".repeat(300)}`;
    const d = one(gke("io.k8s.core.v1.pods.exec.create", path, status(7, message))).description;
    expect(d).toContain("attempted");
    expect(d).toMatch(/\[DENIED: pods is forbidden[^\]]*\]$/);
    expect(d.length).toBeLessThanOrEqual(600);
  });

  it("does not call a write conflict a denial, nor raise it", () => {
    const e = one(
      gke(
        "io.k8s.apps.v1.deployments.update",
        "apps/v1/namespaces/ns-syn/deployments/d",
        status(10, "conflict"),
      ),
    );
    expect(e.severity).toBe("Low");
    expect(e.description).not.toContain("DENIED");
    expect(e.description).toContain("[FAILED: conflict]");
  });

  it("takes the name of a created object from the request when the path has only the collection", () => {
    const e = one(
      gke("io.k8s.core.v1.pods.create", "core/v1/namespaces/ns-syn/pods", { request: PRIVILEGED }),
    );
    expect(e.description).toContain("pod-syn");
  });

  it("reads the action from the method, never from a path that disagrees", () => {
    expect(one(gke("io.k8s.core.v1.configmaps.get", `${POD}/exec`)).severity).toBe("Low");
    expect(
      one(gke("io.k8s.core.v1.namespaces.status.update", "core/v1/namespaces/ns-syn/status")).severity,
    ).toBe("Low");
    expect(one(gke("com.example.v2.secrets-syn.update", "example.com/v2/secrets-syn/a")).severity).toBe(
      "Low",
    );
  });
});

describe("GKE rows stay apart", () => {
  const exec = (labels: Row = {}, path = `${POD}/exec`, pp: Row = {}) =>
    gke("io.k8s.core.v1.pods.exec.create", path, pp, USER, labels);

  it("by project, location, cluster, namespace, target and result, and folds true repeats", () => {
    const events = parse([
      exec(),
      exec(),
      exec({ cluster_name: "cl-two" }),
      exec({ location: "loc-two" }),
      exec({ project_id: "proj-two" }),
      exec({}, "core/v1/namespaces/ns-two/pods/pod-syn/exec"),
      exec({}, "core/v1/namespaces/ns-syn/pods/pod-two/exec"),
      exec({}, `${POD}/exec`, status(7)),
    ]);
    expect(events).toHaveLength(7);
    expect(events.map((e) => e.count ?? 1).sort()).toEqual([1, 1, 1, 1, 1, 1, 2]);
  });

  it("by who receives a role", () => {
    const grant = (who: string) => gke(CRB, CRB_PATH, { request: binding("cluster-admin", who) });
    expect(parse([grant("user-a"), grant("user-b")])).toHaveLength(2);
    // The text names three recipients and counts the rest: a change in the fourth is still another grant.
    const four = (last: string) => {
      const subjects = ["a", "b", "c", last].map((name) => ({ kind: "User", name }));
      return gke(CRB, CRB_PATH, { request: { ...binding(), subjects } });
    };
    const events = parse([four("d"), four("d"), four("e")]);
    expect(events.map((e) => e.count ?? 1).sort()).toEqual([1, 2]);
    expect(events[0].description).toContain("+1 more");
  });

  it("by target for an ordinary call of a person", () => {
    const del = (name: string) =>
      gke("io.k8s.apps.v1.deployments.delete", `apps/v1/namespaces/ns-syn/deployments/${name}`);
    const events = parse([del("a"), del("b")]);
    expect(events.map((e) => e.severity)).toEqual(["Medium", "Medium"]);
  });
});

describe("routine calls of GKE's own accounts", () => {
  const AUTOSCALER = "system:cluster-autoscaler";
  const controller = "system:serviceaccount:kube-system:daemon-set-controller";
  const create = (ns: string, who: string, pp: Row = {}, name = "p1") =>
    gke(
      "io.k8s.core.v1.pods.create",
      `core/v1/namespaces/${ns}/pods/${name}`,
      { request: PRIVILEGED, ...pp },
      who,
    );

  it.each([AUTOSCALER, controller])("keeps a system pod created by %s at Info, folded", (who) => {
    const events = parse([create("kube-system", who), create("kube-system", who, {}, "p2")]);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ severity: "Info", count: 2 });
  });

  it.each([
    ["another namespace", create("ns-syn", controller), "High"],
    ["another account", create("kube-system", USER), "High"],
    [
      "an account outside the system namespaces",
      create("kube-system", "system:serviceaccount:ns-syn:daemon-set-controller"),
      "High",
    ],
    ["a refused call", create("kube-system", controller, status(7)), "Low"],
    [
      "another action",
      gke("io.k8s.core.v1.pods.exec.create", "core/v1/namespaces/kube-system/pods/p1/exec", {}, controller),
      "High",
    ],
    [
      "a role that is not a system role",
      gke(CRB, CRB_PATH, { request: binding() }, "system:apiserver"),
      "Critical",
    ],
    [
      "secrets read by another component",
      gke("io.k8s.core.v1.secrets.list", "core/v1/secrets", {}, AUTOSCALER),
      "High",
    ],
  ])("still grades %s", (_name, record, severity) => {
    expect(one(record).severity).toBe(severity);
  });

  it("keeps the API server's own role setup and informers at Info", () => {
    const role = "rbac.authorization.k8s.io/v1/clusterroles/system:node";
    const setup = gke("io.k8s.authorization.rbac.v1.clusterroles.update", role, {}, "system:apiserver");
    const informer = gke(
      "io.k8s.core.v1.secrets.list",
      "core/v1/secrets",
      {},
      "system:kube-controller-manager",
    );
    expect(one(setup).severity).toBe("Info");
    expect(one(informer).severity).toBe("Info");
  });

  it("keeps ordinary control-plane calls at Info, whatever the object, but not a workload's own account", () => {
    const lease = (name: string, who: string) =>
      gke(
        "io.k8s.coordination.v1.leases.update",
        `coordination.k8s.io/v1/namespaces/kube-system/leases/${name}`,
        {},
        who,
      );
    const events = parse([lease("a", "system:kube-scheduler"), lease("b", "system:kube-scheduler")]);
    expect(events).toHaveLength(1);
    expect(events[0].severity).toBe("Info");
    const robot = "service-123456789012@container-engine-robot.iam.gserviceaccount.com";
    expect(one(lease("a", robot)).severity).toBe("Info");
    expect(one(lease("a", "system:serviceaccount:ns-syn:app-syn")).severity).toBe("Low");
  });
});

describe("anonymous requests to the API server", () => {
  const anon = (verb: string, path: string, pp: Row = {}) =>
    gke(`io.k8s.${verb}`, path, pp, "system:anonymous");
  it("keeps refused probes Low, a public health page Info, and anything else that worked High", () => {
    expect(one(anon("post", "probe-syn.php", status(7, "forbidden")))).toMatchObject({
      severity: "Low",
      mitreTechniques: ["T1078"],
    });
    expect(one(anon("get", "healthz")).severity).toBe("Info");
    expect(one(anon("get", "metrics")).severity).toBe("High");
  });
});

describe("the other GCP paths", () => {
  it("does not let Sigma raise a refused call", () => {
    const e = one(gke(CRB, CRB_PATH, { request: binding("view"), ...status(7) }), { sigma: sigmaMedium });
    expect(e.severity).toBe("Low");
    expect(e.message).toContain("refused");
  });

  it("gives the large-file and live reader the same rows", () => {
    const records = PAIRS.map((p) => gke(...(p.gcp as [string, string, Row?])));
    const rows = parseCloudActivity("", { records, rowsOnly: true }).mapped!;
    const events = parse(records, { aggregate: false });
    const shown = (list: { severity: string; description: string }[]) =>
      list.map((e) => `${e.severity} ${e.description}`).sort();
    expect(shown(rows)).toEqual(shown(events));
  });

  it("leaves other Google Cloud services as they were", () => {
    const record = gke("storage.buckets.update", "projects/_/buckets/b-syn", status(10, "conflict"));
    (record.protoPayload as Row).serviceName = "storage.googleapis.com";
    const e = one(record);
    expect(e.severity).toBe("Medium");
    expect(e.description).toContain("[DENIED: conflict]");
  });

  it("uses the same grade in the service-account summary, where a conflict is not a success", () => {
    const sa = "svc@acme.iam.gserviceaccount.com";
    const joined = (method: string, path: string, pp: Row) =>
      gcpServiceAccountJoins([gke(method, path, pp, sa)]).map((r) => r.severity);
    expect(joined("io.k8s.core.v1.secrets.list", "core/v1/secrets", {})).toEqual(["High"]);
    expect(joined("io.k8s.core.v1.secrets.list", "core/v1/secrets", status(7))).toEqual(["Low"]);
    expect(joined("io.k8s.core.v1.configmaps.update", "core/v1/configmaps/a", status(10))).toEqual(["Low"]);
  });
});
