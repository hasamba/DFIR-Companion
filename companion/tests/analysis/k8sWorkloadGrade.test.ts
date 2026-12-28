import { describe, expect, it } from "vitest";
import { parseCloudActivity } from "../../src/analysis/cloudActivityImport.js";
import { parseK8sAudit } from "../../src/analysis/k8sAuditImport.js";

// #4308: host access in the pod template of a workload gets the grade of a pod created with it, in the
// Kubernetes audit log and in GKE's calls. Every record is synthetic.

type Row = Record<string, unknown>;
interface Call {
  verb?: string;
  resource?: string;
  group?: string;
  sub?: string;
  ns?: string;
  who?: string;
  request?: unknown;
  response?: unknown;
  refused?: boolean;
  name?: string;
}

const HOST = { hostPID: true, containers: [{ name: "c", securityContext: { privileged: true } }] };
const PLAIN = { containers: [{ name: "c", image: "img-syn" }] };
const workload = (spec: Row): Row => ({ spec: { template: { spec } } });
const cronJob = (spec: Row): Row => ({ spec: { jobTemplate: { spec: { template: { spec } } } } });
const GROUP: Readonly<Record<string, string>> = {
  jobs: "batch",
  cronjobs: "batch",
  pods: "",
  replicationcontrollers: "",
};

function full(c: Call) {
  const resource = c.resource ?? "daemonsets";
  return {
    verb: "create",
    ns: "ns-syn",
    who: "user-syn",
    sub: "",
    name: "wl-syn",
    resource,
    group: GROUP[resource] ?? "apps",
    ...c,
  };
}

function native(call: Call): Row {
  const c = full(call);
  return {
    kind: "Event",
    apiVersion: "audit.k8s.io/v1",
    stage: "ResponseComplete",
    requestReceivedTimestamp: "2026-01-02T03:00:00Z",
    verb: c.verb,
    user: { username: c.who },
    sourceIPs: ["203.0.113.9"],
    objectRef: {
      resource: c.resource,
      subresource: c.sub,
      namespace: c.ns,
      name: c.name,
      apiGroup: c.group,
    },
    responseStatus: c.refused ? { code: 403, reason: "Forbidden" } : { code: 200 },
    requestObject: c.request,
    responseObject: c.response,
  };
}

let n = 0;
function gke(call: Call): Row {
  const c = full(call);
  const group = c.group.includes(".")
    ? c.group.split(".").reverse().join(".")
    : `io.k8s.${c.group || "core"}`;
  const sub = c.sub ? `.${c.sub}` : "";
  return {
    insertId: `syn-${n++}`,
    timestamp: "2026-01-02T03:00:00Z",
    logName: "projects/proj-syn/logs/cloudaudit.googleapis.com%2Factivity",
    resource: {
      type: "k8s_cluster",
      labels: { project_id: "proj-syn", location: "loc-syn", cluster_name: "cl-syn" },
    },
    protoPayload: {
      "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
      serviceName: "k8s.io",
      methodName: `${group}.v1.${c.resource}${sub}.${c.verb}`,
      resourceName: `${c.group || "core"}/v1/namespaces/${c.ns}/${c.resource}/${c.name}${c.sub ? `/${c.sub}` : ""}`,
      authenticationInfo: { principalEmail: c.who },
      requestMetadata: { callerIp: "203.0.113.9" },
      request: c.request,
      response: c.response,
      ...(c.refused ? { status: { code: 7, message: "forbidden" } } : {}),
    },
  };
}

const IMPORTERS = [
  {
    name: "Kubernetes audit log",
    read: (...c: Call[]) => parseK8sAudit(JSON.stringify(c.map(native))).events,
  },
  {
    name: "GKE audit log",
    read: (...c: Call[]) => parseCloudActivity(JSON.stringify(c.map(gke)), {}).events,
  },
];

describe.each(IMPORTERS)("$name: a workload whose pods have host access", ({ read }) => {
  const one = (c: Call) => {
    const events = read(c);
    expect(events).toHaveLength(1);
    return events[0];
  };
  const isHigh = (c: Call): boolean => one(c).severity === "High";

  it.each([
    "daemonsets",
    "deployments",
    "statefulsets",
    "replicasets",
    "replicationcontrollers",
    "jobs",
    "cronjobs",
  ])("%s: is graded like the pod, and says why", (resource) => {
    const wrap = resource === "cronjobs" ? cronJob : workload;
    const pod = one({ resource: "pods", request: { spec: HOST } });
    for (const verb of ["create", "update"]) {
      const row = one({ resource, verb, request: wrap(HOST) });
      expect(row.severity).toBe(pod.severity);
      expect(row.mitreTechniques).toEqual(pod.mitreTechniques);
      for (const text of [row.description, pod.description])
        expect(text).toMatch(/with host access.*hostPID, privileged container/);
      expect(isHigh({ resource, verb, request: wrap(PLAIN) })).toBe(false);
    }
  });

  it("keeps a refused call Low, as an attempt with its techniques", () => {
    const row = one({ request: workload(HOST), refused: true });
    expect(row.severity).toBe("Low");
    expect(row.mitreTechniques).toEqual(expect.arrayContaining(["T1610", "T1611"]));
    expect(row.description).toContain("[DENIED");
  });

  it("reads a patch of the pod template from the object it results in", () => {
    const image = workload({ containers: [{ name: "c", image: "img-two" }] });
    expect(isHigh({ verb: "patch", request: image, response: workload(HOST) })).toBe(true);
    expect(isHigh({ verb: "patch", request: image, response: workload(PLAIN) })).toBe(false);
    // The result wins over what the patch asked for.
    expect(isHigh({ verb: "patch", request: workload(HOST), response: workload(PLAIN) })).toBe(false);
  });

  it("reads the patch itself when the result was not logged", () => {
    expect(isHigh({ verb: "patch", request: workload(HOST) })).toBe(true);
    expect(isHigh({ resource: "cronjobs", verb: "patch", request: cronJob(HOST) })).toBe(true);
  });

  it("does not grade a patch that leaves the pod template alone", () => {
    for (const request of [{ metadata: { labels: { a: "b" } } }, { spec: { replicas: 3 } }, { status: {} }])
      expect(isHigh({ verb: "patch", request, response: workload(HOST) })).toBe(false);
  });

  it("does not grade a scale or status call, a delete, or a call logged without its body", () => {
    expect(isHigh({ verb: "update", sub: "scale", request: workload(HOST) })).toBe(false);
    expect(isHigh({ verb: "update", sub: "status", request: workload(HOST) })).toBe(false);
    expect(isHigh({ verb: "delete", response: workload(HOST) })).toBe(false);
    expect(isHigh({})).toBe(false);
  });

  it("does not take a custom resource with the same name for a workload", () => {
    expect(isHigh({ resource: "jobs", group: "acme.example", request: workload(HOST) })).toBe(false);
  });

  const DEPLOYER = "system:serviceaccount:kube-system:deployment-controller";
  it("keeps the cluster's own routine changes in a system namespace Info", () => {
    const routine: Call[] = [
      { who: DEPLOYER, resource: "replicasets" },
      { who: DEPLOYER, resource: "replicasets", verb: "update" },
      { who: DEPLOYER, resource: "deployments", verb: "update" },
      { who: "system:serviceaccount:kube-system:cronjob-controller", resource: "jobs" },
      { who: "system:addon-manager", verb: "patch" },
      { who: "eks:addon-manager", verb: "update" },
    ];
    for (const c of routine)
      expect(one({ ns: "kube-system", request: workload(HOST), ...c }).severity).toBe("Info");
  });

  const ADDON = { who: "system:addon-manager", ns: "kube-system" };
  const EXPOSED = workload({
    hostNetwork: true,
    containers: [{ name: "c", securityContext: { privileged: true } }],
    volumes: [{ name: "v", hostPath: { path: "/" } }],
  });

  it("names each routine write with host access and keeps it Info", () => {
    const events = read(
      { ...ADDON, name: "agent-alpha-syn", request: EXPOSED },
      { ...ADDON, name: "agent-bravo-syn", request: EXPOSED },
    );
    expect(events).toHaveLength(2);
    for (const name of ["agent-alpha-syn", "agent-bravo-syn"]) {
      const row = events.find((e) => e.description.includes(name));
      expect(row?.severity).toBe("Info");
      expect(row?.mitreTechniques).toEqual([]);
      expect(row?.description).toMatch(
        /with host access.*hostNetwork, privileged container, hostPath volume/,
      );
    }
  });

  it("folds the same routine write of one object into one row", () => {
    const write = { ...ADDON, name: "agent-alpha-syn", request: EXPOSED };
    expect(read(write, write)).toHaveLength(1);
  });

  it("still grades another account, kind, action or namespace", () => {
    const others: Call[] = [
      { who: "user-syn" },
      { who: DEPLOYER, resource: "daemonsets" },
      { who: DEPLOYER, resource: "deployments", verb: "create" },
      { who: DEPLOYER, resource: "replicasets", ns: "ns-syn" },
      { who: "system:addon-manager", ns: "ns-syn" },
      { who: "system:serviceaccount:ns-syn:deployment-controller", resource: "replicasets" },
      { who: "system:serviceaccount:kube-system:daemon-set-controller" },
    ];
    for (const c of others)
      expect(one({ ns: "kube-system", request: workload(HOST), ...c }).severity).toBe("High");
    expect(
      one({
        ns: "kube-system",
        who: DEPLOYER,
        resource: "replicasets",
        request: workload(HOST),
        refused: true,
      }).severity,
    ).toBe("Low");
  });

  it("keeps a change that gives host access apart from a harmless one, whatever the order of the list", () => {
    const flip = workload({
      ...HOST,
      containers: [{ securityContext: { privileged: true, capabilities: { add: ["SYS_ADMIN"] } } }],
    });
    const flop = workload({
      ...HOST,
      containers: [
        { securityContext: { capabilities: { add: ["SYS_ADMIN"] } } },
        { securityContext: { privileged: true } },
      ],
    });
    const update = { verb: "update" };
    expect(
      read({ ...update, request: workload(PLAIN) }, { ...update, request: workload(HOST) }),
    ).toHaveLength(2);
    expect(read({ ...update, request: flip }, { ...update, request: flop })).toHaveLength(1);
  });
});

describe("Kubernetes audit log: a JSON Patch list", () => {
  const severity = (request: unknown, response?: unknown) =>
    parseK8sAudit(JSON.stringify([native({ verb: "patch", request, response })])).events[0].severity;
  const C0 = "/spec/template/spec/containers/0";

  it.each([
    ["a flag", [{ op: "add", path: "/spec/template/spec/hostNetwork", value: true }]],
    ["a security context", [{ op: "add", path: `${C0}/securityContext`, value: { privileged: true } }]],
    ["one field of it", [{ op: "replace", path: `${C0}/securityContext/privileged`, value: true }]],
    [
      "an appended volume",
      [{ op: "add", path: "/spec/template/spec/volumes/-", value: { name: "v", hostPath: { path: "/" } } }],
    ],
    ["the whole template", [{ op: "replace", path: "/spec/template", value: { spec: HOST } }]],
  ])("reads %s", (_name, ops) => {
    expect(severity(ops)).toBe("High");
  });

  it("reads the replacement of the whole object, with and without the result", () => {
    const root = (op: string) => [{ op, path: "", value: workload(HOST) }];
    expect(severity(root("replace"))).toBe("High");
    expect(severity(root("replace"), workload(HOST))).toBe("High");
    expect(severity(root("replace"), workload(PLAIN))).toBe("Info");
    expect(severity(root("test"), workload(HOST))).toBe("Info");
    expect(severity([{ op: "replace", value: 1 }], workload(HOST))).toBe("Info");
  });

  it("does not grade a test, a removal, or a change elsewhere", () => {
    expect(severity([{ op: "test", path: "/spec/template/spec/hostNetwork", value: true }])).toBe("Info");
    expect(severity([{ op: "remove", path: "/spec/template/spec/hostNetwork" }])).toBe("Info");
    expect(severity([{ op: "replace", path: "/spec/replicas", value: 2 }], workload(HOST))).toBe("Info");
  });

  it("reads the result of any change to the template", () => {
    expect(severity([{ op: "replace", path: `${C0}/image`, value: "img-two" }], workload(HOST))).toBe("High");
  });

  it("keeps the reason and the result when the names are very long", () => {
    const rec = native({ request: workload(HOST), refused: true, who: "u".repeat(300), ns: "n".repeat(600) });
    const text = parseK8sAudit(JSON.stringify([rec])).events[0].description;
    expect(text).toMatch(/with host access: hostPID, privileged container \[DENIED: 403 Forbidden\]$/);
    expect(text.length).toBeLessThanOrEqual(600);
  });
});

// #4314: the setting controls what a process inside the container may gain. It gives no way to the host.
describe.each(IMPORTERS)("$name: a container that only allows privilege escalation", ({ name, read }) => {
  const container = (securityContext?: Row): Row => ({
    containers: [{ name: "c", ...(securityContext ? { securityContext } : {}) }],
  });
  const ALLOWS = { allowPrivilegeEscalation: true };
  const writes = (securityContext?: Row): [string, Call][] => {
    const spec = container(securityContext);
    return [
      ["pod", { resource: "pods", request: { spec } }],
      ["DaemonSet", { request: workload(spec) }],
      ["CronJob", { resource: "cronjobs", request: cronJob(spec) }],
      ["changed DaemonSet", { verb: "patch", request: workload({}), response: workload(spec) }],
    ];
  };
  const plainGrade = name === "GKE audit log" ? "Low" : "Info";

  it("is graded and worded like one without the setting", () => {
    const plain = writes();
    for (const [i, [, call]] of writes(ALLOWS).entries()) {
      const [row] = read(call);
      const [same] = read(plain[i][1]);
      expect(row.severity).toBe(plainGrade);
      expect(row.mitreTechniques).not.toContain("T1610");
      expect(row.mitreTechniques).not.toContain("T1611");
      expect(row.description).toBe(same.description);
      expect(read(call, plain[i][1])).toHaveLength(1);
    }
  });

  it("is High for a real way to the host, and the row names only that", () => {
    for (const [, call] of writes({ ...ALLOWS, privileged: true })) {
      const [row] = read(call);
      expect(row.severity).toBe("High");
      expect(row.description).toContain("privileged container");
      expect(row.description).not.toContain("escalation");
    }
  });
});
