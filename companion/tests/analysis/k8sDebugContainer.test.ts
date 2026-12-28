import { describe, expect, it } from "vitest";
import { parseCloudActivity } from "../../src/analysis/cloudActivityImport.js";
import { parseK8sAudit } from "../../src/analysis/k8sAuditImport.js";

// #4311: a debug container added to a running pod (`kubectl debug`) with host access gets the grade of a pod
// created with it, in the Kubernetes audit log and in GKE's calls. Every record is synthetic.

type Row = Record<string, unknown>;
interface Call {
  verb?: string;
  sub?: string;
  request?: unknown;
  response?: unknown;
  refused?: boolean;
}

const debug = (name: string, more: Row = {}): Row => ({
  name,
  image: "test",
  targetContainerName: "app",
  ...more,
});
const PRIVILEGED = { securityContext: { privileged: true } };
const adds = (...ephemeralContainers: Row[]): Row => ({ spec: { ephemeralContainers } });
/** The pod as the call left it; `earlier` names the debug containers that already ran in it. */
const pod = (spec: Row, ...earlier: string[]): Row => ({
  spec: { containers: [{ name: "app" }], ...spec },
  status: { ephemeralContainerStatuses: earlier.map((name) => ({ name })) },
});

const native = ({ verb = "patch", sub = "ephemeralcontainers", request, response, refused }: Call): Row => ({
  kind: "Event",
  apiVersion: "audit.k8s.io/v1",
  stage: "ResponseComplete",
  requestReceivedTimestamp: "2026-01-02T03:00:00Z",
  verb,
  user: { username: "alice" },
  sourceIPs: ["203.0.113.9"],
  objectRef: { resource: "pods", subresource: sub, namespace: "test", name: "app" },
  responseStatus: refused ? { code: 403, reason: "Forbidden" } : { code: 200 },
  requestObject: request,
  responseObject: response,
});

const gke = ({ verb = "patch", sub = "ephemeralcontainers", request, response, refused }: Call): Row => ({
  insertId: "test-1",
  timestamp: "2026-01-02T03:00:00Z",
  logName: "projects/test/logs/cloudaudit.googleapis.com%2Factivity",
  resource: { type: "k8s_cluster", labels: { project_id: "test", location: "test", cluster_name: "test" } },
  protoPayload: {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    serviceName: "k8s.io",
    methodName: `io.k8s.core.v1.pods.${sub}.${verb}`,
    resourceName: `core/v1/namespaces/test/pods/app/${sub}`,
    authenticationInfo: { principalEmail: "alice" },
    requestMetadata: { callerIp: "203.0.113.9" },
    request,
    response,
    ...(refused ? { status: { code: 7, message: "forbidden" } } : {}),
  },
});

const IMPORTERS = [
  { name: "Kubernetes audit log", read: (c: Call) => parseK8sAudit(JSON.stringify([native(c)])).events },
  { name: "GKE audit log", read: (c: Call) => parseCloudActivity(JSON.stringify([gke(c)]), {}).events },
];

describe.each(IMPORTERS)("$name: a debug container", ({ read }) => {
  const one = (c: Call) => {
    const events = read(c);
    expect(events).toHaveLength(1);
    return events[0];
  };
  const isHigh = (c: Call): boolean => one(c).severity === "High";

  it.each([
    ["privileged", PRIVILEGED, "privileged container"],
    [
      "with a strong capability",
      { securityContext: { capabilities: { add: ["SYS_ADMIN"] } } },
      "capability SYS_ADMIN",
    ],
  ])("is High when it is %s, and the row says why", (_name, more, fact) => {
    for (const verb of ["patch", "update"]) {
      const row = one({ verb, request: adds(debug("one", more)) });
      expect(row.severity).toBe("High");
      expect([...row.mitreTechniques].sort()).toEqual(["T1610", "T1611"]);
      expect(row.description).toMatch(new RegExp(`with host access.*${fact}`));
    }
  });

  it("is not graded without host access, or when the body was not logged", () => {
    expect(isHigh({ request: adds(debug("one")) })).toBe(false);
    expect(isHigh({})).toBe(false);
  });

  it("is not graded for the privilege escalation setting alone (#4314)", () => {
    const allows = debug("one", { securityContext: { allowPrivilegeEscalation: true } });
    expect(isHigh({ request: adds(allows) })).toBe(false);
    expect(isHigh({ request: adds(debug("one")), response: pod({ ephemeralContainers: [allows] }) })).toBe(
      false,
    );
    const shared = one({
      request: adds(allows),
      response: pod({ hostPID: true, ephemeralContainers: [allows] }),
    });
    expect(shared.severity).toBe("High");
    expect(shared.description).toContain("hostPID");
    expect(shared.description).not.toContain("escalation");
  });

  it("stays Low when refused", () => {
    const row = one({ request: adds(debug("one", PRIVILEGED)), refused: true });
    expect(row.severity).toBe("Low");
    expect(row.description).toContain("[DENIED");
  });

  it("is not blamed for the pod's other containers or an earlier debug container", () => {
    const both = [debug("one", PRIVILEGED), debug("two")];
    const response = pod({ containers: [{ name: "app", ...PRIVILEGED }], ephemeralContainers: both }, "one");
    expect(isHigh({ request: adds(debug("two")), response })).toBe(false);
    expect(isHigh({ request: adds(...both), response })).toBe(false);
    expect(isHigh({ verb: "update", request: response, response })).toBe(false);
    expect(
      isHigh({ request: adds(debug("one", PRIVILEGED), debug("two", PRIVILEGED)), response: pod({}, "one") }),
    ).toBe(true);
  });

  it("cannot be passed off as an earlier one by the caller's own request", () => {
    const request = pod({ ephemeralContainers: [debug("one", PRIVILEGED)] }, "one");
    expect(isHigh({ verb: "update", request })).toBe(true);
    expect(isHigh({ request, response: pod({ ephemeralContainers: [debug("one", PRIVILEGED)] }) })).toBe(
      true,
    );
  });

  it("is read as the cluster stored it", () => {
    const response = pod({ ephemeralContainers: [debug("one")] });
    expect(isHigh({ request: adds(debug("one", PRIVILEGED)), response })).toBe(false);
  });

  it("shares the host namespaces of its pod", () => {
    const response = pod({ hostPID: true, ephemeralContainers: [debug("one")] });
    const row = one({ request: adds(debug("one")), response });
    expect(row.severity).toBe("High");
    expect(row.description).toContain("hostPID");
    expect(isHigh({ request: { metadata: {} }, response })).toBe(false);
  });

  it("reaches a hostPath volume of its pod only when it mounts it", () => {
    const volumes = [
      { name: "a", hostPath: { path: "/" } },
      { name: "b", emptyDir: {} },
    ];
    const mounts = (name: string) => {
      const c = debug("one", { volumeMounts: [{ name, mountPath: "/test" }] });
      return isHigh({ request: adds(c), response: pod({ volumes, ephemeralContainers: [c] }) });
    };
    expect(mounts("a")).toBe(true);
    expect(mounts("b")).toBe(false);
  });
});

it("reads a JSON Patch that appends a debug container", () => {
  const request = [{ op: "add", path: "/spec/ephemeralContainers/-", value: debug("one", PRIVILEGED) }];
  expect(parseK8sAudit(JSON.stringify([native({ request })])).events[0].severity).toBe("High");
});

it("names the debug container in a GKE row", () => {
  const [row] = parseCloudActivity(
    JSON.stringify([gke({ request: adds(debug("one", PRIVILEGED)) })]),
    {},
  ).events;
  expect(row.description).toContain("debug container with host access added");
});
