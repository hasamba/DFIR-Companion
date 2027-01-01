import { collapseForPrompt } from "../../src/analysis/synthGroup.js";
import { describe, it, expect } from "vitest";
import { parseK8sAudit, parseK8sAuditGated } from "../../src/analysis/k8sAuditImport.js";
import { canonicalConformanceIssues } from "../../src/analysis/canonicalEvent.js";
import { stampLabelAddresses } from "../../src/analysis/labelAddressStamp.js";
import { detectImportKind } from "../../src/analysis/importDetect.js";
import { LINE_GATE_BATCH } from "../../src/analysis/lineRecordGate.js";

// A minimal audit.k8s.io Event; `over` overrides the interesting fields per test.
function event(over: object): object {
  return {
    kind: "Event",
    apiVersion: "audit.k8s.io/v1",
    level: "RequestResponse",
    stage: "ResponseComplete",
    requestReceivedTimestamp: "2024-08-01T12:00:00.000000Z",
    stageTimestamp: "2024-08-01T12:00:00.100000Z",
    user: { username: "dev@corp.local", groups: ["system:authenticated"] },
    sourceIPs: ["10.0.5.9"],
    verb: "get",
    objectRef: { resource: "pods", namespace: "default", name: "web-1" },
    responseStatus: { code: 200 },
    ...over,
  };
}
function ndjson(...evs: object[]): string {
  return evs.map((e) => JSON.stringify(e)).join("\n");
}

describe("parseK8sAudit — verdict-derived severity", () => {
  it("grades pod exec/attach as High (T1609 container administration command)", () => {
    const r = parseK8sAudit(
      ndjson(
        event({
          verb: "create",
          objectRef: { resource: "pods", subresource: "exec", namespace: "prod", name: "api-7" },
        }),
      ),
    );
    expect(r.format).toBe("k8s-audit");
    expect(r.events[0].severity).toBe("High");
    expect(r.events[0].mitreTechniques).toContain("T1609");
    expect(r.events[0].description).toContain("pods/exec");
    expect(r.iocs.find((i) => i.type === "ip")?.value).toBe("10.0.5.9");
  });

  it("grades secret list as High and a single secret get as Medium (T1552.007)", () => {
    const r = parseK8sAudit(
      ndjson(
        event({ verb: "list", objectRef: { resource: "secrets", namespace: "kube-system" } }),
        event({ verb: "get", objectRef: { resource: "secrets", namespace: "default", name: "db-cred" } }),
      ),
    );
    const byVerb = Object.fromEntries(r.events.map((e) => [e.description.match(/K8s (\w+)/)![1], e]));
    expect(byVerb["list"].severity).toBe("High");
    expect(byVerb["get"].severity).toBe("Medium");
    for (const e of r.events) expect(e.mitreTechniques).toContain("T1552.007");
  });

  it("grades a cluster RBAC binding write as Critical and a namespaced one as High (T1098)", () => {
    const r = parseK8sAudit(
      ndjson(
        event({ verb: "create", objectRef: { resource: "clusterrolebindings", name: "pwn" } }),
        event({ verb: "patch", objectRef: { resource: "rolebindings", namespace: "team-a", name: "edit" } }),
      ),
    );
    const byRes = Object.fromEntries(r.events.map((e) => [e.description.match(/K8s \w+ (\S+)/)![1], e]));
    expect(byRes["clusterrolebindings"].severity).toBe("Critical");
    expect(byRes["rolebindings"].severity).toBe("High");
    for (const e of r.events) expect(e.mitreTechniques).toContain("T1098.003");
  });

  it("grades a privileged-pod create as High (T1610/T1611) but a normal pod create as Info", () => {
    const priv = event({
      verb: "create",
      objectRef: { resource: "pods", namespace: "default", name: "escape" },
      requestObject: { spec: { containers: [{ name: "c", securityContext: { privileged: true } }] } },
    });
    const normal = event({
      verb: "create",
      objectRef: { resource: "pods", namespace: "default", name: "plain" },
      requestObject: { spec: { containers: [{ name: "c" }] } },
    });
    const r = parseK8sAudit(ndjson(priv, normal));
    const byName = Object.fromEntries(r.events.map((e) => [e.description.match(/"([^"]+)"/)![1], e]));
    expect(byName["escape"].severity).toBe("High");
    expect(byName["escape"].mitreTechniques).toEqual(expect.arrayContaining(["T1610", "T1611"]));
    expect(byName["plain"].severity).toBe("Info");
  });

  it("flags successful anonymous API access as High (T1078), denied anonymous as Low", () => {
    const r = parseK8sAudit(
      ndjson(
        event({
          user: { username: "system:anonymous" },
          verb: "get",
          objectRef: { resource: "pods", namespace: "kube-system" },
          responseStatus: { code: 200 },
        }),
        event({
          user: { username: "system:anonymous" },
          verb: "list",
          objectRef: { resource: "nodes" },
          responseStatus: { code: 403, reason: "Forbidden" },
        }),
      ),
    );
    const byCode = Object.fromEntries(
      r.events.map((e) => [/\[DENIED: 40/.test(e.description) ? "denied" : "ok", e]),
    );
    expect(byCode["ok"].severity).toBe("High");
    expect(byCode["ok"].mitreTechniques).toContain("T1078");
    expect(byCode["denied"].severity).toBe("Low");
  });

  it("keeps a routine authenticated get as Info evidence and reads the artifact's own time", () => {
    const r = parseK8sAudit(ndjson(event({})));
    expect(r.events[0].severity).toBe("Info");
    expect(r.events[0].timestamp).toBe("2024-08-01T12:00:00.000Z");
    expect(r.events[0].sources).toEqual(["Kubernetes Audit"]);
  });

  it("reads an EventList batch and an empty input", () => {
    const batch = JSON.stringify({
      kind: "EventList",
      apiVersion: "audit.k8s.io/v1",
      items: [event({}), event({ verb: "delete", objectRef: { resource: "secrets", namespace: "x" } })],
    });
    expect(parseK8sAudit(batch).events.length).toBe(2);
    expect(parseK8sAudit("").format).toBe("empty");
  });
});

// #4149: one request from two machines is two rows; a request from very many machines is one row that
// names none of them.
describe("parseK8sAudit — rows from different callers", () => {
  const at = (minute: number) =>
    new Date(Date.UTC(2026, 2, 1, 15, minute)).toISOString().replace("Z", "000Z");
  const list = (ip: string, minute: number, over: object = {}) =>
    event({
      verb: "list",
      objectRef: { resource: "secrets", namespace: "shop" },
      sourceIPs: [ip],
      requestReceivedTimestamp: at(minute),
      ...over,
    });
  const callers = (n: number) => Array.from({ length: n }, (_, i) => list(`192.0.2.${i + 1}`, i));

  it("keeps two requests that differ only in caller address as two rows, each with its own time", () => {
    const r = parseK8sAudit(ndjson(list("192.0.2.1", 0), list("203.0.113.9", 10), list("203.0.113.9", 348)));
    expect(r.events).toHaveLength(2);
    const [attacker, owner] = r.events; // the noisier row first
    expect(attacker).toMatchObject({
      count: 2,
      timestamp: "2026-03-01T15:10:00.000Z",
      endTimestamp: "2026-03-01T20:48:00.000Z",
    });
    expect(attacker.description).toContain("from 203.0.113.9");
    expect(owner.timestamp).toBe("2026-03-01T15:00:00.000Z");
    expect(owner.count).toBeUndefined();
    expect(owner.description).toContain("from 192.0.2.1");
  });

  it("gives exactly 10 callers a row each", () => {
    expect(parseK8sAudit(ndjson(...callers(10))).events).toHaveLength(10);
  });

  it("joins more than 10 callers into one row that counts them and names none", () => {
    const denied = { responseStatus: { code: 403, reason: "Forbidden" } };
    const r = parseK8sAudit(ndjson(...callers(12), list("192.0.2.1", 90), list("192.0.2.1", 95, denied)));
    expect(r.events).toHaveLength(2); // the denied request is another request, with one caller
    const [row, other] = r.events;
    expect(row).toMatchObject({
      count: 13,
      timestamp: "2026-03-01T15:00:00.000Z",
      endTimestamp: "2026-03-01T16:30:00.000Z",
    });
    expect(row.description).toContain("from 12 different addresses");
    expect(row.description).not.toContain("192.0.2.");
    expect(row.labelAddresses).toHaveLength(12);
    expect(other.description).toContain("from 192.0.2.1 [DENIED: 403 Forbidden]");
  });

  it("names every caller when rows are not joined at all", () => {
    const r = parseK8sAudit(ndjson(...callers(12)), { aggregate: false });
    expect(r.events).toHaveLength(12);
    for (const e of r.events) expect(e.description).toMatch(/from 192\.0\.2\.\d+$/);
  });

  it("splits callers of an object with a very long name", () => {
    const long = { objectRef: { resource: "secrets", namespace: "n".repeat(63), name: "s".repeat(253) } };
    const user = { user: { username: "u".repeat(120) } };
    const r = parseK8sAudit(
      ndjson(list("192.0.2.1", 0, { ...long, ...user }), list("192.0.2.2", 1, { ...long, ...user })),
    );
    expect(r.events).toHaveLength(2);
  });

  it("still folds requests with no recorded address", () => {
    const none = { sourceIPs: undefined };
    const r = parseK8sAudit(ndjson(list("", 0, none), list("", 1, none), list("192.0.2.1", 2)));
    expect(r.events.map((e) => e.count ?? 1)).toEqual([2, 1]);
  });
});

// #4303: the result decides whether an attack step happened or was only tried.
describe("parseK8sAudit — refused calls", () => {
  const REFUSED = [401, 403];
  const WORKED = [101, 200, 201];
  const privileged = { spec: { containers: [{ name: "c", securityContext: { privileged: true } }] } };
  const bind = (name: string, kind = "ClusterRole") => ({
    verb: "create",
    objectRef: { resource: "clusterrolebindings", name: "crb-syn" },
    requestObject: { roleRef: { kind, name }, subjects: [{ kind: "User", name: "user-syn" }] },
  });
  const pod = { resource: "pods", namespace: "ns-syn", name: "pod-syn" };
  const CALLS: [string, object, string, string][] = [
    ["exec", { verb: "create", objectRef: { ...pod, subresource: "exec" } }, "High", "T1609"],
    ["attach with get", { verb: "get", objectRef: { ...pod, subresource: "attach" } }, "High", "T1609"],
    ["secret list", { verb: "list", objectRef: { resource: "secrets" } }, "High", "T1552.007"],
    ["secret get", { verb: "get", objectRef: { resource: "secrets", name: "s" } }, "Medium", "T1552.007"],
    ["cluster role binding", bind("view"), "Critical", "T1098.003"],
    ["role binding", { verb: "create", objectRef: { resource: "rolebindings" } }, "High", "T1098.003"],
    ["privileged pod", { verb: "create", objectRef: pod, requestObject: privileged }, "High", "T1610"],
  ];
  const one = (over: object) => {
    const r = parseK8sAudit(ndjson(event(over)));
    expect(r.events).toHaveLength(1);
    return r.events[0];
  };

  it.each(CALLS)("grades a refused %s Low and says it was denied", (_name, call, _grade, technique) => {
    for (const code of REFUSED) {
      const e = one({ ...call, responseStatus: { code } });
      expect(e.severity).toBe("Low");
      expect(e.description).toMatch(new RegExp(`\\[DENIED: ${code}\\]$`));
      expect(e.mitreTechniques).toContain(technique);
    }
  });

  it.each(CALLS)("keeps the grade of a %s that worked or has no result", (_name, call, grade) => {
    for (const responseStatus of [...WORKED.map((code) => ({ code })), undefined]) {
      const e = one({ ...call, responseStatus });
      expect(e.severity).toBe(grade);
      expect(e.description).not.toContain("DENIED");
    }
  });

  it("grades a refused attempt to grant cluster-admin Medium and names the role", () => {
    const e = one({ ...bind("cluster-admin"), responseStatus: { code: 403, reason: "Forbidden" } });
    expect(e.severity).toBe("Medium");
    expect(e.description).toMatch(/ granting cluster-admin \[DENIED: 403 Forbidden\]$/);
    const anon = { user: { username: "system:anonymous" }, responseStatus: { code: 403 } };
    expect(one({ ...bind("cluster-admin"), ...anon }).severity).toBe("Medium");
  });

  it("does not guess cluster-admin from another role, a namespaced Role, a patch list or no body", () => {
    const responseStatus = { code: 403 };
    const patch = [{ op: "add", path: "/subjects/-", value: { kind: "User", name: "cluster-admin" } }];
    for (const over of [
      bind("view"),
      bind("cluster-admin", "Role"),
      { ...bind("view"), verb: "patch", requestObject: patch },
      { ...bind("view"), requestObject: undefined },
      { ...bind("cluster-admin"), verb: "delete" },
    ]) {
      const e = one({ ...over, responseStatus });
      expect(e.severity).toBe("Low");
      expect(e.description).not.toContain("granting");
    }
  });

  it("keeps a cluster-admin attempt apart from other refused bindings", () => {
    const responseStatus = { code: 403 };
    const r = parseK8sAudit(
      ndjson(
        event({ ...bind("cluster-admin"), responseStatus }),
        event({ ...bind("view"), responseStatus }),
        event({ ...bind("view"), responseStatus }),
      ),
    );
    expect(r.events.map((e) => [e.severity, e.count ?? 1]).sort()).toEqual([
      ["Low", 2],
      ["Medium", 1],
    ]);
  });

  it("reads HTTP 101 as a successful anonymous exec", () => {
    const anon = { user: { username: "system:anonymous" }, objectRef: { ...pod, subresource: "exec" } };
    expect(one({ ...anon, responseStatus: { code: 101 } }).severity).toBe("High");
    expect(one({ ...anon, responseStatus: { code: 403 } }).severity).toBe("Low");
  });

  it("leaves a failure that is not a refusal as it was", () => {
    const e = one({ ...CALLS[0][1], responseStatus: { code: 404, reason: "NotFound" } });
    expect(e.severity).toBe("High");
    expect(e.description).toMatch(/ \[404 NotFound\]$/);
  });

  it("counts each refused request once when its earlier record has no result", () => {
    const early = event({
      ...CALLS[0][1],
      auditID: "a1",
      stage: "RequestReceived",
      responseStatus: undefined,
    });
    const done = (id: string, minute = 0) =>
      event({
        ...CALLS[0][1],
        auditID: id,
        responseStatus: { code: 403 },
        requestReceivedTimestamp: `2024-08-01T12:0${minute}:00.000000Z`,
      });
    const other = event({ ...CALLS[2][1], auditID: "a9", responseStatus: undefined });
    for (const evs of [
      [early, done("a1"), done("a2", 1), done("a3", 2), other],
      [other, done("a3", 2), done("a2", 1), done("a1"), early],
    ]) {
      const { events } = parseK8sAudit(ndjson(...evs));
      expect(events).toHaveLength(2);
      const exec = events.find((e) => e.description.includes("pods/exec"))!;
      expect(exec).toMatchObject({ severity: "Low", count: 3 });
      expect(exec.description).toContain("[DENIED: 403]");
      expect(events.find((e) => e.description.includes("secrets"))?.severity).toBe("High");
    }
  });

  it("keeps the earlier record when the refusal itself cannot be read", () => {
    const early = event({ ...CALLS[0][1], auditID: "a1", responseStatus: undefined });
    const broken = event({ auditID: "a1", objectRef: undefined, responseStatus: { code: 403 } });
    expect(parseK8sAudit(ndjson(early, broken)).events).toHaveLength(1);
  });

  it("keeps a refused and a successful call apart, with the result shown, when names are very long", () => {
    const call = {
      verb: "create",
      objectRef: { ...pod, subresource: "exec", namespace: "n".repeat(63), name: "p".repeat(400) },
      user: { username: "u".repeat(120) },
    };
    const refused = { responseStatus: { code: 403, reason: "Forbidden" } };
    const r = parseK8sAudit(ndjson(event(call), event({ ...call, ...refused })));
    expect(r.events.map((e) => e.severity).sort()).toEqual(["High", "Low"]);
    const denied = r.events.find((e) => e.severity === "Low")!;
    expect(denied.description).toMatch(/\[DENIED: 403 Forbidden\]$/);
    for (const e of r.events) expect(e.description.length).toBeLessThanOrEqual(600);
  });
});

describe("parseK8sAudit — impersonated calls (#4320)", () => {
  const caller = { user: { username: "alice@acme.example" }, sourceIPs: ["192.0.2.10"] };
  const list = { verb: "list", objectRef: { resource: "secrets", namespace: "default" } };
  const call = (over: object = {}): object => event({ ...caller, ...list, ...over });
  const as = (username: string, groups?: string[]): object => ({
    impersonatedUser: { username, ...(groups ? { groups } : {}) },
  });
  const plainText = "K8s list secrets in default by alice@acme.example from 192.0.2.10";

  it("names the real caller, then the account and groups the call ran as, without changing the grade", () => {
    const acting = call(as("system:admin", ["system:authenticated", "system:masters"]));
    const row = parseK8sAudit(ndjson(acting)).events[0];
    const plain = parseK8sAudit(ndjson(call())).events[0];
    expect(row.description).toBe(`${plainText} impersonating system:admin (groups system:masters)`);
    expect(row.severity).toBe(plain.severity);
    expect(row.mitreTechniques).toEqual(plain.mitreTechniques);
  });

  it("keeps each impersonated account and group set on its own row", () => {
    const accounts = parseK8sAudit(ndjson(call(as("system:admin")), call(as("bob@acme.example")), call()));
    expect(accounts.events).toHaveLength(3);
    const groups = parseK8sAudit(
      ndjson(call(as("bob", ["dev"])), call(as("bob", ["system:masters"])), call(as("bob", ["dev"]))),
    );
    expect(groups.events.map((e) => e.count ?? 1).sort()).toEqual([1, 2]);
  });

  it("keeps apart impersonated names and groups that differ only by case, which Kubernetes tells apart", () => {
    const names = parseK8sAudit(ndjson(call(as("alice")), call(as("Alice"))));
    expect(names.events).toHaveLength(2);
    const groups = parseK8sAudit(ndjson(call(as("bob", ["dev"])), call(as("bob", ["Dev"]))));
    expect(groups.events).toHaveLength(2);
  });

  it("reads an event without an impersonated account as before", () => {
    const r = parseK8sAudit(ndjson(call(), call({ impersonatedUser: {} })));
    expect(r.events).toHaveLength(1);
    expect(r.events[0]).toMatchObject({ description: plainText, count: 2 });
  });

  it("does not let an impersonated name or group write a result note", () => {
    const r = parseK8sAudit(ndjson(call(as("bob\n[DENIED: 403]", ["[DENIED: 401]"]))));
    expect(r.events[0].description).toBe(`${plainText} impersonating bob DENIED: 403 (groups DENIED: 401)`);
  });

  const longObject = {
    verb: "create",
    objectRef: { resource: "pods", subresource: "exec", namespace: "n".repeat(63), name: "p".repeat(400) },
  };
  const refused = { responseStatus: { code: 403, reason: "Forbidden" } };

  it("keeps the clause and the result when the object name is very long", () => {
    const acting = call({ ...longObject, ...refused, ...as("system:admin", ["system:masters"]) });
    const { description } = parseK8sAudit(ndjson(acting)).events[0];
    expect(description).toContain(" impersonating system:admin (groups system:masters)");
    expect(description).toMatch(/\[DENIED: 403 Forbidden\]$/);
    expect(description.length).toBeLessThanOrEqual(600);
  });

  it("keeps the clause when more than 10 addresses are counted", () => {
    const calls = Array.from({ length: 12 }, (_, i) =>
      call({ sourceIPs: [`192.0.2.${i + 1}`], ...as("bob") }),
    );
    const r = parseK8sAudit(ndjson(...calls));
    expect(r.events).toHaveLength(1);
    expect(r.events[0].description).toContain("from 12 different addresses impersonating bob");
  });

  it("never pushes the caller or address out with a long impersonated name and group", () => {
    const username = `system:serviceaccount:${"n".repeat(63)}:${"s".repeat(49)}`;
    const long = (tail: string): object =>
      call({
        ...longObject,
        ...refused,
        user: { username },
        sourceIPs: ["2001:db8::1"],
        ...as(`${"b".repeat(316)}${tail}`, ["g".repeat(317)]),
      });
    const r = parseK8sAudit(ndjson(long("a"), long("c")));
    expect(r.events).toHaveLength(2);
    expect(new Set(r.events.map((e) => e.description)).size).toBe(2);
    for (const { description } of r.events) {
      expect(description).toContain(` by ${username.slice(0, 120)} from 2001:db8::1 impersonating b`);
      expect(description).toMatch(/\[DENIED: 403 Forbidden\]$/);
      expect(description.length).toBeLessThanOrEqual(600);
    }
  });
});

describe("detectImportKind — routes k8s audit logs", () => {
  it("detects an audit.k8s.io event (NDJSON) as k8s", () => {
    expect(detectImportKind("audit.log", ndjson(event({})))).toBe("k8s");
  });
  it("detects an EventList batch as k8s", () => {
    const batch = JSON.stringify({ kind: "EventList", apiVersion: "audit.k8s.io/v1", items: [event({})] });
    expect(detectImportKind("audit.json", batch)).toBe("k8s");
  });
});

// #4418: the account, the verb and the result were only in the row text, so synthesis could not tell
// one account's secret listing from another's.
describe("parseK8sAudit — structured record (#4418)", () => {
  const listing = (user: string, over: object = {}): object =>
    event({
      auditID: `id-${user}`,
      verb: "list",
      user: { username: user },
      objectRef: { resource: "secrets" },
      ...over,
    });
  const recordOf = (...evs: object[]) => parseK8sAudit(ndjson(...evs)).events[0].canonical!;

  it("names the account, the verb and resource, and the result", () => {
    const c = recordOf(listing("bob"));
    expect(c.event).toEqual({
      category: "other",
      type: "api-call",
      action: "list secrets",
      outcome: "success",
    });
    expect(c.actor).toEqual({ kind: "account", name: "bob" });
    expect(c.subject).toBeUndefined();
    expect(c.target).toBeUndefined();
    expect(c.cloud).toBeUndefined();
    expect(c.network?.source?.address).toBeUndefined();
    expect(c.time.observed).toBe("2024-08-01T12:00:00.000000Z");
    expect(c.producer.importer).toBe("k8s-audit");
    expect(c.evidence.rawRecords).toEqual([{ source: "k8s-audit", locator: "record:0", recordId: "id-bob" }]);
    expect(canonicalConformanceIssues(c)).toEqual([]);
  });

  it("names a service account as a cloud principal, and the object with its namespace", () => {
    const c = recordOf(
      listing("system:serviceaccount:demo:deployer", {
        verb: "create",
        objectRef: { resource: "pods", subresource: "exec", namespace: "demo", name: "web-1" },
        responseStatus: { code: 101 },
      }),
    );
    expect(c.actor).toEqual({ kind: "cloud_principal", name: "system:serviceaccount:demo:deployer" });
    expect(c.event.action).toBe("create pods/exec");
    expect(c.event.outcome).toBe("success");
    expect(c.target).toEqual({ kind: "other", name: "demo/web-1" });
  });

  it("keeps the real caller as the actor of an impersonated call", () => {
    const c = recordOf(listing("alice", { impersonatedUser: { username: "bob" } }));
    expect(c.actor).toEqual({ kind: "account", name: "alice" });
    expect(c.subject).toEqual({ kind: "account", name: "bob" });
  });

  it("marks a refused call as a failure", () => {
    const c = recordOf(listing("bob", { responseStatus: { code: 403, reason: "Forbidden" } }));
    expect(c.event.outcome).toBe("failure");
  });

  it("sets no result when the log holds none", () => {
    const c = recordOf(listing("bob", { responseStatus: undefined }));
    expect(c.event).not.toHaveProperty("outcome");
  });

  it("keeps the record and the addresses on a collapsed row", () => {
    const r = parseK8sAudit(ndjson(listing("bob"), listing("bob", { auditID: "id-two" })));
    expect(r.events).toHaveLength(1);
    expect(r.events[0].count).toBe(2);
    const row = stampLabelAddresses(r.events[0]);
    expect(row.canonical?.actor?.name).toBe("bob");
    expect(row.canonical?.producer.importer).toBe("k8s-audit");
    expect(row.canonical?.labelAddresses).toEqual([{ address: "10.0.5.9", role: "source" }]);
  });

  it("points at the record's place in the file on the ledger path too", async () => {
    const located: (string | undefined)[] = [];
    const r = await parseK8sAuditGated(ndjson(listing("alice"), listing("bob")), {
      recordLedger: {
        classify: async (identities) => identities.map(() => "new" as const),
        provenance: {
          groupOf: (key: string) => key,
          onMember: (_group: string, _ref: unknown, locator?: string) => located.push(locator),
        },
      },
    });
    expect(r.events.map((e) => e.canonical?.evidence.rawRecords[0].locator).sort()).toEqual([
      "record:0",
      "record:1",
    ]);
    expect(located.sort()).toEqual(["record:0", "record:1"]);
  });

  // #4426: each locator is the record's own position, past a skipped record and a batch boundary.
  it("numbers every record by its place in the file across a duplicate and a batch boundary", async () => {
    const total = LINE_GATE_BATCH + 3;
    const text = ndjson(...Array.from({ length: total }, (_, i) => listing("bob", { auditID: `demo-${i}` })));
    const located: (string | undefined)[] = [];
    let seen = 0;
    const r = await parseK8sAuditGated(text, {
      recordLedger: {
        // Only the first record of the file is already held.
        classify: async (identities) => identities.map(() => (seen++ === 0 ? "duplicate" : "new")),
        provenance: {
          groupOf: (key: string) => key,
          onMember: (_group: string, _ref: unknown, locator?: string) => located.push(locator),
        },
      },
    });
    expect(seen).toBe(total);
    expect(r.dropped).toBe(0);
    expect(located).toEqual(Array.from({ length: total - 1 }, (_, i) => `record:${i + 1}`));
  });
});

// #4418: burst grouping reads a name's number as noise, so four accounts became one row naming one.
describe("Kubernetes accounts that differ only by a number", () => {
  const listing = (i: number, username: string, namespace: string) =>
    JSON.stringify({
      kind: "Event",
      apiVersion: "audit.k8s.io/v1",
      auditID: `demo-${i}`,
      stage: "ResponseComplete",
      verb: "list",
      user: { username },
      objectRef: { resource: "secrets", namespace },
      responseStatus: { code: 200 },
      requestReceivedTimestamp: `2026-03-08T10:00:0${i}.000000Z`,
    });
  const promptRows = (lines: string[]) =>
    collapseForPrompt(
      parseK8sAudit(lines.join("\n")).events.map((e, i) => ({
        ...e,
        id: `k${i}`,
        relatedFindingIds: [],
        sourceScreenshots: [],
      })),
    ).events;

  it("each keep a row of their own", () => {
    const rows = promptRows(
      [1, 2, 3, 4].map((i) => listing(i, `system:serviceaccount:demo:alice-${i}`, "demo")),
    );
    expect(rows).toHaveLength(4);
  });

  it("while one account's repeats still share a row", () => {
    const rows = promptRows([1, 2, 3, 4].map((i) => listing(i, "alice", `demo-${i}`)));
    expect(rows).toHaveLength(1);
  });
});
