import { describe, it, expect } from "vitest";
import { holdsWrappedRows, splitCrowdstrikeFile, innerRecord } from "../../src/analysis/crowdstrikeUnwrap.js";
import { isCrowdstrikeWrapper } from "../../src/analysis/crowdstrikeImport.js";
import { detectImportKind } from "../../src/analysis/importDetect.js";

// #2592 Part 3 — LogScale / Next-Gen SIEM rows wrapping third-party data. Synthetic only.
const okta = (n: number) => ({
  uuid: `u${n}`,
  published: "2024-11-12T08:00:00.000Z",
  eventType: "user.session.start",
  actor: { alternateId: `user${n}@example.com`, type: "User" },
  outcome: { result: "SUCCESS" },
  client: { ipAddress: "198.51.100.20" },
});
const wrapOkta = (n: number) => ({
  "@timestamp": 1731398400000,
  "@rawstring": JSON.stringify(okta(n)),
  "#repo": "3pi_okta",
  "#type": "okta-sso",
});
const sensor = (n: number) => ({
  "#event_simpleName": "DnsRequest",
  aid: "a",
  ComputerName: "WS-01",
  ContextTimeStamp: "1731399999",
  DomainName: `h${n}.example.com`,
  "@rawstring": "{}",
  "#repo": "base_sensor",
});
const gcpAudit = {
  protoPayload: {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    methodName: "io.k8s.core.v1.configmaps.get",
    serviceName: "k8s.io",
    authenticationInfo: { principalEmail: "svc@example.com" },
  },
  logName: "projects/p/logs/cloudaudit.googleapis.com%2Fdata_access",
  timestamp: "2024-11-12T08:00:00Z",
  resource: { type: "k8s_cluster" },
};
const nd = (...r: unknown[]) => r.map((x) => JSON.stringify(x)).join("\n");

describe("wrapper detection", () => {
  it("claims raw and parsed wrappers, not sensor rows or Vendor without LogScale metadata", () => {
    expect(isCrowdstrikeWrapper(wrapOkta(1))).toBe(true);
    expect(isCrowdstrikeWrapper({ "@timestamp": 1, Vendor: gcpAudit })).toBe(true);
    expect(isCrowdstrikeWrapper({ "#repo": "x", "Vendor.protoPayload.methodName": "m" })).toBe(true);
    expect(isCrowdstrikeWrapper(sensor(1))).toBe(false);
    expect(isCrowdstrikeWrapper({ Vendor: gcpAudit })).toBe(false);
  });
  it("a file of wrapped rows detects as crowdstrike; a plain GCP audit file still detects as before", () => {
    expect(detectImportKind("export.ndjson", nd(wrapOkta(1), wrapOkta(2)))).toBe("crowdstrike");
    const csv = "@timestamp,#repo,Vendor.protoPayload.methodName\n1731398400000,gcp,io.k8s.get\n";
    expect(detectImportKind("export.csv", csv)).toBe("crowdstrike");
    expect(detectImportKind("audit.json", nd(gcpAudit))).not.toBe("crowdstrike");
  });
});

describe("a routed record keeps its place in the upload (#4191)", () => {
  const syslog = { "@timestamp": 1731398400000, "@rawstring": "<13>fw01 deny", "#repo": "3pi_syslog" };
  it("per group, in JSON lines", () => {
    const s = splitCrowdstrikeFile(nd(sensor(1), wrapOkta(1), syslog, wrapOkta(2)));
    expect(s.falconIndexes).toEqual([0]);
    expect(s.places.get("okta")).toEqual([1, 3]);
    expect(s.places.get("siem")).toEqual([2]);
  });
  it("per group, in CSV", () => {
    const cell = (v: unknown) => `"${String(v).replace(/"/g, '""')}"`;
    const line = (r: Record<string, unknown>) =>
      ["@timestamp", "@rawstring", "#repo"].map((k) => cell(r[k])).join(",");
    const csv = ["@timestamp,@rawstring,#repo", ...[syslog, wrapOkta(1), syslog, wrapOkta(2)].map(line)];
    const s = splitCrowdstrikeFile(csv.join("\n"));
    expect(s.places.get("okta")).toEqual([1, 3]);
    expect(s.places.get("siem")).toEqual([0, 2]);
  });
  it("tells a file that holds wrapped rows from one that does not", () => {
    expect(holdsWrappedRows(nd(sensor(1), wrapOkta(1)))).toBe(true);
    expect(holdsWrappedRows(nd({ "@timestamp": 1, Vendor: gcpAudit }))).toBe(true);
    expect(holdsWrappedRows(nd(sensor(1)))).toBe(false);
    expect(holdsWrappedRows(nd(gcpAudit, { note: "Vendor @rawstring" }))).toBe(false);
  });
});

describe("splitCrowdstrikeFile", () => {
  it("routes wrapped Okta JSON to the Okta importer, untouched (AC19)", () => {
    const s = splitCrowdstrikeFile(nd(wrapOkta(1)));
    expect([...s.groups.keys()]).toEqual(["okta"]);
    expect(s.groups.get("okta")![0]).toEqual(okta(1));
  });
  it("a plain syslog line goes to the SIEM importer, timed by @timestamp, with #repo kept (AC20)", () => {
    const s = splitCrowdstrikeFile(
      nd({
        "@timestamp": 1731398400000,
        "@rawstring": "<13>Nov 12 08:00:00 fw01 sshd[1]: Failed password",
        "#repo": "3pi_syslog",
      }),
    );
    const row = s.groups.get("siem")![0];
    expect(row["message"]).toContain("Failed password");
    expect(row["@timestamp"]).toBe("2024-11-12T08:00:00.000Z");
    expect(row["LogScale_repo"]).toBe("3pi_syslog");
  });
  it("splits a mixed file row by row, whatever comes first (AC21)", () => {
    for (const text of [
      nd(sensor(1), wrapOkta(1), sensor(2), wrapOkta(2)),
      nd(wrapOkta(1), wrapOkta(2), sensor(1), sensor(2)),
    ]) {
      const s = splitCrowdstrikeFile(text);
      expect(s.falcon).toHaveLength(2);
      expect(s.groups.get("okta")).toHaveLength(2);
    }
  });
  it("one repo carrying two inner formats is split by each row's own format", () => {
    const syslog = { "@timestamp": 1731398400000, "@rawstring": "plain text line", "#repo": "3pi_okta" };
    const s = splitCrowdstrikeFile(nd(syslog, wrapOkta(1)));
    expect(s.groups.get("okta")).toHaveLength(1);
    expect(s.groups.get("siem")).toHaveLength(1);
  });
  it("parsed GKE audit under Vendor (nested and dotted) goes to the GCP audit importer", () => {
    const nested = { "@timestamp": 1731398400000, "#repo": "3pi_gcp", Vendor: gcpAudit };
    const dotted = {
      "@timestamp": 1731398400000,
      "#repo": "3pi_gcp",
      "Vendor.protoPayload.methodName": "io.k8s.core.v1.configmaps.get",
      "Vendor.protoPayload.serviceName": "k8s.io",
      "Vendor.protoPayload.response.spec.volumes[0].projected.sources[1].configMap.name": "kube-root-ca.crt",
      "Vendor.logName": "projects/p/logs/cloudaudit.googleapis.com%2Fdata_access",
      "Vendor.timestamp": "2024-11-12T08:00:00Z",
    };
    const inner = innerRecord(dotted)!;
    expect((inner["protoPayload"] as Record<string, unknown>)["methodName"]).toBe(
      "io.k8s.core.v1.configmaps.get",
    );
    const volumes = (inner["protoPayload"] as { response: { spec: { volumes: unknown } } }).response.spec
      .volumes;
    expect(Array.isArray(volumes)).toBe(true);
    for (const row of [nested, dotted]) {
      const s = splitCrowdstrikeFile(nd(row));
      const kinds = [...s.groups.keys()];
      expect(kinds).toHaveLength(1);
      expect(["siem", "csv", "log", "unknown"]).not.toContain(kinds[0]);
    }
  });
  it("a Google Workspace activity goes to the Workspace importer, raw, nested and dotted (#4200)", () => {
    const activity = {
      kind: "admin#reports#activity",
      id: { time: "2024-11-12T08:00:00.000Z", uniqueQualifier: "7", applicationName: "login" },
      actor: { email: "jdoe@example.com" },
      ipAddress: "198.51.100.20",
      events: [{ type: "login", name: "suspicious_login" }],
    };
    const outer = { "@timestamp": 1731398400000, "#repo": "3pi_workspace" };
    const dotted = {
      ...outer,
      "Vendor.kind": activity.kind,
      "Vendor.id.time": activity.id.time,
      "Vendor.id.uniqueQualifier": activity.id.uniqueQualifier,
      "Vendor.id.applicationName": activity.id.applicationName,
      "Vendor.actor.email": activity.actor.email,
      "Vendor.ipAddress": activity.ipAddress,
      "Vendor.events[0].type": "login",
      "Vendor.events[0].name": "suspicious_login",
    };
    for (const row of [
      { ...outer, "@rawstring": JSON.stringify(activity) },
      { ...outer, Vendor: activity },
      dotted,
    ]) {
      const s = splitCrowdstrikeFile(nd(row));
      expect([...s.groups.entries()]).toEqual([["gws", [activity]]]);
    }
  });
  it("a wrapped Google Workspace API page is split into its activities (#4206)", () => {
    const activity = (n: number, over: object = {}) => ({
      kind: "admin#reports#activity",
      id: { time: "2024-11-12T08:00:00.000Z", uniqueQualifier: `${n}`, applicationName: "login" },
      events: [{ type: "login", name: "suspicious_login" }],
      ...over,
    });
    const page = (over: object) => ({ kind: "admin#reports#activities", etag: "e", ...over });
    const wrap = (inner: object) => ({
      "@timestamp": 1731398400000,
      "#repo": "3pi_workspace",
      "@rawstring": JSON.stringify(inner),
    });
    const own = activity(4, { items: [activity(9)] }); // an activity, not a page
    const s = splitCrowdstrikeFile(
      nd(
        wrap(page({})),
        wrap(page({ items: [activity(1), activity(2)] })),
        wrap(page({ items: [] })),
        wrap(page({ items: [activity(3)] })),
        wrap(own),
      ),
    );
    expect(s.wrapped).toBe(5);
    expect([...s.groups.entries()]).toEqual([["gws", [activity(1), activity(2), activity(3), own]]]);
    expect(s.places.get("gws")).toEqual([1, 1, 3, 4]);
  });
  it("drops prototype-polluting and oversized dotted paths", () => {
    const inner = innerRecord({
      "#repo": "x",
      "Vendor.__proto__.polluted": "1",
      "Vendor.a[100000].b": "2",
      "Vendor.ok": "3",
    })!;
    expect(inner).toEqual({ ok: "3" });
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
  });
  it("wrapped GCP flow and app logs sharing top-level keys are each routed by their own content", () => {
    const flow = {
      logName: "projects/p/logs/compute.googleapis.com%2Fvpc_flows",
      timestamp: "2024-11-12T08:00:00Z",
      jsonPayload: {
        connection: { src_ip: "10.0.0.1", dest_ip: "203.0.113.5", src_port: 1, dest_port: 443, protocol: 6 },
        bytes_sent: "10",
        start_time: "2024-11-12T08:00:00Z",
        end_time: "2024-11-12T08:00:05Z",
      },
    };
    const app = {
      logName: "projects/p/logs/myapp",
      timestamp: "2024-11-12T08:00:00Z",
      jsonPayload: { message: "hello" },
    };
    const w = (r: unknown) => ({
      "@timestamp": 1731398400000,
      "#repo": "3pi_gcp",
      "@rawstring": JSON.stringify(r),
    });
    const a = splitCrowdstrikeFile(nd(w(flow), w(app)));
    const b = splitCrowdstrikeFile(nd(w(app), w(flow)));
    const sizes = (s: ReturnType<typeof splitCrowdstrikeFile>) =>
      [...s.groups.entries()].map(([k, v]) => `${k}:${v.length}`).sort();
    expect(sizes(a)).toEqual(sizes(b));
    expect(a.groups.size).toBe(2);
  });
  it("keeps each Falcon row's index in the original file", () => {
    const sensorOnly = { "#event_simpleName": "DnsRequest", aid: "a", DomainName: "x.example.com" };
    const s = splitCrowdstrikeFile(nd(wrapOkta(1), sensorOnly, wrapOkta(2), sensorOnly));
    expect(s.falconIndexes).toEqual([1, 3]);
  });
  it("a plain Falcon file reports no wrapped rows", () => {
    const sensorOnly = { "#event_simpleName": "DnsRequest", aid: "a", DomainName: "x.example.com" };
    expect(splitCrowdstrikeFile(nd(sensorOnly, sensorOnly)).wrapped).toBe(0);
  });
});
