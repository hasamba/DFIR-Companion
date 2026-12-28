// #4330 — a new disk, image or snapshot is not a transfer to another account. A copy from another project
// and a grant that lets an outsider copy the data are.
import { describe, expect, it } from "vitest";
import { parseCloudActivity } from "../../src/analysis/cloudActivityImport.js";
import { deriveCockpitStoryYielding } from "../../src/analysis/cockpitStoryYielding.js";
import { gcpServiceAccountJoins } from "../../src/analysis/gcpServiceAccountJoin.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";

type Row = Record<string, unknown>;
const SNAPSHOT = "projects/acme/global/snapshots/s1";
const DISK = "projects/acme/zones/z1/disks/d1";
const AGENT = "service-123456789012@container-engine-robot.iam.gserviceaccount.com";
const SA = "svc@acme.iam.gserviceaccount.com";
const ACCOUNT = `serviceAccount:${SA}`;
const DENIED = { code: 7, message: "PERMISSION_DENIED" };

const call = (method: string, resourceName: string, over: Row = {}, caller = "alice@acme.example"): Row => ({
  timestamp: "2026-05-02T10:00:00.000Z",
  logName: "projects/acme/logs/cloudaudit.googleapis.com%2Factivity",
  resource: { type: "gce_snapshot", labels: { project_id: "acme" } },
  protoPayload: {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    serviceName: "compute.googleapis.com",
    methodName: method,
    resourceName,
    authenticationInfo: { principalEmail: caller },
    status: {},
    ...over,
  },
});
const rowsOf = (...records: Row[]) => parseCloudActivity(JSON.stringify(records)).events;
const direct = (...records: Row[]) => rowsOf(...records).filter((e) => !/account join/.test(e.description));
const grade = (record: Row) => {
  const [row] = direct(record);
  return [row.severity, [...row.mitreTechniques].sort().join(",")];
};
const share = (
  member: string,
  role = "roles/compute.storageAdmin",
  action = "ADD",
  over: Row = {},
  snapshot = SNAPSHOT,
): Row =>
  call("v1.compute.snapshots.setIamPolicy", snapshot, {
    serviceData: { policyDelta: { bindingDeltas: [{ action, role, member }] } },
    ...over,
  });

describe("creating a disk, image or snapshot in Google Cloud (#4330)", () => {
  it.each([
    ["v1.compute.snapshots.insert", SNAPSHOT, "T1578.001"],
    ["v1.compute.images.insert", "projects/acme/global/images/i1", "T1578.001"],
    ["v1.compute.disks.createSnapshot", DISK, "T1578.001"],
    ["v1.compute.disks.insert", DISK, ""],
    ["v1.compute.regionDisks.insert", "projects/acme/regions/r1/disks/d1", ""],
  ])("%s is Low and no transfer", (method, resource, mitre) => {
    expect(grade(call(method, resource))).toEqual(["Low", mitre]);
  });

  it("gives a snapshot of Google's own schedule no technique", () => {
    expect(grade(call("v1.compute.snapshots.insert", SNAPSHOT, {}, AGENT))).toEqual(["Low", ""]);
  });

  it.each([
    ["sourceDisk", "projects/globex/zones/z1/disks/d9"],
    ["sourceSnapshot", "https://www.googleapis.com/compute/v1/projects/globex/global/snapshots/s9"],
    [
      "sourceInstantSnapshot",
      "https://compute.googleapis.com/compute/beta/projects/globex/zones/z1/instantSnapshots/s9",
    ],
  ])("a copy with a %s in another project is High and says from where", (name, source) => {
    const record = call("v1.compute.snapshots.insert", SNAPSHOT, { request: { [name]: source } });
    expect(grade(record)).toEqual(["High", "T1537"]);
    expect(direct(record)[0].description).toContain("with its source in project globex");
  });

  it.each([
    ["the same project", "projects/acme/zones/z1/disks/d1"],
    ["a path without a project", "zones/z1/disks/d1"],
    ["a project number, which may be the same project", "projects/123456789012/zones/z1/disks/d1"],
  ])("a source in %s stays Low", (_name, sourceDisk) => {
    expect(grade(call("v1.compute.snapshots.insert", SNAPSHOT, { request: { sourceDisk } }))[0]).toBe("Low");
  });

  it("reads the source image of an image, but not Google's public ones", () => {
    const image = (project: string) =>
      grade(
        call("v1.compute.images.insert", "projects/acme/global/images/i1", {
          request: { sourceImage: `projects/${project}/global/images/i9` },
        }),
      )[0];
    expect(image("globex")).toBe("High");
    expect(image("globex-cloud")).toBe("High");
    expect(image("debian-cloud")).toBe("Low");
  });

  it("does not read the image a disk boots from", () => {
    const request = { sourceImage: "projects/globex/global/images/i9" };
    expect(grade(call("v1.compute.disks.insert", DISK, { request }))).toEqual(["Low", ""]);
  });

  it("a refused copy moved nothing", () => {
    const request = { sourceDisk: "projects/globex/zones/z1/disks/d9" };
    const record = call("v1.compute.snapshots.insert", SNAPSHOT, { request, status: DENIED });
    expect(grade(record)).toEqual(["Medium", "T1578.001"]);
    expect(direct(record)[0].description).not.toContain("with its source");
  });

  it("keeps a copy from another project apart from the caller's routine ones", () => {
    const from = (project: string) =>
      call("v1.compute.snapshots.insert", SNAPSHOT, {
        request: { sourceDisk: `projects/${project}/zones/z1/disks/d9` },
      });
    const rows = direct(from("acme"), from("globex"), from("initech"));
    expect(rows.map((r) => r.severity).sort()).toEqual(["High", "High", "Low"]);
  });
});

describe("sharing a snapshot in Google Cloud (#4330)", () => {
  it.each([
    ["the public", share("allAuthenticatedUsers")],
    [
      "another project's service account",
      share(ACCOUNT, undefined, "ADD", {}, "projects/globex/global/snapshots/s1"),
    ],
    ["a user outside the caller's domain", share("user:bob@globex.example")],
  ])("with %s is High", (_name, record) => {
    const [severity, mitre] = grade(record);
    expect(severity).toBe("High");
    expect(mitre).toContain("T1537");
  });

  it.each([
    ["inside the project", share(ACCOUNT), "Medium"],
    ["with a colleague", share("user:bob@acme.example"), "Medium"],
    ["with a role that cannot copy", share("user:bob@globex.example", "roles/compute.viewer"), "Medium"],
    ["taken back", share("user:bob@globex.example", undefined, "REMOVE"), "Low"],
    ["refused", share("user:bob@globex.example", undefined, "ADD", { status: DENIED }), "Medium"],
    ["with no delta in the record", call("v1.compute.snapshots.setIamPolicy", SNAPSHOT), "Medium"],
  ])("%s is no transfer", (_name, record, severity) => {
    const [got, mitre] = grade(record);
    expect(got).toBe(severity);
    expect(mitre).not.toContain("T1537");
  });
});

describe("what reads those grades (#4330)", () => {
  const join = (record: Row) => gcpServiceAccountJoins([record])[0];
  const asAccount = (record: Row): Row => ({
    ...record,
    protoPayload: { ...(record.protoPayload as Row), authenticationInfo: { principalEmail: SA } },
  });

  it("the service account row follows the copy and the share", () => {
    expect(join(call("v1.compute.snapshots.insert", SNAPSHOT, {}, SA)).severity).toBe("Low");
    const request = { sourceDisk: "projects/globex/zones/z1/disks/d9" };
    const copy = join(call("v1.compute.snapshots.insert", SNAPSHOT, { request }, SA));
    expect([copy.severity, copy.mitre]).toEqual(["High", ["T1537"]]);
    const shared = join(asAccount(share("allUsers")));
    expect([shared.severity, shared.mitre]).toEqual(["High", ["T1537"]]);
  });

  it("the Now screen shows Exfiltration for a share, not for a scheduled snapshot or a new disk", async () => {
    const stages = async (...records: Row[]): Promise<string[]> => {
      const forensicTimeline = rowsOf(...records).map((e, i): ForensicEvent => ({
        ...e,
        id: `e${i}`,
        relatedFindingIds: [],
        sourceScreenshots: [],
      }));
      const story = await deriveCockpitStoryYielding({ ...emptyState("c1"), forensicTimeline });
      return story.stages.map((s) => s.tactic);
    };
    const routine = [
      call("v1.compute.snapshots.insert", SNAPSHOT, {}, AGENT),
      call("v1.compute.disks.insert", DISK),
    ];
    expect(await stages(...routine)).toEqual([]);
    expect(await stages(share("allUsers"))).toEqual(["Exfiltration"]);
  });
});
