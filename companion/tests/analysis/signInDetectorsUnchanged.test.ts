// #4386 — the unusual-sign-in record must not change what the spray, MFA-fatigue, MFA-skip and
// sign-in-after-failures checks read or report. The snapshot was written before that record existed.
import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AuthObservationStore } from "../../src/analysis/authObservationStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";

const TENANT = "00000000-0000-4000-8000-00000000000a";
const BASE = Date.parse("2026-06-10T10:00:00Z");
const iso = (min: number) => new Date(BASE + min * 60_000).toISOString();
const BAD = "203.0.113.7";
const HOME = "198.51.100.20";
const INSIDE = "198.51.100.77";

function signIn(n: number, at: number, user: string, errorCode: number, ip: string, extra = "") {
  return {
    id: `00000000-0000-4000-9000-${String(n).padStart(12, "0")}`,
    createdDateTime: iso(at),
    userPrincipalName: `${user}@acme.example`,
    appDisplayName: "Office 365 Exchange Online",
    ipAddress: ip,
    resourceTenantId: TENANT,
    homeTenantId: TENANT,
    status: { errorCode, ...(extra ? { additionalDetails: extra } : {}) },
  };
}
const location = {
  id: "Directory_1",
  activityDisplayName: "Add named location",
  activityDateTime: iso(-600),
  result: "success",
  category: "Policy",
  initiatedBy: { user: { id: "u-admin", userPrincipalName: "admin@acme.example", ipAddress: BAD } },
  targetResources: [
    {
      id: "loc-1",
      displayName: "branch egress",
      type: "Policy",
      modifiedProperties: [
        {
          displayName: "NamedLocation",
          oldValue: null,
          newValue: JSON.stringify({
            id: "loc-1",
            displayName: "branch egress",
            ipRanges: [{ cidrAddress: `${INSIDE}/32` }],
            isTrusted: true,
          }),
        },
      ],
    },
  ],
};
const denied = "MFA denied; user declined the authentication";
const first = [
  location,
  ...["alice", "bob", "carol"].map((u, i) => signIn(10 + i, i * 20, u, 50126, BAD)),
  signIn(20, 1, "erin", 500121, BAD, denied),
  signIn(21, 3, "erin", 500121, BAD, denied),
  signIn(30, 30, "frank", 50079, BAD),
];
const second = [
  ...["dave", "erin", "frank"].map((u, i) => signIn(40 + i, 60 + i * 20, u, 50126, BAD)),
  signIn(50, 5, "erin", 500121, BAD, denied),
  signIn(51, 7, "erin", 0, HOME),
  signIn(52, 45, "frank", 0, INSIDE),
  signIn(53, 120, "alice", 0, HOME),
];

const otherSources = {
  okta: JSON.stringify([
    {
      uuid: "okta-1",
      published: iso(5_000_000),
      eventType: "user.session.start",
      outcome: { result: "SUCCESS" },
      actor: { type: "User", alternateId: "erin@acme.example" },
      client: { ipAddress: "192.0.2.9", geographicalContext: { country: "Germany" } },
    },
  ]),
  gws: JSON.stringify([
    {
      kind: "admin#reports#activity",
      id: { time: iso(5_000_001), applicationName: "login", uniqueQualifier: "g1" },
      actor: { email: "erin@acme.example", callerType: "USER" },
      ipAddress: "192.0.2.10",
      events: [{ type: "login", name: "login_success", parameters: [] }],
    },
  ]),
  aws: JSON.stringify({
    Records: [
      {
        eventID: "aws-1",
        eventTime: iso(5_000_002),
        eventSource: "signin.amazonaws.com",
        eventName: "ConsoleLogin",
        sourceIPAddress: "192.0.2.11",
        userIdentity: { type: "IAMUser", arn: "arn:aws:iam::111122223333:user/alice" },
        responseElements: { ConsoleLogin: "Success" },
      },
    ],
  }),
};

const DERIVED = /^(Password-spray|Possible MFA fatigue|MFA skipped|Sign-in after)/;

async function run(noise: boolean) {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-unchanged-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const store = new AuthObservationStore(cases, 168);
  const records = new CloudRecordStore(cases);
  const pipeline = new AnalysisPipeline({
    stateStore,
    authObservationStore: store,
    cloudRecordStore: records,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const opts = (p: string) => ({ label: `${p}.json`, idPrefix: p, importedAt: "2026-06-12T00:00:00Z" });
  const undo = async (label: string) =>
    records.setBatchesActive("c1", await records.claimBatches("c1", label), false);
  const forgetPruned = () =>
    (store as unknown as { lastPrunedAtMs: Map<string, number> }).lastPrunedAtMs.clear();
  const importNoise = async (tag: string) => {
    if (!noise) return;
    await pipeline.importOkta("c1", otherSources.okta, opts(`${tag}o`));
    await pipeline.importGoogleWorkspace("c1", otherSources.gws, opts(`${tag}g`));
    await pipeline.importAws("c1", otherSources.aws, opts(`${tag}a`));
  };
  await importNoise("x");
  await pipeline.importM365("c1", JSON.stringify(first), opts("m1"));
  forgetPruned();
  await pipeline.importM365("c1", JSON.stringify(second), opts("m2"));
  forgetPruned();
  await importNoise("y");
  const snapshot = async () => {
    const state = await stateStore.load("c1");
    const derived = state.forensicTimeline
      .filter((e) => DERIVED.test(e.description))
      .map((e) => `${e.severity} ${e.description}`)
      .sort();
    const window = await store.queryWindow("c1", iso(-100_000), { sprayOnly: true });
    const page = await store.queryPage("c1", {});
    return { derived, window: window.observations, page: page.observations };
  };
  const before = await snapshot();
  await undo("m2.json");
  if (noise) await undo("yo.json");
  if (noise) await undo("ya.json");
  const afterUndo = await snapshot();
  return { before, afterUndo };
}

describe("sign-in detectors are unchanged by the unusual-sign-in record (#4386)", () => {
  it("report and read the same with M365 uploads alone", async () => {
    const r = await run(false);
    const text = r.before.derived.join("\n");
    expect(text).toContain("MFA fatigue");
    expect(text).toContain("MFA skipped through a trusted location");
    expect(text).toContain("Password-spray");
    expect(r).toMatchSnapshot();
  });

  it("report and read the same when Okta, Google and AWS sign-ins join the case", async () => {
    expect(await run(true)).toEqual(await run(false));
  });
});
