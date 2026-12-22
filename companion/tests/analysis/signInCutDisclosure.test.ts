// #4018 — the sign-in pattern passes read the stored sign-in history up to a cap. A capped read is
// said in the import note whether or not a row fired. All values are synthetic.
import { describe, it, expect } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AuthObservationStore, type StoredAuthObservation } from "../../src/analysis/authObservationStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import type { InvestigationState } from "../../src/analysis/stateTypes.js";

const TENANT = "00000000-0000-4000-8000-00000000000a";
const BOTH =
  "MFA-fatigue and sign-in-after-failures detection read a truncated sign-in history: the newest sign-ins were not checked";
const CUT = /truncated sign-in history/g;

const filler: StoredAuthObservation = {
  timestamp: "2026-06-01T09:00:00.000Z",
  account: "filler@example.com",
  sourceIp: "192.0.2.10",
  hostOrTenant: TENANT,
  outcome: "success",
  locator: "record:0",
  importer: "m365",
  importBatch: "old",
};
const PAGE = Array.from({ length: 5_000 }, () => filler);

async function harness(cap: { pages?: boolean; window?: boolean } = {}) {
  const root = await mkdtemp(join(tmpdir(), "dfir-signincut-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const authObservationStore = new AuthObservationStore(cases, 168);
  // A history whose pages never end: every pass reaches its cap.
  if (cap.pages)
    authObservationStore.queryPage = async () => ({ observations: PAGE, next: { ms: 1, rowId: 1 } });
  if (cap.window) authObservationStore.queryWindow = async () => ({ observations: [], truncated: true });
  const pipeline = new AnalysisPipeline({
    stateStore: new StateStore(cases),
    authObservationStore,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const write = async (name: string, body: string) => {
    const p = join(root, name);
    await writeFile(p, body);
    return p;
  };
  return { pipeline, write };
}

const opts = (idPrefix: string) => ({
  label: `${idPrefix}.json`,
  idPrefix,
  importedAt: "2026-06-02T00:00:00Z",
});
const lastNote = (s: InvestigationState): string => s.timeline[s.timeline.length - 1]?.description ?? "";

let seq = 0;
function signIn(errorCode: number, over: Record<string, unknown> = {}) {
  seq++;
  return {
    id: `00000000-0000-4000-9000-${String(seq).padStart(12, "0")}`,
    createdDateTime: `2026-06-01T10:${String(seq % 60).padStart(2, "0")}:00Z`,
    userPrincipalName: "user@example.com",
    appDisplayName: "Azure Portal",
    ipAddress: "203.0.113.20",
    resourceTenantId: TENANT,
    homeTenantId: TENANT,
    status: { errorCode },
    ...over,
  };
}

const hunting = () =>
  JSON.stringify({
    Timestamp: "2026-06-01T10:00:00Z",
    Type: "AADSignInEventsBeta",
    ResourceTenantId: TENANT,
    ReportId: "rep-1",
    RequestId: "req-1",
    AccountUpn: "user@example.com",
    Application: "Example Portal",
    ErrorCode: 0,
    IPAddress: "203.0.113.20",
    LogonType: '["interactiveUser"]',
  });

const location = {
  id: "Directory_loc",
  activityDisplayName: "Add named location",
  activityDateTime: "2026-06-01T08:00:00Z",
  result: "success",
  category: "Policy",
  initiatedBy: { user: { userPrincipalName: "admin@example.com", ipAddress: "198.51.100.7" } },
  targetResources: [
    {
      id: "00000000-0000-4000-8000-0000000000c1",
      displayName: "branch egress",
      type: "Policy",
      modifiedProperties: [
        {
          displayName: "NamedLocation",
          oldValue: null,
          newValue: JSON.stringify({
            id: "00000000-0000-4000-8000-0000000000c1",
            displayName: "branch egress",
            ipRanges: [{ cidrAddress: "203.0.113.20/32" }],
            isTrusted: true,
          }),
        },
      ],
    },
  ],
};

describe("a capped sign-in history with no row is disclosed (#4018)", () => {
  it("whole-file M365", async () => {
    const { pipeline } = await harness({ pages: true });
    const s = await pipeline.importM365("c1", JSON.stringify([signIn(0)]), opts("m1"));
    expect(lastNote(s)).toContain(BOTH);
    expect(lastNote(s).match(CUT)).toHaveLength(1);
  });

  it("whole-file M365 with nothing else to import: the empty-import note says it", async () => {
    const { pipeline } = await harness({ pages: true });
    const s = await pipeline.importM365(
      "c1",
      JSON.stringify([
        signIn(0, { ipAddress: undefined, riskLevelDuringSignIn: "high", riskState: "atRisk" }),
      ]),
      {
        ...opts("m1"),
        minSeverity: "Critical" as const,
      },
    );
    expect(lastNote(s)).toContain("no events from");
    expect(lastNote(s)).toContain(BOTH);
  });

  it("Defender advanced hunting", async () => {
    const { pipeline } = await harness({ pages: true });
    const s = await pipeline.importMdeHunting("c1", hunting(), opts("h1"));
    expect(lastNote(s)).toContain(BOTH);
  });

  // A resumed streamed import runs the same importCloudFile; a live collection page adds skipSummaries.
  it.each([false, true])("streamed M365 (skipSummaries: %s)", async (skipSummaries) => {
    const { pipeline, write } = await harness({ pages: true });
    const path = await write("s.jsonl", JSON.stringify(signIn(0)));
    const r = await pipeline.importCloudFile("c1", "m365", path, { ...opts("s1"), skipSummaries });
    expect(lastNote(r.state)).toContain(BOTH);
    expect(lastNote(r.state).match(CUT)).toHaveLength(1);
    expect(r.disclosure.signInCut).toEqual(["MFA-fatigue", "sign-in-after-failures"]);
  });

  it("names the MFA-skip pass when a trusted location is stated", async () => {
    const { pipeline } = await harness({ pages: true });
    const s = await pipeline.importM365("c1", JSON.stringify([location, signIn(0)]), opts("m1"));
    expect(lastNote(s)).toContain("MFA-fatigue, MFA-skip and sign-in-after-failures detection");
  });

  it("password spray, whole-file M365", async () => {
    const { pipeline } = await harness({ window: true });
    const s = await pipeline.importM365("c1", JSON.stringify([signIn(50126)]), opts("m1"));
    expect(lastNote(s)).toContain("password-spray detection read a truncated sign-in history");
  });

  it("password spray, ECAR", async () => {
    const { pipeline } = await harness({ window: true });
    const rec = {
      timestamp_ms: Date.parse("2026-06-01T10:00:00Z"),
      id: "00000000-0000-0000-0000-000000000000",
      hostname: "HOST-01",
      object: "USER_SESSION",
      action: "LOGIN",
      principal: "user",
      properties: { src_ip: "192.0.2.10", outcome: "failure", logon_type: "3" },
    };
    const s = await pipeline.importEcar("c1", JSON.stringify(rec), opts("e1"));
    expect(lastNote(s)).toContain("password-spray detection read a truncated sign-in history");
  });

  it("says both ends in one sentence when spray and the newest-end passes were cut", async () => {
    const { pipeline } = await harness({ pages: true, window: true });
    const s = await pipeline.importM365("c1", JSON.stringify([signIn(50126)]), opts("m1"));
    expect(lastNote(s).match(CUT)).toHaveLength(1);
    expect(lastNote(s)).toContain("password-spray, MFA-fatigue and sign-in-after-failures detection");
    expect(lastNote(s)).toContain("the oldest were not matched for password spray");
  });

  it("says nothing when the history was read in full", async () => {
    const { pipeline, write } = await harness();
    const s = await pipeline.importM365("c1", JSON.stringify([signIn(0)]), opts("m1"));
    expect(lastNote(s)).not.toContain("truncated");
    const path = await write("s.jsonl", JSON.stringify(signIn(0)));
    const r = await pipeline.importCloudFile("c1", "m365", path, opts("s1"));
    expect(lastNote(r.state)).not.toContain("truncated");
    expect(r.disclosure).not.toHaveProperty("signInCut");
  });
});
