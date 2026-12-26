import { describe, it, expect } from "vitest";
import { promptRowText, renderOutcomeTag } from "../../src/analysis/outcomeTag.js";
import { renderStructuredTags } from "../../src/analysis/synthEvidence.js";
import { promptDescription } from "../../src/analysis/ai/promptDescription.js";
import { createCanonicalEvent } from "../../src/analysis/canonicalEvent.js";
import { parseAuditdLog } from "../../src/analysis/auditdImport.js";
import { parseCloudActivity } from "../../src/analysis/cloudActivityImport.js";
import { parseGoogleWorkspaceReport } from "../../src/analysis/googleWorkspaceParse.js";
import { parseLoginEvent } from "../../src/analysis/loginGraph.js";
import { parseM365Audit } from "../../src/analysis/m365Import.js";
import { parseOktaSystemLog } from "../../src/analysis/oktaImport.js";
import { parseSiemExport } from "../../src/analysis/siemImport.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #4150: a long description is shortened from the middle, and the cut could take the one word that
// said the action failed. The stored outcome is shown in its own tag. All values are synthetic.

interface Stored {
  type?: string;
  importer?: string;
  mappingVersion?: string;
}

const canonical = (outcome: string | undefined, s: Stored = {}) =>
  createCanonicalEvent({
    event: { category: "cloud", type: s.type ?? "api", ...(outcome ? { outcome } : {}) },
    time: { observed: "2026-01-01T00:00:00Z", normalized: "2026-01-01T00:00:00Z" },
    evidence: { rawRecords: [{ source: "test", locator: "record:0" }] },
    producer: {
      importer: s.importer ?? "test",
      parserVersion: "1",
      mappingVersion: s.mappingVersion ?? "test-v1",
    },
  });

const ev = (over: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id: "e1",
  timestamp: "2026-01-01T00:00:00Z",
  description: "x",
  severity: "Medium",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  ...over,
});

const LONG = `Sign-in by alice@example.com ${"a ".repeat(500)}[FAILED 50126] ${"b ".repeat(500)}end`;
const longRow = (outcome: string | undefined, s?: Stored) =>
  ev({ description: LONG, canonical: canonical(outcome, s) });

describe("renderOutcomeTag (#4150)", () => {
  it("shows the failure of a 2,000-character row whose failure word sits in the middle", () => {
    expect(LONG.length).toBeGreaterThan(2000);
    const row = longRow("failed");
    expect(promptDescription(row.description)).not.toContain("FAILED");
    expect(promptDescription(row.description) + renderStructuredTags(row)).toContain("<outcome:failed>");
    expect(promptRowText(row)).toBe(`${promptDescription(row.description)} <outcome:failed>`);
  });

  it.each([
    ["failure", "failed"],
    ["error", "failed"],
    ["other-failure", "failed"],
    ["credential-failure", "failed, credentials rejected"],
    ["Denied", "denied"],
    ["REFUSED", "refused"],
    ["blocked", "blocked"],
    ["timeout", "timeout"],
    ["partial", "partial"],
    ["unknown", "unknown"],
    ["success", "succeeded"],
    ["Succeeded", "succeeded"],
  ])("shows the stored outcome %s as %s", (stored, shown) => {
    expect(renderOutcomeTag(longRow(stored))).toBe(`<outcome:${shown}>`);
  });

  it.each([undefined, "pattern", "constructor", "200"])(
    "gives no tag for the stored outcome %s",
    (stored) => {
      expect(renderOutcomeTag(longRow(stored))).toBe("");
    },
  );

  it("leaves a row that is not shortened unchanged", () => {
    const short = ev({ description: "Sign-in [FAILED 50126]", canonical: canonical("failed") });
    expect(renderOutcomeTag(short)).toBe("");
    expect(promptRowText(short)).toBe(short.description);
    expect(renderStructuredTags(short)).toBe("");
  });

  it("uses the reader's own limit", () => {
    const row = ev({ description: "y ".repeat(135), canonical: canonical("failed") });
    expect(renderOutcomeTag(row)).toBe("<outcome:failed>");
    expect(renderOutcomeTag(row, 300)).toBe("");
  });

  it("claims no success where the import only means that no failure word was read", () => {
    const ual = { importer: "m365", mappingVersion: "m365-ual-v1" };
    expect(renderOutcomeTag(longRow("success", ual))).toBe("");
    expect(renderOutcomeTag(longRow("failure", ual))).toBe("<outcome:failed>");
    const gcp = { importer: "gcp-audit", mappingVersion: "gcp-identity-v1" };
    expect(renderOutcomeTag(longRow("success", gcp))).toBe("");
    expect(renderOutcomeTag(longRow("failure", gcp))).toBe("<outcome:failed>");
    const workspace = { importer: "google-workspace", mappingVersion: "gws-takeout-v1" };
    expect(renderOutcomeTag(longRow("success", workspace))).toBe("");
    for (const mappingVersion of ["azure-activity-v1", "azure-logging-v2", "azure-listkeys-v1"]) {
      const azure = { importer: "azure-activity", mappingVersion };
      expect(renderOutcomeTag(longRow("success", azure))).toBe("");
      expect(renderOutcomeTag(longRow("failure", azure))).toBe("<outcome:failed>");
    }
  });

  it.each([
    ["compute-lifecycle", "success"],
    ["credential-lineage", "success"],
    ["mailbox-chain", "success"],
    ["service-account-join", "success"],
    ["oauth-lifecycle", "success"],
    ["drive-exposure", "success"],
    ["storage-key-use", "success"],
    ["privilege-path", "partial"],
  ])("gives no tag to a %s summary row, whose stored word is not a record's outcome", (type, stored) => {
    expect(renderOutcomeTag(longRow(stored, { type }))).toBe("");
  });

  it("shows a failed Takeout job, and claims no success for a completed one", () => {
    const job = { type: "takeout-lifecycle", importer: "google-workspace" };
    expect(renderOutcomeTag(longRow("failure", job))).toBe("<outcome:failed>");
    expect(renderOutcomeTag(longRow("success", job))).toBe("");
  });

  it("gives no tag to a Defender row: its outcome is Defender's own action, not the threat's", () => {
    const base = canonical("success");
    const row = ev({
      description: `[control: blocked] block Trojan:Win32/Synthetic ${"p".repeat(300)}`,
      canonical: {
        ...base,
        defender: {
          disposition: "blocked",
          threat: "Trojan:Win32/Synthetic",
          eventType: "action",
          resources: [],
          resourcesTotal: 0,
        },
      },
    });
    expect(renderOutcomeTag(row)).toBe("");
    expect(promptRowText(row)).toContain("[control: blocked]");
  });
});

describe("outcome words read from the text when nothing is stored (#4150)", () => {
  const pad = "n ".repeat(150);

  it("never reads a failure word from a name", () => {
    expect(renderOutcomeTag(ev({ description: `Opened C:\\x\\[FAILED].docx ${pad}` }))).toBe("");
    expect(renderOutcomeTag(ev({ description: `Opened ${pad} notes [FAILED]` }))).toBe("");
    const okta = ev({ description: `Okta user.x by a [FAILED: b] ${pad}`, sources: ["Okta"] });
    expect(renderOutcomeTag(okta)).toBe("");
  });

  it("reads an Okta row's closing failure mark, also in front of a derived note", () => {
    const description = `Okta user.session.start by a@example.com → ${pad} from 203.0.113.9 [FAILED: LOCKED_OUT]`;
    expect(renderOutcomeTag(ev({ description, sources: ["Okta"] }))).toBe("<outcome:failed>");
    const noted = `${description} [named location: branch egress]`;
    expect(renderOutcomeTag(ev({ description: noted, sources: ["Okta"] }))).toBe("<outcome:failed>");
    expect(renderOutcomeTag(ev({ description, sources: ["Other"] }))).toBe("");
  });

  it("reads the upload-probe sentence only on a row the import raised for it", () => {
    const description = `web log ${pad} — upload filter probing: a.aspx rejected, 3 rejected script/executable uploads from 203.0.113.9 within a minute`;
    expect(renderOutcomeTag(ev({ description, mitreTechniques: ["T1505.003"] }))).toBe("<outcome:refused>");
    expect(renderOutcomeTag(ev({ description }))).toBe("");
  });
});

describe("the outcome tag on rows the real importers write (#4150)", () => {
  const agent =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126 Safari/537.36 Edg/126";

  const asEvent = (m: object): ForensicEvent => ev(m as Partial<ForensicEvent>);

  it("a failed Entra sign-in that also carries a named-location note", () => {
    const record = {
      id: "00000000-0000-4000-9000-000000000001",
      createdDateTime: "2026-06-01T10:00:00Z",
      userPrincipalName: "alice.example@corp.example.com",
      appDisplayName: "Example Company Customer Administration and Reporting Portal (production)",
      ipAddress: "203.0.113.9",
      userAgent: agent,
      location: { city: "Exampletown", countryOrRegion: "ZZ" },
      status: { errorCode: 50126, failureReason: "Invalid username or password." },
    };
    const row = asEvent(parseM365Audit(JSON.stringify([record])).events[0]);
    const noted = { ...row, description: `${row.description} [named location: branch egress (trusted)]` };
    expect(promptDescription(noted.description)).not.toContain("FAILED");
    expect(renderStructuredTags(noted)).toContain("<outcome:failed, credentials rejected>");
  });

  const longOkta = (result: string) => ({
    uuid: "e1",
    published: "2026-05-02T10:00:00.000Z",
    eventType: "application.user_membership.change_password",
    actor: { type: "User", alternateId: `${"long.account.name.".repeat(5)}jdoe@example.com` },
    target: [{ type: "AppInstance", alternateId: "Example Application ".repeat(6), displayName: "App" }],
    client: { ipAddress: "203.0.113.10", geographicalContext: { city: "Exampletown", country: "ZZ" } },
    outcome: { result, reason: "The password does not meet the policy of this organisation" },
  });

  it.each([
    ["FAILURE", "<outcome:failed>"],
    ["DENY", "<outcome:denied>"],
    // Nothing is stored for a skipped step, so its text is still read.
    ["SKIPPED", "<outcome:failed>"],
  ])("a long Okta operation with the result %s", (result, tag) => {
    const row = asEvent(parseOktaSystemLog(JSON.stringify([longOkta(result)])).events[0]);
    expect(row.description.length).toBeGreaterThan(240);
    expect(renderStructuredTags(row)).toContain(tag);
  });

  it("a stored Okta row of an older import, which has no outcome, is still read from its text", () => {
    const row = asEvent(parseOktaSystemLog(JSON.stringify([longOkta("FAILURE")])).events[0]);
    expect(renderStructuredTags({ ...row, canonical: canonical(undefined) })).toContain("<outcome:failed>");
  });

  it("a failed Takeout job: its record row and its summary row", () => {
    const takeout = (name: string, time: string, status?: string) => ({
      kind: "admin#reports#activity",
      id: { time, uniqueQualifier: time, applicationName: "takeout", customerId: "C0test" },
      actor: { email: "alice.example@corp.example.com", profileId: "100" },
      ipAddress: "203.0.113.9",
      events: [
        {
          type: "USER_TAKEOUT",
          name,
          parameters: [
            { name: "TAKEOUT_ID", value: "00000000-0000-4000-8000-000000000001" },
            { name: "USER_EMAIL", value: "alice.example@corp.example.com" },
            { name: "INITIATED_BY", value: "alice.example@corp.example.com" },
            { name: "PRODUCTS_REQUESTED", value: "mail, drive, calendar, contacts" },
            { name: "TAKEOUT_DESTINATION", value: "EMAIL" },
            ...(status ? [{ name: "TAKEOUT_STATUS", value: status }] : []),
          ],
        },
      ],
    });
    const tagsOf = (status: string) =>
      parseGoogleWorkspaceReport(
        JSON.stringify([
          takeout("STARTED_USER_TAKEOUT", "2026-05-02T10:00:00.000Z"),
          takeout("COMPLETED_USER_TAKEOUT", "2026-05-02T10:42:00.000Z", status),
        ]),
        { aggregate: false },
      )
        .events.filter((e) => e.description.includes(`status ${status}`))
        .map((e) => renderOutcomeTag(asEvent(e)));
    expect(tagsOf("FAILED")).toEqual(["<outcome:failed>", "<outcome:failed>"]);
    expect(tagsOf("COMPLETED")).toEqual(["", ""]);
  });

  it("a burst of rejected script uploads", () => {
    const upload = (second: string, file: string) => ({
      TimeGenerated: `2026-07-05T18:46:${second}Z`,
      Computer: "web-syn-01.corp.example",
      RawData: `rid=r-${second} ip=10.0.4.5 xff=203.0.113.9 customer=CUS-1 file="${file}" ext=.aspx decision=rejected`,
      Xff: "203.0.113.9:57396",
      FileName: `"${file}"`,
      Decision: "rejected",
      Type: "AppUpload_CL",
    });
    const records = ["17", "20", "21"].map((s) =>
      upload(s, `customer-statement-signed-copy-july-2026-${s}.pdf.aspx`),
    );
    const { events } = parseSiemExport(records.map((r) => JSON.stringify(r)).join("\n"), {
      aggregate: false,
    });
    expect(events).toHaveLength(3);
    for (const e of events) expect(renderStructuredTags(asEvent(e))).toContain("<outcome:refused>");
  });

  it("an Azure operation that only started, and a UAL row with no result, claim no success", () => {
    const azure = parseCloudActivity(
      JSON.stringify([
        {
          eventTimestamp: "2026-06-01T10:00:00Z",
          operationName: { value: "Microsoft.Compute/virtualMachines/runCommand/action" },
          status: { value: "Started" },
          caller: "alice.example@corp.example.com",
          resourceId: `/subscriptions/00000000-0000-4000-8000-000000000001/resourceGroups/${"rg-example-".repeat(12)}x/providers/Microsoft.Compute/virtualMachines/vm-syn-01`,
        },
      ]),
    ).events[0];
    const ual = parseM365Audit(
      JSON.stringify([
        {
          Id: "00000000-0000-4000-9000-000000000002",
          CreationTime: "2026-06-01T10:00:00",
          Operation: "FileDownloaded",
          Workload: "SharePoint",
          UserId: "alice.example@corp.example.com",
          ClientIP: "203.0.113.9",
          ObjectId: `https://files.example.com/sites/finance/${"Folder%20One/".repeat(20)}a.xlsx`,
        },
      ]),
    ).events[0];
    for (const m of [azure, ual]) {
      expect(m.canonical?.event.outcome).toBe("success");
      const longer = asEvent({ ...m, description: `${m.description} ${"z ".repeat(150)}` });
      expect(renderStructuredTags(longer)).not.toContain("<outcome:");
    }
  });

  const sudo = (res: string): string =>
    `node=web-syn-01 type=USER_CMD msg=audit(1711965600.123:77): pid=900 uid=1001 auid=1001 ses=3 ` +
    `msg='acct="svc_backup" cmd="/usr/local/bin/${"archive-tool --include /srv/data ".repeat(8)}" ` +
    `exe="/usr/bin/sudo" hostname=ops.example.com addr=203.0.113.9 terminal=pts/0 key="priv-esc" res=${res}'`;

  it("a failed sudo stores its failure and is not a sign-in", () => {
    const row = asEvent(parseAuditdLog(sudo("failed")).events[0]);
    expect(row.canonical?.event.outcome).toBe("failed");
    expect(row.description.length).toBeGreaterThan(240);
    expect(renderStructuredTags(row)).toContain("<outcome:failed>");
    expect(parseLoginEvent(row)).toBeNull();
  });

  it("a sudo that did not fail stores no outcome, as before", () => {
    const row = asEvent(parseAuditdLog(sudo("success")).events[0]);
    expect(row.canonical?.event.outcome).toBeUndefined();
    expect(renderStructuredTags(row)).not.toContain("<outcome:");
  });
});
