import { describe, it, expect } from "vitest";
import { canonicalConformanceIssues } from "../../src/analysis/canonicalEvent.js";
import { stampLabelAddresses } from "../../src/analysis/labelAddressStamp.js";
import { parseOktaSystemLog, parseOktaSystemLogGated } from "../../src/analysis/oktaImport.js";
import { huntRows } from "../helpers/huntRows.js";
import { fakeLedger } from "../helpers/logLedgerFixtures.js";

function evt(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    uuid: "e1",
    published: "2026-05-02T10:00:00.000Z",
    eventType: "user.session.start",
    displayMessage: "User login to Okta",
    severity: "INFO",
    actor: { id: "00u1", type: "User", alternateId: "jdoe@example.invalid", displayName: "J Doe" },
    client: {
      ipAddress: "203.0.113.10",
      geographicalContext: { city: "Tel Aviv", country: "Israel" },
    },
    outcome: { result: "SUCCESS" },
    ...over,
  };
}

describe("parseOktaSystemLog", () => {
  it("reports an empty result for empty input", () => {
    const r = parseOktaSystemLog("");
    expect(r.total).toBe(0);
    expect(r.format).toBe("empty");
  });

  it("reads a JSON array and a single NDJSON record identically", () => {
    const one = evt();
    const array = parseOktaSystemLog(JSON.stringify([one]));
    const ndjson = parseOktaSystemLog(JSON.stringify(one));
    expect(array.total).toBe(1);
    expect(ndjson.total).toBe(1);
    expect(array.events[0].description).toBe(ndjson.events[0].description);
  });

  it("maps a successful login to Info and records the source IP as an IOC", () => {
    const r = parseOktaSystemLog(JSON.stringify([evt()]));
    expect(r.events[0].severity).toBe("Info");
    expect(r.events[0].description).toContain("jdoe@example.invalid");
    expect(r.events[0].description).toContain("203.0.113.10");
    expect(r.iocs.map((i) => i.value)).toContain("203.0.113.10");
    expect(r.events[0].sources).toContain("Okta");
  });

  it("escalates a failed login and tags brute force", () => {
    const r = parseOktaSystemLog(
      JSON.stringify([evt({ outcome: { result: "FAILURE", reason: "INVALID_CREDENTIALS" }, uuid: "e2" })]),
    );
    expect(r.events[0].severity).toBe("Medium");
    expect(r.events[0].mitreTechniques).toContain("T1110");
    expect(r.events[0].description).toContain("FAILED");
  });

  it("does not call a failed non-authentication operation brute force", () => {
    // A rejected policy edit is worth reading, but it is not password guessing.
    const r = parseOktaSystemLog(
      JSON.stringify([
        evt({
          eventType: "policy.rule.update",
          uuid: "e10",
          outcome: { result: "FAILURE", reason: "ACCESS_DENIED" },
        }),
      ]),
    );
    expect(r.events[0].mitreTechniques).not.toContain("T1110");
    expect(r.events[0].description).toContain("FAILED");
    // Its own derived severity survives the failure.
    expect(r.events[0].severity).toBe("High");
  });

  it("does not escalate an unrelated failed operation off the back of the failure alone", () => {
    const r = parseOktaSystemLog(
      JSON.stringify([
        evt({
          eventType: "some.future.event",
          uuid: "e11",
          outcome: { result: "FAILURE", reason: "WHATEVER" },
        }),
      ]),
    );
    expect(r.events[0].severity).toBe("Info");
    expect(r.events[0].mitreTechniques).not.toContain("T1110");
  });

  it("treats MFA factor removal as High with the MFA-modification technique", () => {
    const r = parseOktaSystemLog(
      JSON.stringify([evt({ eventType: "user.mfa.factor.deactivate", uuid: "e3" })]),
    );
    expect(r.events[0].severity).toBe("High");
    expect(r.events[0].mitreTechniques).toContain("T1556.006");
  });

  it("treats an admin privilege grant as High", () => {
    const r = parseOktaSystemLog(
      JSON.stringify([evt({ eventType: "user.account.privilege.grant", uuid: "e4" })]),
    );
    expect(r.events[0].severity).toBe("High");
    expect(r.events[0].mitreTechniques).toContain("T1098.003");
  });

  it("treats API token creation and impersonation as High", () => {
    const token = parseOktaSystemLog(
      JSON.stringify([evt({ eventType: "system.api_token.create", uuid: "e5" })]),
    );
    const imp = parseOktaSystemLog(
      JSON.stringify([evt({ eventType: "user.session.impersonation.initiate", uuid: "e6" })]),
    );
    expect(token.events[0].severity).toBe("High");
    expect(imp.events[0].severity).toBe("High");
  });

  it("names the target application when one is present", () => {
    const r = parseOktaSystemLog(
      JSON.stringify([
        evt({
          eventType: "application.user_membership.add",
          uuid: "e7",
          target: [{ id: "0oa1", type: "AppInstance", displayName: "Salesforce" }],
        }),
      ]),
    );
    expect(r.events[0].description).toContain("Salesforce");
  });

  it("carries the geographic context, which is what makes impossible travel visible", () => {
    const r = parseOktaSystemLog(JSON.stringify([evt()]));
    expect(r.events[0].description).toContain("Tel Aviv");
  });

  it("keeps an unknown event type at Info rather than dropping it", () => {
    const r = parseOktaSystemLog(JSON.stringify([evt({ eventType: "some.future.event", uuid: "e8" })]));
    expect(r.total).toBe(1);
    expect(r.events).toHaveLength(1);
    expect(r.events[0].severity).toBe("Info");
  });

  it("ignores a record that is not an Okta event", () => {
    const r = parseOktaSystemLog(JSON.stringify([{ hello: "world" }]));
    expect(r.events).toHaveLength(0);
  });

  it("honours a minimum-severity floor", () => {
    const r = parseOktaSystemLog(
      JSON.stringify([evt(), evt({ eventType: "user.mfa.factor.deactivate", uuid: "e9" })]),
      { minSeverity: "High" },
    );
    expect(r.events).toHaveLength(1);
    expect(r.events[0].severity).toBe("High");
  });
});

describe("the stored outcome of an Okta row (#4178)", () => {
  const one = (over: Record<string, unknown>) => parseOktaSystemLog(JSON.stringify([evt(over)])).events[0];

  const RESULTS: [string | undefined, string | undefined][] = [
    ["SUCCESS", "success"],
    ["ALLOW", "success"],
    ["FAILURE", "failure"],
    ["DENY", "denied"],
    ["UNKNOWN", "unknown"],
    ["SKIPPED", undefined],
    ["CHALLENGE", undefined],
    ["PARTIAL_FAILURE", undefined],
    ["constructor", undefined],
    [undefined, undefined],
  ];

  it.each(RESULTS)("result %s is stored as %s, with and without a client address", (result, stored) => {
    const outcome = result === undefined ? undefined : { result };
    for (const client of [{ ipAddress: "203.0.113.10" }, undefined]) {
      const row = one({ outcome, client });
      expect(row.canonical?.event).toEqual({
        category: "cloud",
        type: "identity-event",
        ...(stored ? { outcome: stored } : {}),
      });
      expect(canonicalConformanceIssues(row.canonical)).toEqual([]);
    }
  });

  it("states only the outcome, the time and the record: no actor, address, action or cloud account", () => {
    const row = one({});
    for (const field of ["actor", "subject", "account", "network", "cloud"])
      expect(row.canonical).not.toHaveProperty(field);
    expect(row.canonical?.time).toMatchObject({ observed: "2026-05-02T10:00:00.000Z" });
    expect(row.canonical?.producer).toMatchObject({
      importer: "okta",
      mappingVersion: "okta-system-log-v1",
    });
    expect(row.canonical?.evidence.rawRecords).toEqual([
      { source: "okta-system-log", locator: "record:0", recordId: "e1" },
    ]);
  });

  it("keeps the outcome when the client address is stamped on the row", () => {
    const row = stampLabelAddresses(one({ outcome: { result: "DENY" } }));
    expect(row.canonical?.producer.importer).toBe("okta");
    expect(row.canonical?.event.outcome).toBe("denied");
    expect(row.canonical?.labelAddresses).toEqual([{ address: "203.0.113.10", role: "source" }]);
    expect(row.canonical?.network).toBeUndefined();
  });

  it("leaves the text, the grade and the techniques as they were", () => {
    const row = one({ outcome: { result: "DENY", reason: "Policy" } });
    expect(row.description).toBe(
      "Okta user.session.start by jdoe@example.invalid from 203.0.113.10 (Tel Aviv, Israel) [FAILED: Policy]",
    );
    expect(row.severity).toBe("Medium");
    expect(row.mitreTechniques).toEqual(["T1078.004", "T1110"]);
    const skipped = one({ outcome: { result: "SKIPPED" } });
    expect(skipped.description).toContain("[FAILED]");
    expect(skipped.severity).toBe("Medium");
  });

  it("cites the record's place in the upload, also after a record that is not Okta's", async () => {
    const text = JSON.stringify([{ hello: "world" }, evt({ uuid: "e2" }), evt({ uuid: undefined })]);
    const pointers = [
      { source: "okta-system-log", locator: "record:1", recordId: "e2" },
      { source: "okta-system-log", locator: "record:2" },
    ];
    const plain = parseOktaSystemLog(text, { aggregate: false });
    const { ledger } = fakeLedger();
    const gated = await parseOktaSystemLogGated(text, { aggregate: false, recordLedger: ledger });
    for (const { events } of [plain, gated])
      expect(events.map((e) => e.canonical?.evidence.rawRecords[0])).toEqual(pointers);
  });

  it("repeated failures fold into one row and a success stays apart", () => {
    const { events } = parseOktaSystemLog(
      JSON.stringify([
        evt({ uuid: "f1", outcome: { result: "FAILURE" } }),
        evt({ uuid: "f2", outcome: { result: "FAILURE" } }),
        evt({ uuid: "s1" }),
      ]),
    );
    expect(events.map((e) => [e.count ?? 1, e.canonical?.event.outcome]).sort()).toEqual([
      [1, "success"],
      [2, "failure"],
    ]);
  });

  it("a hunt finds the failed, the refused and the successful rows", async () => {
    const { events } = parseOktaSystemLog(
      JSON.stringify(
        ["SUCCESS", "FAILURE", "DENY", "SKIPPED"].map((result, i) =>
          evt({ uuid: `h${i}`, outcome: { result, reason: `reason ${result}` } }),
        ),
      ),
    );
    expect(await huntRows(events, "event.outcome=failed")).toEqual([
      expect.stringContaining("[FAILED: reason FAILURE]"),
    ]);
    expect(await huntRows(events, "event.outcome=denied")).toEqual([
      expect.stringContaining("[FAILED: reason DENY]"),
    ]);
    expect(await huntRows(events, "event.outcome=success")).toHaveLength(1);
    // The query the manual gives (hunt-workbench.md).
    const refused = "event.source=Okta AND (event.outcome=failed OR event.outcome=denied)";
    expect(await huntRows(events, refused)).toHaveLength(2);
    expect(await huntRows(events, refused.replace("Okta", "Other"))).toEqual([]);
  });
});
