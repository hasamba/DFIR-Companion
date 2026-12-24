import { describe, it, expect } from "vitest";
import { parseMdeHunting } from "../../src/analysis/mdeHuntingImport.js";

// A row about a change to an account names two accounts. In DeviceEvents the `Account*` columns hold
// the account that was CHANGED and `InitiatingProcessAccount*` the one that made the change; the
// identity table names the changed one in `TargetAccount*`. Synthetic rows only.

const AT = "2026-01-05T10:00:00.1234567Z";

const reset = (over: Record<string, unknown> = {}) => ({
  Timestamp: AT,
  DeviceId: "a1",
  DeviceName: "dc-01.example.test",
  ActionType: "UserAccountPasswordResetAttempt",
  AccountDomain: "example",
  AccountName: "target.user",
  AccountSid: "S-1-5-21-1111111111-2222222222-3333333333-1105",
  InitiatingProcessAccountDomain: "example",
  InitiatingProcessAccountName: "acting.admin",
  ReportId: 7,
  ...over,
});

const identityChange = (over: Record<string, unknown> = {}) => ({
  Timestamp: AT,
  ActionType: "Account Password changed",
  Application: "Active Directory",
  TargetAccountUpn: "target.user@example.test",
  TargetAccountDisplayName: "Target User",
  DestinationDeviceName: "dc-01.example.test",
  ReportId: "r-1",
  AdditionalFields: { Count: "1" },
  ...over,
});

const describeAll = (...rows: object[]): string[] =>
  parseMdeHunting(JSON.stringify(rows)).events.map((e) => e.description);

describe("Defender account change rows", () => {
  it("names the account that acted and the account that was changed", () => {
    expect(describeAll(reset())).toEqual([
      "UserAccountPasswordResetAttempt on dc-01.example.test for account example\\target.user by example\\acting.admin",
    ]);
  });

  it.each(["UserAccountCreated", "UserAccountDeleted", "UserAccountModified", "PasswordChangeAttempt"])(
    "reads %s the same way",
    (ActionType) => {
      const [text] = describeAll(reset({ ActionType }));
      expect(text).toContain("for account example\\target.user by example\\acting.admin");
    },
  );

  it("names no actor when the record names none, never the changed account", () => {
    const [text] = describeAll(
      reset({ InitiatingProcessAccountDomain: "", InitiatingProcessAccountName: "" }),
    );
    expect(text).toBe(
      "UserAccountPasswordResetAttempt on dc-01.example.test for account example\\target.user",
    );
  });

  it("names an acting account known only by its SID, and keeps two of them apart", () => {
    const bySid = (rid: number) =>
      reset({
        InitiatingProcessAccountDomain: "",
        InitiatingProcessAccountName: "",
        InitiatingProcessAccountSid: `S-1-5-21-1111111111-2222222222-3333333333-${rid}`,
      });
    const texts = describeAll(bySid(1201), bySid(1202));
    expect(texts).toHaveLength(2);
    expect(texts[0]).toContain("by S-1-5-21-1111111111-2222222222-3333333333-1201");
  });

  it("falls back to the SID of the changed account", () => {
    const [text] = describeAll(
      reset({ ActionType: "UserAccountAddedToLocalGroup", AccountName: "", AccountDomain: "" }),
    );
    expect(text).toContain(
      "for account S-1-5-21-1111111111-2222222222-3333333333-1105 by example\\acting.admin",
    );
  });

  it("names the changed account of an identity row", () => {
    expect(describeAll(identityChange())).toEqual([
      "Account Password changed → dc-01.example.test for account target.user@example.test",
    ]);
  });

  it("keeps changes to two accounts at the same moment apart", () => {
    const rows = [
      identityChange(),
      identityChange({ TargetAccountUpn: "second.user@example.test", ReportId: "r-2" }),
    ];
    expect(describeAll(...rows)).toHaveLength(2);
    expect(describeAll(reset(), reset({ AccountName: "second.user", ReportId: 8 }))).toHaveLength(2);
  });

  it.each(["LDAP query", "LogonSuccess"])(
    "does not call the target of a %s a changed account",
    (ActionType) => {
      const [text] = describeAll(identityChange({ ActionType, AccountUpn: "alice@example.test" }));
      expect(text).not.toContain("for account");
      expect(text).toContain("by alice@example.test");
    },
  );

  it("leaves other device rows as they were", () => {
    const [text] = describeAll(
      reset({ ActionType: "DpapiAccessed", AccountName: "alice", InitiatingProcessAccountName: "bob" }),
    );
    expect(text).toBe("DpapiAccessed on dc-01.example.test by example\\alice");
  });
});
