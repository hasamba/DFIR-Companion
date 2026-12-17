// #3742 — the object slot of an Entra permission-grant row: the permission name, the API, the
// grantee and the consent words, bounded to the 150-char slot in a fixed give-way order. Every
// name and id here is synthetic.
import { describe, expect, it } from "vitest";
import { grantObject, type GrantObjectParts } from "../../src/analysis/entraGrantObject.js";

// Real Microsoft Graph permission names (55, 43 and 52 characters).
const NAME_55 = "DeviceManagementManagedDevices.PrivilegedOperations.All";
const NAME_43 = "DeviceManagementServiceConfig.ReadWrite.All";
const NAME_52 = "PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup";
// 60 characters: the stored label's limit (NAME_MAX).
const GRANTEE_60 = "Synthetic Backup And Reporting Connector For Finance Tenant 1";
const API_60 = "Synthetic Line Of Business Records Archive Service Endpoint1";

const parts = (over: Partial<GrantObjectParts> = {}): GrantObjectParts => ({
  value: "Mail.Read",
  api: "Microsoft Graph",
  apiName: "",
  grantee: "svc-sync",
  admin: null,
  allUsers: null,
  principalShort: "",
  ...over,
});

describe("grantObject — the ordinary row is unchanged", () => {
  it("reads <name> on <API> for <grantee>", () => {
    expect(grantObject(parts())).toBe("Mail.Read on Microsoft Graph for svc-sync");
  });
  it("keeps the full consent words and the one-user short id when they fit", () => {
    expect(grantObject(parts({ admin: false, allUsers: false, principalShort: "9f9f9f9f…" }))).toBe(
      "Mail.Read on Microsoft Graph for svc-sync (user consent, for one user 9f9f9f9f…)",
    );
    expect(grantObject(parts({ admin: true, allUsers: true }))).toBe(
      "Mail.Read on Microsoft Graph for svc-sync (admin consent, for all users)",
    );
  });
  it("names an unidentified API by its record label", () => {
    expect(grantObject(parts({ api: "", apiName: "Contoso Line App" }))).toBe(
      "Mail.Read on API Contoso Line App for svc-sync",
    );
  });
  it("trims a trailing space off a label cut at 60, so no double space precedes the consent words", () => {
    expect(grantObject(parts({ grantee: "Tenant ", allUsers: true }))).toBe(
      "Mail.Read on Microsoft Graph for Tenant (for all users)",
    );
  });
});

describe("grantObject — the give-way order at the longest names (#3742)", () => {
  it("drops the one-user short id first", () => {
    const grantee = GRANTEE_60.slice(0, 50);
    const o = grantObject(
      parts({ value: NAME_43, grantee, admin: false, allUsers: false, principalShort: "9f9f9f9f…" }),
    );
    expect(o).toBe(`${NAME_43} on Microsoft Graph for ${grantee} (user consent, for one user)`);
    expect(o.length).toBeLessThanOrEqual(150);
  });

  it("then trims the unidentified API name, never the permission, grantee or consent words", () => {
    const o = grantObject(
      parts({
        value: NAME_55,
        api: "",
        apiName: API_60,
        grantee: GRANTEE_60,
        allUsers: false,
        principalShort: "9f9f9f9f…",
      }),
    );
    expect(o.length).toBeLessThanOrEqual(150);
    expect(o).toMatch(new RegExp(`^${NAME_55} on API Synth.*… for ${GRANTEE_60} \\(for one user\\)$`));
  });

  it("then shortens the API label and the consent kind — the pinned worst case of an identified API", () => {
    // 55-char Graph permission, 60-char grantee, admin consent for all users: the full wording is
    // 170 characters. The API label shortens ("Graph"), then the consent kind gives way; the name,
    // the grantee and "(for all users)" stay whole.
    const o = grantObject(parts({ value: NAME_55, grantee: GRANTEE_60, admin: true, allUsers: true }));
    expect(o).toBe(`${NAME_55} on Graph for ${GRANTEE_60} (for all users)`);
    expect(o.length).toBeLessThanOrEqual(150);
  });

  it("keeps the short consent kind when it fits after the API label shortens", () => {
    const o = grantObject(parts({ value: NAME_52, grantee: GRANTEE_60, admin: true, allUsers: true }));
    expect(o).toBe(`${NAME_52} on Graph for ${GRANTEE_60} (admin, for all users)`);
  });

  it("shortens every known API label", () => {
    for (const [api, short] of [
      ["SharePoint Online", "SharePoint"],
      ["Exchange Online", "Exchange"],
      ["Azure AD Graph", "AAD Graph"],
    ]) {
      const o = grantObject(
        parts({ value: NAME_55, api, grantee: GRANTEE_60, admin: false, allUsers: false }),
      );
      expect(o).toBe(`${NAME_55} on ${short} for ${GRANTEE_60} (for one user)`);
    }
  });

  it("clips only the permission name, last, when an unbounded custom value still overflows", () => {
    const value = `Synthetic.Custom.${"VeryLongAppRoleSegment.".repeat(5)}All`;
    const o = grantObject(
      parts({
        value,
        api: "",
        apiName: API_60,
        grantee: GRANTEE_60,
        admin: false,
        allUsers: false,
        principalShort: "9f9f9f9f…",
      }),
    );
    expect(o.length).toBe(150);
    expect(o.startsWith("Synthetic.Custom.")).toBe(true);
    expect(o).toContain(`… on API … for ${GRANTEE_60} (for one user)`);
  });
});
