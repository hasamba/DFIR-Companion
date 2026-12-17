// #3706 — the subject of an Entra grant row survives every prompt shortening.
//
// A Global Administrator grant reached the model as "… to user … — assigned, not yet observed in
// use": the Sigma head plus the Entra head pushed the row past the 240-char prompt budget, the
// head cut landed in the target UPN and the #3151 rule dropped the name whole. These tests drive
// the real importer (and the real Sigma overlay) and check the stored text and the prompt text.
// Every name, address and id here is synthetic.
import { describe, expect, it } from "vitest";
import { learnApiResolver, mapEntraAuditRows } from "../../../src/analysis/entraAuditImport.js";
import { applySigmaMatches } from "../../../src/analysis/sigmaImportGrade.js";
import type { SigmaRuleRef } from "../../../src/analysis/sigmaRuleSet.js";
import {
  headAndTail,
  promptDescription,
  PROMPT_DESCRIPTION_MAX,
  PROMPT_DESCRIPTION_WIDE_MAX,
} from "../../../src/analysis/ai/promptDescription.js";

const GA = "62e90394-69f5-4237-9190-012177145e10";
const GRAPH_APP = "00000003-0000-0000-c000-000000000000";
const GRAPH_SP = "3c8e4d2b-2222-4bbb-9ccc-000000000002";
const CLIENT_SP = "2b7f3c1a-1111-4aaa-8bbb-000000000001";
// 60 characters: the stored label's limit (NAME_MAX).
const LONG_UPN = "helpdesk.operations.contractor.synth.0042@corp-sub.example.co";
const LONG_SP = "Synthetic Backup And Reporting Connector For Finance Tenant 1";
const LONG_ROLE = "Synthetic Custom Privileged Authentication Delegation Role 01";
const LONG_SIGMA_TITLE =
  "Azure AD Privileged Directory Role Assignment To A Principal Outside Of PIM Workflow";
const label = (s: string) => s.slice(0, 60).trimEnd();

type Prop = { displayName: string; oldValue: unknown; newValue: unknown };
const P = (displayName: string, newValue: unknown): Prop => ({ displayName, oldValue: null, newValue });

const record = (
  activity: string,
  targets: Array<Record<string, unknown>>,
  over: Record<string, unknown> = {},
): Record<string, unknown> => ({
  id: "audit-synth-1",
  activityDateTime: "2024-05-01T10:00:00Z",
  activityDisplayName: activity,
  result: "success",
  initiatedBy: {
    user: { id: "u-admin", userPrincipalName: "admin.synth@corp.example", ipAddress: "203.0.113.10" },
  },
  targetResources: targets,
  ...over,
});

const SNAP = { minLevel: "high" as const, token: "sigma:r-test:abc:stable+test:high:none" };

const sigmaRef = (title: string): SigmaRuleRef => ({
  id: "synth-rule",
  title,
  level: "high",
  status: "test",
  path: "rules/cloud/azure/synth-rule.yml",
  url: "https://github.com/SigmaHQ/sigma/blob/abc/rules/cloud/azure/synth-rule.yml",
  release: "r-test",
  mitre: [],
  huntingOnly: false,
});

/** Every row the importer writes for `rec`, optionally Sigma-graded through the real overlay. */
function stored(rec: Record<string, unknown>, sigmaTitle?: string): string[] {
  const rows = mapEntraAuditRows(rec, new Map(), 2, learnApiResolver([]), () => ({ severity: "High" }));
  return rows.map((row) =>
    sigmaTitle ? applySigmaMatches(row, [sigmaRef(sigmaTitle)], SNAP).description : row.description,
  );
}

const roleGrant = (
  upn: string,
  role = "Global Administrator",
  templateId = GA,
  activity = "Add member to role",
) =>
  record(activity, [
    {
      type: "User",
      id: "u-target",
      userPrincipalName: upn,
      modifiedProperties: [P("Role.DisplayName", role), P("Role.TemplateId", templateId)],
    },
  ]);

describe("the reported case — a Sigma-graded Global Administrator grant", () => {
  const upn = "helpdesk.synth@corp.example";
  it("stores the UPN and shows it to the model, inside the budget", () => {
    const [d] = stored(roleGrant(upn), LONG_SIGMA_TITLE);
    expect(d.length).toBeGreaterThan(PROMPT_DESCRIPTION_MAX);
    expect(d).toContain(`to user ${upn}`);
    const p = promptDescription(d);
    expect(p.length).toBeLessThanOrEqual(PROMPT_DESCRIPTION_MAX);
    expect(p).toContain(`assigns directory role Global Administrator to user ${upn}`);
    // The actor and the qualifier still fit; the capability words are what gave way.
    expect(p).toContain("by admin.synth@corp.example from 203.0.113.10");
    expect(p).toContain("assigned, not yet observed in use");
    expect(p).not.toContain("can manage everything in the tenant");
  });
  it("a row that fits is untouched", () => {
    const [d] = stored(roleGrant(upn));
    expect(d.length).toBeLessThanOrEqual(PROMPT_DESCRIPTION_MAX);
    expect(promptDescription(d)).toBe(d);
  });
});

describe("every grant kind keeps its subject at the longest label, with and without a Sigma head", () => {
  const cases: Array<[string, Record<string, unknown>, string[]]> = [
    ["role to a user (long UPN)", roleGrant(LONG_UPN), [`to user ${label(LONG_UPN)}`]],
    [
      "eligible custom role",
      roleGrant(LONG_UPN, LONG_ROLE, "", "Add eligible member to role"),
      [`to user ${label(LONG_UPN)}`],
    ],
    [
      "PIM activation",
      roleGrant(LONG_UPN, "Global Administrator", GA, "Add member to role completed (PIM activation)"),
      [`activates directory role Global Administrator to user ${label(LONG_UPN)}`],
    ],
    [
      "role to a service principal",
      record("Add member to role", [
        {
          type: "ServicePrincipal",
          id: CLIENT_SP,
          displayName: LONG_SP,
          modifiedProperties: [P("Role.DisplayName", "Global Administrator"), P("Role.TemplateId", GA)],
        },
      ]),
      [`to service principal ${label(LONG_SP)}`],
    ],
    [
      "app role (application permission)",
      record("Add app role assignment to service principal", [
        {
          type: "ServicePrincipal",
          id: GRAPH_SP,
          displayName: "Microsoft Graph",
          modifiedProperties: [
            P("AppRole.Id", "role-id-1"),
            P("AppRole.Value", "RoleManagement.ReadWrite.Directory"),
            P("ServicePrincipal.ObjectID", CLIENT_SP),
            P("ServicePrincipal.DisplayName", LONG_SP),
            P("TargetId.ServicePrincipalNames", [GRAPH_APP]),
          ],
        },
      ]),
      [`for ${label(LONG_SP)}`],
    ],
    [
      "OAuth2 delegated grant for all users",
      record("Add delegated permission grant", [
        {
          type: "ServicePrincipal",
          id: GRAPH_SP,
          displayName: "Microsoft Graph",
          modifiedProperties: [
            P("DelegatedPermissionGrant.Scope", "Mail.ReadWrite"),
            P("DelegatedPermissionGrant.ConsentType", "AllPrincipals"),
            P("ServicePrincipal.ObjectID", CLIENT_SP),
            P("ServicePrincipal.DisplayName", LONG_SP),
            P("TargetId.ServicePrincipalNames", [GRAPH_APP]),
          ],
        },
      ]),
      [`for ${label(LONG_SP)}`],
    ],
    [
      "owner added to a service principal",
      record("Add owner to service principal", [
        { type: "User", id: "u-owner", userPrincipalName: LONG_UPN },
        { type: "ServicePrincipal", id: CLIENT_SP, displayName: LONG_SP },
      ]),
      [`adds owner ${label(LONG_UPN)}`, `to service principal ${label(LONG_SP)}`],
    ],
  ];
  for (const [name, rec, subjects] of cases) {
    for (const sigma of [undefined, LONG_SIGMA_TITLE]) {
      it(`${name}${sigma ? " + long Sigma title" : ""}`, () => {
        const rows = stored(rec, sigma);
        expect(rows.length).toBeGreaterThan(0);
        for (const d of rows) {
          for (const s of subjects) expect(d).toContain(s);
          for (const max of [PROMPT_DESCRIPTION_MAX, PROMPT_DESCRIPTION_WIDE_MAX]) {
            const p = promptDescription(d, max);
            expect(p.length).toBeLessThanOrEqual(max);
            // The subject label is the LAST thing the posture names, so it is whole in the prompt.
            expect(p).toContain(subjects[subjects.length - 1]);
          }
        }
      });
    }
  }
});

describe("outcomes and pressure", () => {
  it("a failed grant keeps the subject and the failure", () => {
    const [d] = stored(
      { ...roleGrant(LONG_UPN, LONG_ROLE, "", "Add eligible member to role"), result: "failure" },
      LONG_SIGMA_TITLE,
    );
    const p = promptDescription(d);
    expect(p).toContain(label(LONG_UPN));
    expect(p).toContain("[failure]");
  });
  // #3723: the outcome now sits between the verb and the role, so the grant clause of a failed
  // eligible row can outgrow the tail; the role and the member, at the end, stay whole.
  for (const result of ["failure", "timeout", "unknownFutureValue"]) {
    it(`a ${result} eligible grant keeps the whole role and the whole member in the prompt`, () => {
      const [d] = stored(
        { ...roleGrant(LONG_UPN, LONG_ROLE, "", "Add eligible member to role"), result },
        LONG_SIGMA_TITLE,
      );
      const clause = `${label(LONG_ROLE)} to user ${label(LONG_UPN)}`;
      expect(d).toContain(clause);
      for (const max of [PROMPT_DESCRIPTION_MAX, PROMPT_DESCRIPTION_WIDE_MAX]) {
        const p = promptDescription(d, max);
        expect(p.length).toBeLessThanOrEqual(max);
        expect(p).toContain(clause);
      }
    });
  }
  it("a failed eligible grant to a service principal keeps the longest clause whole", () => {
    const rec = record(
      "Add eligible member to role",
      [
        {
          type: "ServicePrincipal",
          id: CLIENT_SP,
          displayName: LONG_SP,
          modifiedProperties: [P("Role.DisplayName", LONG_ROLE)],
        },
      ],
      { result: "unknownFutureValue" },
    );
    const [d] = stored(rec, LONG_SIGMA_TITLE);
    const clause = `${label(LONG_ROLE)} to service principal ${label(LONG_SP)}`;
    expect(d).toContain(clause);
    const p = promptDescription(d);
    expect(p.length).toBeLessThanOrEqual(PROMPT_DESCRIPTION_MAX);
    expect(p).toContain(clause);
  });
  // #3742: the permission name now leads the object slot, after the outcome; the longest failed
  // permission clause keeps the name, the API and the grantee whole in the prompt.
  const NAME_55 = "DeviceManagementManagedDevices.PrivilegedOperations.All";
  const permissionGrant = (result: string, consentType?: string) =>
    record(
      consentType ? "Add delegated permission grant" : "Add app role assignment to service principal",
      [
        {
          type: "ServicePrincipal",
          id: GRAPH_SP,
          displayName: "Microsoft Graph",
          modifiedProperties: [
            ...(consentType
              ? [
                  P("DelegatedPermissionGrant.Scope", NAME_55),
                  P("DelegatedPermissionGrant.ConsentType", consentType),
                ]
              : [P("AppRole.Id", "role-id-1"), P("AppRole.Value", NAME_55)]),
            P("ServicePrincipal.ObjectID", CLIENT_SP),
            P("ServicePrincipal.DisplayName", LONG_SP),
            P("TargetId.ServicePrincipalNames", [GRAPH_APP]),
          ],
        },
      ],
      { result },
    );
  for (const result of ["failure", "timeout", "unknownFutureValue"]) {
    it(`a ${result} grant of a 55-char permission keeps the name and the grantee whole`, () => {
      const [d] = stored(permissionGrant(result), LONG_SIGMA_TITLE);
      const clause = `${NAME_55} on Microsoft Graph for ${label(LONG_SP)}`;
      expect(d).toContain(clause);
      for (const max of [PROMPT_DESCRIPTION_MAX, PROMPT_DESCRIPTION_WIDE_MAX]) {
        const p = promptDescription(d, max);
        expect(p.length).toBeLessThanOrEqual(max);
        expect(p).toContain(clause);
        expect(p).toContain(`[${result}]`);
      }
    });
  }
  it("a failed all-users delegated grant keeps the name, the grantee and the consent reach", () => {
    const [d] = stored(permissionGrant("unknownFutureValue", "AllPrincipals"), LONG_SIGMA_TITLE);
    // The full wording is over the 150-char object slot, so the API label shortens first.
    const clause = `${NAME_55} on Graph for ${label(LONG_SP)} (for all users)`;
    expect(d).toContain(clause);
    const p = promptDescription(d);
    expect(p.length).toBeLessThanOrEqual(PROMPT_DESCRIPTION_MAX);
    expect(p).toContain(clause);
  });
  it("derived notes keep their priority and the subject still survives", () => {
    const [d] = stored(roleGrant(LONG_UPN), LONG_SIGMA_TITLE);
    const note = ` [initial access: ${"synthetic correlation reason ".repeat(4).trim()}]`;
    const p = promptDescription(`${d}${note}`);
    expect(p).toContain(note.trim());
    expect(p).toContain(`to user ${label(LONG_UPN)}`);
  });
  it("under note pressure an owner add keeps the verb, the owner and the application whole", () => {
    const [d] = stored(
      record("Add owner to service principal", [
        { type: "User", id: "u-owner", userPrincipalName: LONG_UPN },
        { type: "ServicePrincipal", id: CLIENT_SP, displayName: LONG_SP },
      ]),
      LONG_SIGMA_TITLE,
    );
    const note = ` [initial access: ${"synthetic correlation reason ".repeat(6).trim()}]`;
    const p = promptDescription(`${d}${note}`);
    expect(p).toContain(`adds owner ${label(LONG_UPN)} to service principal ${label(LONG_SP)}`);
    expect(p).toContain(note.trim());
  });
  it("under note pressure an eligible custom role keeps the verb, eligibility, role and recipient", () => {
    // 50 characters: the posture slot (90) holds "assigns eligible directory role " + 58 at most.
    const role = "Synthetic Custom Privileged Authentication Role 02";
    const [d] = stored(roleGrant(LONG_UPN, role, "", "Add eligible member to role"), LONG_SIGMA_TITLE);
    const note = ` [initial access: ${"synthetic correlation reason ".repeat(6).trim()}]`;
    const p = promptDescription(`${d}${note}`);
    expect(p).toContain(`assigns eligible directory role ${role} to user ${label(LONG_UPN)}`);
  });
  it("a decoy posture in the initiator's name does not steal the kept span", () => {
    const decoy = "x assigns directory role Global Administrator to user decoy@corp.example";
    const [d] = stored(
      {
        ...roleGrant(LONG_UPN),
        initiatedBy: { app: { displayName: decoy, servicePrincipalId: "sp-decoy" } },
      },
      LONG_SIGMA_TITLE,
    );
    expect(promptDescription(d)).toContain(`to user ${label(LONG_UPN)}`);
  });
  it("a row that is not an Entra grant keeps the generic head-and-tail cut", () => {
    const d = `Entra audit: Update user by admin.synth@corp.example from 203.0.113.10 → ${"x".repeat(300)} [failure]`;
    expect(promptDescription(d)).toBe(headAndTail(d, PROMPT_DESCRIPTION_MAX));
    const aws = `AWS AttachUserPolicy by ${"y".repeat(260)} to user someone`;
    expect(promptDescription(aws)).toBe(headAndTail(aws, PROMPT_DESCRIPTION_MAX));
  });
});
