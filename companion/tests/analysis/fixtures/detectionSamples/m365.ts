// Microsoft 365 / Entra samples for the detection-overlap check (#2348): UAL records, Entra sign-ins
// and Entra directory-audit records, copied from tagsYamlCloudGaps, tagsYamlTimesketchM365,
// tagsYamlSigmaOverlap and sigmaCloudImport. The originals stay in their tests.
import { sample, type DetectionSample } from "./types.js";

/** An Entra sign-in in the Graph shape — the base for sign-in samples and Sigma-built ones. */
export const signInBase = (o: Record<string, unknown> = {}): Record<string, unknown> => ({
  id: "dddddddd-0000-4000-8000-000000000001",
  createdDateTime: "2026-03-01T10:00:00Z",
  userPrincipalName: "alice@example.test",
  appDisplayName: "Azure Portal",
  ipAddress: "198.51.100.7",
  clientAppUsed: "Browser",
  userAgent: "Mozilla/5.0",
  status: { errorCode: 0 },
  deviceDetail: { isCompliant: true, trustType: "AzureAd" },
  location: { city: "Paris", countryOrRegion: "FR" },
  resourceTenantId: "11111111-1111-4111-8111-111111111111",
  ...o,
});

/** An Entra directory-audit record in the Graph shape — the base for audit samples. */
/** A unified-audit-log record (#2500): an operation the importer does not grade, so a rule's own
 * `Operation` overwrites it. */
export const ualBase = (o: Record<string, unknown> = {}): Record<string, unknown> => ({
  CreationTime: "2026-03-01T10:00:00",
  Id: "00000000-0000-0000-0000-0000000000c1",
  Operation: "MailItemsAccessed",
  OrganizationId: "00000000-0000-0000-0000-0000000000aa",
  RecordType: 2,
  ResultStatus: "Succeeded",
  UserKey: "user@example.com",
  UserType: 0,
  Workload: "Exchange",
  ClientIP: "198.51.100.10",
  UserId: "user@example.com",
  ...o,
});

/** An Azure Activity Log event, REST shape (#2500): a neutral read a rule's operationName overwrites. */
export const azureActivityBase = (o: Record<string, unknown> = {}): Record<string, unknown> => ({
  eventTimestamp: "2026-03-01T10:00:00Z",
  caller: "user@example.com",
  correlationId: "00000000-0000-0000-0000-0000000000c2",
  resourceId: "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg1",
  operationName: { value: "Microsoft.Resources/subscriptions/resourceGroups/read" },
  status: { value: "Succeeded" },
  httpRequest: { clientIpAddress: "198.51.100.10" },
  ...o,
});

export const auditBase = (o: Record<string, unknown> = {}): Record<string, unknown> => ({
  id: "aaaaaaaa-0000-4000-8000-000000000001",
  activityDateTime: "2026-03-01T10:00:00Z",
  activityDisplayName: "Update user",
  category: "UserManagement",
  result: "success",
  loggedByService: "Core Directory",
  initiatedBy: { user: { userPrincipalName: "alice@example.test", ipAddress: "198.51.100.4" } },
  targetResources: [{ id: "t1", displayName: "user1", type: "User" }],
  ...o,
});

/** A flat UAL record (Operation + Workload at the top level). */
const ual = (Workload: string, Operation: string, extra: Record<string, unknown> = {}) => ({
  CreationTime: "2026-01-01T00:00:00",
  Id: "aaaaaaaa-0000-4000-8000-000000000101",
  Operation,
  Workload,
  RecordType: 1,
  UserId: "admin@example.com",
  ClientIP: "198.51.100.4",
  OrganizationId: "11111111-1111-4111-8111-111111111111",
  ResultStatus: "Succeeded",
  ...extra,
});
const exchange = (op: string, params: Array<[string, string]> = []) =>
  ual("Exchange", op, { Parameters: params.map(([Name, Value]) => ({ Name, Value })) });
const aad = (op: string) => ual("AzureActiveDirectory", op, { RecordType: 8 });

const GAPS = "tagsYamlCloudGaps";
const TS = "tagsYamlTimesketchM365";
const SIGMA = "sigmaCloudImport / tagsYamlSigmaOverlap";
const BEC = "exchangeAuditBec / m365BecPairing (#2550)";
const m = (id: string, from: string, record: Record<string, unknown>) => sample("m365", id, from, record);

const BROWSER =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36";
const TEAMFILTRATION =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Teams/1.3.00.30866 Chrome/80.0.3987.165 Electron/8.5.1 Safari/537.36";

export const M365_SAMPLES: readonly DetectionSample[] = [
  // ── UAL (no Sigma path: the bundled rules read Entra sign-in and audit logs only) ──
  m(
    "ual.Set-AdminAuditLogConfig",
    GAPS,
    exchange("Set-AdminAuditLogConfig", [["UnifiedAuditLogIngestionEnabled", "False"]]),
  ),
  // #2549: the importer grades the setting — admin audit logging OFF is High (no Sigma rule reads
  // it); Exchange's own host turning it ON is Info and no path grades it.
  m(
    "ual.Set-AdminAuditLogConfig.adminLogOff",
    "exchangeAuditConfig (#2549)",
    exchange("Set-AdminAuditLogConfig", [["AdminAuditLogEnabled", "False"]]),
  ),
  // #2605: the importer grades Set-Mailbox audit settings — a zero AuditLogAgeLimit is High.
  m(
    "ual.Set-Mailbox.auditAgeZero",
    "exchangeMailboxAudit (#2605)",
    exchange("Set-Mailbox", [
      ["Identity", "victim@example.test"],
      ["AuditLogAgeLimit", "00:00:00"],
    ]),
  ),
  m(
    "ual.Set-Mailbox.auditAgeOneDay",
    "exchangeMailboxAudit (#2605)",
    exchange("Set-Mailbox", [
      ["Identity", "victim@example.test"],
      ["AuditLogAgeLimit", "1.00:00:00"],
    ]),
  ),
  m("ual.Set-AdminAuditLogConfig.systemOn", "exchangeAuditConfig (#2549)", {
    ...exchange("Set-AdminAuditLogConfig", [["AdminAuditLogEnabled", "True"]]),
    UserId: "NT AUTHORITY\\SYSTEM (Microsoft.Exchange.ServiceHost)",
    UserType: 3,
  }),
  m("ual.AddServicePrincipal.firstParty", "entraAuditImport (#2549)", {
    ...aad("Add service principal."),
    UserType: 4,
    UserId: "ServicePrincipal_44444444-4444-4444-8444-444444444444",
    Actor: [
      { ID: "Windows Azure Service Management API", Type: 1 },
      { ID: "797f4846-ba00-4fd7-ba43-dac1f8f63013", Type: 2 },
      { ID: "ServicePrincipal_44444444-4444-4444-8444-444444444444", Type: 2 },
      { ID: "ServicePrincipal", Type: 2 },
    ],
    Target: [{ ID: "ServicePrincipal_55555555-5555-4555-8555-555555555555", Type: 2 }],
  }),
  // #2557: a user named like the admin account ("rn" for "m") — Add user is Medium by operation, the
  // look-alike check raises it to High.
  m("ual.AddUser.lookalike", "m365Lookalike (#2557)", {
    ...aad("Add user."),
    Target: [
      { ID: "User_66666666-6666-4666-8666-666666666666", Type: 2 },
      { ID: "User", Type: 2 },
      { ID: "example-adrnin@example.com", Type: 5 },
    ],
  }),
  m("ual.New-InboundConnector", GAPS, exchange("New-InboundConnector", [["Name", "c1"]])),
  m("ual.Enable-InboxRule", GAPS, exchange("Enable-InboxRule", [["Identity", "r"]])),
  m(
    "ual.Add-RecipientPermission",
    GAPS,
    exchange("Add-RecipientPermission", [
      ["Identity", "ceo"],
      ["Trustee", "x@example.com"],
      ["AccessRights", "SendAs"],
    ]),
  ),
  m("ual.AddOwnerToApplication", GAPS, aad("Add owner to application.")),
  m("ual.UpdateServicePrincipal", GAPS, aad("Update service principal.")),
  m("ual.SearchQueryInitiatedExchange", GAPS, exchange("SearchQueryInitiatedExchange")),
  m(
    "ual.FileSyncDownloadedFull",
    GAPS,
    ual("SharePoint", "FileSyncDownloadedFull", { ObjectId: "https://example.sharepoint.com/a.docx" }),
  ),
  m("ual.AtpDetection", GAPS, ual("ThreatIntelligence", "AtpDetection", { RecordType: 47 })),
  m(
    "ual.New-InboxRule.hidingFolder",
    GAPS,
    exchange("New-InboxRule", [
      ["Name", "r"],
      ["MoveToFolder", "Archiv"],
    ]),
  ),
  m("ual.New-InboxRule.forward", TS, exchange("New-InboxRule", [["ForwardTo", "x@example.net"]])),
  m("ual.AddMemberToRole", TS, aad("Add member to role.")),
  m("ual.RemoveMemberFromRole", TS, aad("Remove member from role.")),
  m("ual.AddAppRoleAssignmentGrant", TS, aad("Add app role assignment grant to user.")),
  m("ual.ConsentToApplication", TS, aad("Consent to application.")),
  m("ual.AddApplication", TS, aad("Add application.")),
  m("ual.AddServicePrincipal", TS, aad("Add service principal.")),
  m("ual.AddServicePrincipalCredentials", TS, aad("Add service principal credentials.")),
  m("ual.New-TransportRule", TS, exchange("New-TransportRule")),
  m("ual.Add-MailboxPermission", TS, exchange("Add-MailboxPermission")),
  m("ual.AddUser", TS, aad("Add user.")),
  m("ual.DeleteUser", TS, aad("Delete user.")),
  m("ual.UpdateUser", TS, aad("Update user.")),
  m("ual.ResetUserPassword", TS, aad("Reset user password.")),
  m("ual.UserLoggedIn", TS, aad("UserLoggedIn")),
  m("ual.UserLoginFailed", TS, aad("UserLoginFailed")),
  // #2609: a UAL sign-in carries its user agent in ExtendedProperties; MFA disable by its real name.
  m(
    "ual.UserLoggedIn.azureHound",
    GAPS,
    ual("AzureActiveDirectory", "UserLoggedIn", {
      RecordType: 15,
      ExtendedProperties: [{ Name: "UserAgent", Value: "azurehound/v2.0.4" }],
    }),
  ),
  m(
    "ual.UserLoggedIn.powershell",
    GAPS,
    ual("AzureActiveDirectory", "UserLoggedIn", {
      RecordType: 15,
      ExtendedProperties: [{ Name: "UserAgent", Value: "PowerShell/7.4" }],
    }),
  ),
  m("ual.DisableStrongAuthentication", "m365Import (#2609)", aad("Disable Strong Authentication.")),
  // #2550 BEC grades: an alias mailbox classed by the actor's domain, a delete rule, a person's and
  // the service's FullAccess grant, anonymous sharing and an owner's hard delete.
  m("ual.New-InboxRule.aliasForwardOut", BEC, {
    ...exchange("New-InboxRule", [
      ["Name", "Fin"],
      ["BodyContainsWords", "Invoice;Payments"],
      ["ForwardTo", "x@example.net"],
    ]),
    ObjectId: "ceo\\Fin",
    UserType: 2,
  }),
  m(
    "ual.New-InboxRule.delete",
    BEC,
    exchange("New-InboxRule", [
      ["Name", ""],
      ["BodyContainsWords", "x"],
      ["DeleteMessage", "True"],
    ]),
  ),
  m("ual.Add-MailboxPermission.fullAccess", BEC, {
    ...exchange("Add-MailboxPermission", [
      ["Identity", "ceo"],
      ["User", "helper"],
      ["AccessRights", "FullAccess"],
    ]),
    UserType: 2,
  }),
  m("ual.Add-MailboxPermission.system", BEC, {
    ...exchange("Add-MailboxPermission", [
      ["Identity", "DiscoverySearchMailbox"],
      ["User", "Discovery Management"],
      ["AccessRights", "FullAccess"],
    ]),
    UserType: 3,
    UserId: "NT AUTHORITY\\SYSTEM (Microsoft.Exchange.ServiceHost)",
  }),
  m(
    "ual.AnonymousLinkCreated",
    BEC,
    ual("OneDrive", "AnonymousLinkCreated", {
      RecordType: 14,
      ObjectId: "https://example-my.sharepoint.com/personal/a/Documents/a.docx",
    }),
  ),
  m(
    "ual.HardDelete.owner",
    BEC,
    ual("Exchange", "HardDelete", {
      RecordType: 3,
      LogonType: 0,
      UserId: "user@example.com",
      MailboxOwnerUPN: "user@example.com",
      AffectedItems: [{ Id: "i1", Subject: "s" }],
    }),
  ),
  // #2551: a Security & Compliance alert — the importer grades it, the tagger rule is tag-only.
  m(
    "ual.AlertTriggered",
    "m365Alert (#2551)",
    ual("SecurityComplianceCenter", "AlertTriggered", {
      RecordType: 40,
      UserId: "SecurityComplianceAlerts",
      ObjectId: "00000000-0000-0000-0000-0000000000d1",
      AlertId: "00000000-0000-0000-0000-0000000000d1",
      Name: "Creation of forwarding/redirect rule",
      Severity: "Low",
      Data: JSON.stringify({
        an: "Creation of forwarding/redirect rule",
        sev: "Low",
        f3u: "user@example.com",
        op: "MailRedirect",
      }),
    }),
  ),

  // ── Entra sign-in ──
  m("signin.axios", GAPS, signInBase({ userAgent: "axios/1.6.8" })),
  m(
    "signin.nodeFetch.nonInteractive",
    GAPS,
    signInBase({
      userAgent: "node-fetch/1.0",
      signInEventTypes: ["nonInteractiveUser"],
      isInteractive: false,
    }),
  ),
  m("signin.teamFiltration", GAPS, signInBase({ userAgent: TEAMFILTRATION })),
  m("signin.aadInternals", GAPS, signInBase({ userAgent: "AADInternals" })),
  m("signin.pythonRequests", GAPS, signInBase({ userAgent: "python-requests/2.31" })),
  m("signin.browser", GAPS, signInBase({ userAgent: BROWSER })),
  m("signin.azureHound", SIGMA, signInBase({ userAgent: "azurehound/v2.1.0" })),
  m(
    "signin.lockout",
    SIGMA,
    signInBase({ status: { errorCode: 50053, failureReason: "Account is locked" } }),
  ),
  m("signin.riskHigh", TS, signInBase({ riskLevelDuringSignIn: "high" })),
  m("signin.ropc", TS, signInBase({ userAgent: "BAV2ROPC", riskLevelDuringSignIn: "none" })),

  // ── Entra directory audit ──
  m(
    "audit.AddServicePrincipal",
    SIGMA,
    auditBase({
      activityDisplayName: "Add service principal",
      category: "ApplicationManagement",
      targetResources: [{ id: "t1", displayName: "app1", type: "ServicePrincipal" }],
    }),
  ),
  m(
    "audit.DisableStrongAuthentication",
    "m365Import (#2609)",
    auditBase({ activityDisplayName: "Disable Strong Authentication", category: "UserManagement" }),
  ),
  m(
    "audit.SetDeviceRegistrationPolicies",
    SIGMA,
    auditBase({ activityDisplayName: "Set device registration policies", category: "Policy" }),
  ),
  m(
    "audit.AddMemberToRole",
    TS,
    auditBase({ activityDisplayName: "Add member to role", category: "RoleManagement" }),
  ),
  m(
    "audit.CreateConditionalAccessPolicy",
    TS,
    auditBase({ activityDisplayName: "Create conditional access policy", category: "Policy" }),
  ),
  m(
    "audit.UpdateAuthenticationMethodsPolicy",
    TS,
    auditBase({ activityDisplayName: "Update authentication methods policy", category: "Policy" }),
  ),
  m(
    "audit.UpdateAuditLogSettings",
    TS,
    auditBase({ activityDisplayName: "Update auditLogSettings", category: "Policy" }),
  ),
  m(
    "audit.ActivateEligibleRole",
    TS,
    auditBase({ activityDisplayName: "Activate eligible role assignment", category: "RoleManagement" }),
  ),
  m(
    "audit.DismissRiskyUser",
    TS,
    auditBase({ activityDisplayName: "Dismiss risky user", category: "UserManagement" }),
  ),
  m(
    "audit.AddDelegatedPermissionGrant.mailRead",
    GAPS,
    auditBase({
      activityDisplayName: "Add delegated permission grant",
      category: "ApplicationManagement",
      targetResources: [
        {
          type: "ServicePrincipal",
          id: "cccccccc-0000-4000-8000-000000000001",
          displayName: "Sync",
          modifiedProperties: [
            { displayName: "DelegatedPermissionGrant.Scope", oldValue: '""', newValue: '"Mail.Read"' },
          ],
        },
      ],
    }),
  ),
  // #2604: labelled cloud detections the importer now grades from the record's own parameters.
  m(
    "ual.Set-MailboxAuditBypassAssociation.on",
    "exchangeAdminCmdlets (#2604)",
    exchange("Set-MailboxAuditBypassAssociation", [
      ["AuditBypassEnabled", "True"],
      ["Identity", "alex@example.test"],
    ]),
  ),
  m(
    "ual.Set-CASMailbox.popImap",
    "exchangeAdminCmdlets (#2604)",
    exchange("Set-CASMailbox", [
      ["Identity", "lee@example.test"],
      ["ImapEnabled", "True"],
      ["PopEnabled", "True"],
      ["OWAEnabled", "True"],
    ]),
  ),
  m(
    "ual.New-RoleGroup.impersonation",
    "exchangeAdminCmdlets (#2604)",
    exchange("New-RoleGroup", [
      ["Name", "ImpersonationGroup"],
      ["Roles", "ApplicationImpersonation"],
      ["Members", "22222222-3333-4444-8555-666666666666"],
    ]),
  ),
  m("ual.Remove-DlpCompliancePolicy", "m365ComplianceCmdlet (#2604)", {
    ...ual("SecurityComplianceCenter", "Remove-DlpCompliancePolicy", { RecordType: 18 }),
    Parameters: '-Identity "Finance DLP"',
  }),
  m("ual.UpdateUser.mfaCleared", "entraSettingSignals (#2604)", {
    ...aad("Update user."),
    ModifiedProperties: [
      {
        Name: "StrongAuthenticationRequirement",
        OldValue: '[{"RelyingParty":"*","State":1}]',
        NewValue: "[]",
      },
      { Name: "Included Updated Properties", OldValue: "", NewValue: "StrongAuthenticationRequirement" },
    ],
    Target: [
      { ID: "User_44444444-0000-4000-8000-000000000002", Type: 2 },
      { ID: "dana@example.test", Type: 5 },
    ],
  }),
  m("ual.SetFederationSettings", "entraTrustSignals", aad("Set federation settings on domain.")),
  m("signin.deviceCode", "entraDeviceCode", signInBase({ authenticationProtocol: "deviceCode" })),
  m(
    "ual.SiteCollectionAdminAdded",
    "m365SiteAdmin",
    ual("SharePoint", "SiteCollectionAdminAdded", { TargetUserOrGroupName: "bob@example.com" }),
  ),
  ...[
    "Set domain authentication",
    "Set federation settings on domain",
    "Update security defaults",
    "Add a partner to cross-tenant access setting",
  ].map((activityDisplayName) =>
    m(`audit.${activityDisplayName}`, "entraTrustSignals", auditBase({ activityDisplayName })),
  ),
  m(
    "audit.UpdateUser.syncIdentity",
    "entraTrustSignals",
    auditBase({
      targetResources: [
        {
          id: "t1",
          type: "User",
          userPrincipalName: "dana@example.test",
          modifiedProperties: [{ displayName: "SourceAnchor", oldValue: "[]", newValue: '["QUJD"]' }],
        },
      ],
    }),
  ),
  m("ual.UpdateAuthorizationPolicy.selfConsent", "entraSettingSignals (#2604)", {
    ...aad("Update authorization policy."),
    ModifiedProperties: [
      {
        Name: "PermissionGrantPolicyIdsAssignedToDefaultUserRole",
        OldValue: "[]",
        NewValue: '["ManagePermissionGrantsForSelf.microsoft-user-default-legacy"]',
      },
    ],
  }),
  m(
    "audit.UpdateUser.mfaCleared",
    "entraSettingSignals (#2604)",
    auditBase({
      targetResources: [
        {
          id: "44444444-0000-4000-8000-000000000002",
          type: "User",
          userPrincipalName: "dana@example.test",
          modifiedProperties: [
            {
              displayName: "StrongAuthenticationRequirement",
              oldValue: '[{"RelyingParty":"*","State":1}]',
              newValue: "[]",
            },
          ],
        },
      ],
    }),
  ),
  m(
    "audit.UpdateUser.auditPlanDisabled",
    "entraSettingSignals (#2604)",
    auditBase({
      targetResources: [
        {
          id: "44444444-0000-4000-8000-000000000002",
          type: "User",
          userPrincipalName: "dana@example.test",
          modifiedProperties: [
            {
              displayName: "AssignedLicense",
              oldValue: JSON.stringify([
                "[SkuName=EXAMPLEPACK_E5, SkuId=55555555-0000-4000-8000-000000000004, DisabledPlans=[]]",
              ]),
              newValue: JSON.stringify([
                "[SkuName=EXAMPLEPACK_E5, SkuId=55555555-0000-4000-8000-000000000004, DisabledPlans=[M365_ADVANCED_AUDITING]]",
              ]),
            },
          ],
        },
      ],
    }),
  ),
  m(
    "audit.UpdateAuthorizationPolicy.selfConsent",
    "entraSettingSignals (#2604)",
    auditBase({
      activityDisplayName: "Update authorization policy",
      category: "Policy",
      targetResources: [
        {
          id: "66666666-0000-4000-8000-000000000005",
          type: "Policy",
          displayName: "Authorization Policy",
          modifiedProperties: [
            {
              displayName: "PermissionGrantPolicyIdsAssignedToDefaultUserRole",
              oldValue: "[]",
              newValue: '["ManagePermissionGrantsForSelf.microsoft-user-default-legacy"]',
            },
          ],
        },
      ],
    }),
  ),
];
