// One record per operation the cloud and identity importers know by name, for
// importOperationSweep.test.ts. Keyed tables are read from their keys, so a new operation is covered
// the day it lands. Rules matched by pattern and the Entra decoder list their operations here, and the
// sweep fails when a rule or a branch has none.
import { AWS_ACTIONS } from "../../src/analysis/awsImport.js";
import { AZURE_RULES } from "../../src/analysis/azureGradeRules.js";
import { GCP_RULES } from "../../src/analysis/gcpSeverityRules.js";

/** The names a record is about. Long ones are the ordinary length in a large tenant. */
export interface Names {
  /** Who did it. */
  actor: string;
  /** What it was done to: a user, application, role, bucket or rule name. */
  target: string;
  /** A permission or scope, for the operations that grant one. */
  permission: string;
}

export interface Variant {
  failed: boolean;
  /** The actor acts on itself. */
  self: boolean;
}

export interface Family {
  id: string;
  kind: string;
  file: string;
  ops: readonly string[];
  /** One record of `op`, at `time`. */
  record(op: string, names: Names, variant: Variant, time: string): unknown;
  /** False for a log whose record has no failed form: a failure is another operation's name. */
  fails?: boolean;
  /** The whole file; a JSON array of the records when absent. */
  wrap?(records: readonly unknown[]): unknown;
}

const ADDR = "203.0.113.7";
const SP = "2b7f3c1a-1111-4aaa-8bbb-000000000001";
const GRAPH_SP = "3c8e4d2b-2222-4bbb-9ccc-000000000002";
const USER = "4d9f5e3c-3333-4ccc-addd-000000000003";
const GRAPH_APP = "00000003-0000-0000-c000-000000000000";

export const AZURE_OPERATIONS: readonly string[] = [
  "Microsoft.Authorization/roleAssignments/write",
  "Microsoft.Authorization/roleDefinitions/write",
  "Microsoft.Compute/virtualMachines/runCommand/action",
  "Microsoft.Compute/virtualMachines/runCommands/write",
  "Microsoft.Network/networkSecurityGroups/securityRules/write",
  "Microsoft.KeyVault/register/action",
  "Microsoft.KeyVault/vaults/accessPolicies/write",
  "Microsoft.Storage/storageAccounts/listKeys/action",
  "Microsoft.Storage/storageAccounts/listAccountSas/action",
  "Microsoft.Web/sites/publishxml/action",
  "Microsoft.Sql/servers/firewallRules/write",
  "Microsoft.Insights/diagnosticSettings/delete",
  "Microsoft.Compute/virtualMachines/write",
  "Microsoft.Storage/storageAccounts/write",
  "Microsoft.Resources/subscriptions/resourceGroups/delete",
];

export const GCP_OPERATIONS: readonly string[] = [
  "google.iam.admin.v1.CreateServiceAccountKey",
  "google.iam.admin.v1.CreateServiceAccount",
  "google.iam.admin.v1.CreateRole",
  "v1.compute.firewalls.insert",
  "google.logging.v2.ConfigServiceV2.DeleteSink",
  "google.logging.v2.LoggingServiceV2.sinks.delete",
  "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion",
  "v1.compute.snapshots.insert",
  "v1.compute.disks.insert",
  "v1.compute.instances.insert",
  "storage.objects.get",
  "cloudsql.instances.delete",
];

export const ENTRA_OPERATIONS: readonly string[] = [
  "Add service principal credentials",
  "Update application - Certificates and secrets management",
  "Remove service principal credentials",
  "Add app role assignment to service principal",
  "Remove app role assignment from service principal",
  "Add delegated permission grant",
  "Remove delegated permission grant",
  "Consent to application",
  "Add member to role",
  "Add eligible member to role",
  "Remove member from role",
  "Add owner to application",
  "Remove owner from service principal",
];

export const RULE_TABLES = [
  { table: "AZURE_RULES", rules: AZURE_RULES, ops: AZURE_OPERATIONS },
  { table: "GCP_RULES", rules: GCP_RULES, ops: GCP_OPERATIONS },
] as const;

const keyList = (key: string): string =>
  `[KeyIdentifier=${key},KeyType=Password,KeyUsage=Verify,DisplayName=deploy]`;
const prop = (displayName: string, newValue: unknown, oldValue: unknown = null) => ({
  displayName,
  oldValue,
  newValue,
});

/** The target resources of one Entra directory change, by what the operation changes. */
function entraTargets(op: string, n: Names, self: boolean): unknown[] {
  const app = { type: "ServicePrincipal", id: SP, displayName: n.target };
  const api = { type: "ServicePrincipal", id: GRAPH_SP, displayName: "Microsoft Graph" };
  const member = { type: "User", id: USER, userPrincipalName: `${n.target}@acme.example` };
  const api0 = prop("TargetId.ServicePrincipalNames", [GRAPH_APP]);
  if (/credentials|secrets management/i.test(op))
    return [
      {
        ...app,
        modifiedProperties: [prop("KeyDescription", JSON.stringify([keyList("k-new")]), JSON.stringify([]))],
      },
    ];
  if (/app role assignment/i.test(op))
    return [
      {
        ...api,
        modifiedProperties: [
          prop("AppRole.Value", n.permission),
          prop("ServicePrincipal.ObjectID", SP),
          prop("ServicePrincipal.DisplayName", n.target),
          api0,
        ],
      },
      ...(self ? [] : []),
    ];
  if (/permission grant/i.test(op))
    return [
      {
        ...api,
        modifiedProperties: [
          prop("DelegatedPermissionGrant.Scope", n.permission),
          prop("DelegatedPermissionGrant.ConsentType", "AllPrincipals"),
          prop("DelegatedPermissionGrant.ResourceId", GRAPH_SP),
          api0,
        ],
      },
      { ...app, modifiedProperties: [] },
    ];
  if (/consent/i.test(op))
    return [
      {
        ...app,
        modifiedProperties: [
          prop("ConsentContext.IsAdminConsent", "True"),
          prop(
            "ConsentAction.Permissions",
            `[] => [[Id: g1, ClientId: ${SP}, PrincipalId: , ResourceId: ${GRAPH_SP}, ConsentType: AllPrincipals, Scope: ${n.permission}]];`,
          ),
        ],
      },
    ];
  if (/role/i.test(op))
    return [
      { type: "Role", id: "62e90394-69f5-4237-9190-012177145e10", modifiedProperties: [] },
      { ...member, modifiedProperties: [prop("Role.DisplayName", `${n.permission} Administrator`)] },
    ];
  return [member, app];
}

export const FAMILIES: readonly Family[] = [
  {
    id: "aws",
    kind: "aws",
    file: "cloudtrail.json",
    ops: Object.keys(AWS_ACTIONS),
    wrap: (records) => ({ Records: records }),
    record: (op, n, v, time) => ({
      eventVersion: "1.08",
      eventID: `ct-${time}`,
      eventTime: time,
      eventName: op,
      eventSource: `${AWS_ACTIONS[op].sources[0]}.amazonaws.com`,
      awsRegion: "us-east-1",
      sourceIPAddress: ADDR,
      userIdentity: { type: "IAMUser", userName: n.actor, accountId: "111122223333" },
      requestParameters: {
        userName: v.self ? n.actor : n.target,
        roleName: n.target,
        bucketName: n.target,
        policyArn: `arn:aws:iam::aws:policy/${n.permission}`,
      },
      ...(v.failed ? { errorCode: "AccessDenied", errorMessage: "not authorized" } : {}),
    }),
  },
  {
    id: "m365",
    kind: "m365",
    file: "ual.json",
    ops: [],
    record: (op, n, v, time) => ({
      CreationDate: time,
      Operation: op,
      Workload: "Exchange",
      UserIds: `${n.actor}@acme.example`,
      AuditData: JSON.stringify({
        Id: `ual-${time}`,
        CreationTime: time.slice(0, 19),
        Operation: op,
        Workload: "Exchange",
        UserId: `${n.actor}@acme.example`,
        ClientIP: ADDR,
        ObjectId: v.self ? `${n.actor}@acme.example` : `${n.target}@acme.example`,
        ResultStatus: v.failed ? "Failed" : "Succeeded",
      }),
    }),
  },
  {
    id: "okta",
    kind: "okta",
    file: "okta.json",
    ops: [],
    record: (op, n, v, time) => ({
      uuid: `evt-${time}`,
      published: time,
      eventType: op,
      displayMessage: "Operation",
      severity: "WARN",
      actor: { id: "00u1", type: "User", alternateId: `${n.actor}@acme.example` },
      target: [{ id: "00u2", type: "User", alternateId: `${v.self ? n.actor : n.target}@acme.example` }],
      client: { ipAddress: ADDR },
      outcome: { result: v.failed ? "FAILURE" : "SUCCESS" },
    }),
  },
  {
    id: "gws",
    fails: false,
    kind: "gws",
    file: "gws.json",
    ops: [],
    record: (op, n, v, time) => ({
      kind: "admin#reports#activity",
      id: { time, uniqueQualifier: time, applicationName: "admin" },
      actor: { email: `${n.actor}@acme.example` },
      ipAddress: ADDR,
      events: [
        {
          type: "USER_SETTINGS",
          name: op,
          parameters: [
            { name: "USER_EMAIL", value: `${v.self ? n.actor : n.target}@acme.example` },
            ...(v.failed ? [{ name: "login_failure_type", value: "login_failure" }] : []),
          ],
        },
      ],
    }),
  },
  {
    id: "azure",
    kind: "cloud",
    file: "activity.json",
    ops: AZURE_OPERATIONS,
    record: (op, n, v, time) => ({
      time,
      operationName: op,
      category: "Administrative",
      caller: `${n.actor}@acme.example`,
      callerIpAddress: ADDR,
      resourceId: `/subscriptions/00000000-1111-2222-3333-444444444444/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/${n.target}`,
      resultType: v.failed ? "Failure" : "Success",
      correlationId: `c-${time}`,
    }),
  },
  {
    id: "gcp",
    kind: "cloud",
    file: "gcp.json",
    ops: GCP_OPERATIONS,
    record: (op, n, v, time) => ({
      insertId: `gcp-${time}`,
      timestamp: time,
      logName: "projects/test/logs/cloudaudit.googleapis.com%2Factivity",
      protoPayload: {
        methodName: op,
        serviceName: "iam.googleapis.com",
        resourceName: `projects/test/things/${n.target}`,
        authenticationInfo: { principalEmail: `${n.actor}@acme.example` },
        requestMetadata: { callerIp: ADDR },
        ...(v.failed ? { status: { code: 7, message: "PERMISSION_DENIED" } } : {}),
      },
    }),
  },
  {
    id: "entra",
    kind: "m365",
    file: "entra.json",
    ops: ENTRA_OPERATIONS,
    record: (op, n, v, time) => ({
      id: `rec-${time}`,
      category: "ApplicationManagement",
      activityDateTime: time,
      activityDisplayName: op,
      result: v.failed ? "failure" : "success",
      initiatedBy: v.self
        ? { app: { appId: "app-1", servicePrincipalId: SP, displayName: n.target } }
        : { user: { id: USER, userPrincipalName: `${n.actor}@acme.example`, ipAddress: ADDR } },
      targetResources: entraTargets(op, n, v.self),
    }),
  },
];
