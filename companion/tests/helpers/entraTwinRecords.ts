// One Entra directory change as each of the two Microsoft logs writes it (#4180): the Entra audit log
// (Graph `directoryAudits`: fractional seconds, no tenant) and the Microsoft 365 unified audit log
// (whole seconds, no zone, the tenant). Synthetic ids, example.invalid names, TEST-NET addresses.

type Row = Record<string, unknown>;
/** The two copies of one change. */
export interface Twin {
  entra: Row;
  unified: Row;
}
type AppName = "a" | "b";

const APPS: Record<AppName, { sp: string; appId: string }> = {
  a: { sp: "2b7f3c1a-1111-4aaa-8bbb-0000000000a1", appId: "5e0a6f4d-4444-4ddd-beee-0000000000a1" },
  b: { sp: "2b7f3c1a-1111-4aaa-8bbb-0000000000b1", appId: "5e0a6f4d-4444-4ddd-beee-0000000000b1" },
};
const APP_NAME = "Sync"; // both applications: a name joins nothing
const GRAPH_SP = "3c8e4d2b-2222-4bbb-9ccc-000000000002";
const GRAPH_APP = "00000003-0000-0000-c000-000000000000";
const ADMIN = "4d9f5e3c-3333-4ccc-addd-000000000003";
const VICTIM = "4d9f5e3c-3333-4ccc-addd-000000000004";
const GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10";
export const TWIN_TENANT = "6f1b7a5e-5555-4eee-8fff-000000000006";
const T = Date.parse("2024-05-01T10:00:00Z");
const seconds = (s: number): string => new Date(T + s * 1000).toISOString().slice(0, 19);

interface Prop {
  name: string;
  oldValue?: string;
  newValue: string;
}
interface Target {
  type: "ServicePrincipal" | "User";
  id: string;
  name: string;
}
interface Change {
  /** Seconds after the first credential; also what makes the request id of the change unique. */
  at: number;
  operation: string;
  target: Target;
  props: Prop[];
  failed?: boolean;
  /** The application that made the change; the administrator otherwise. */
  by?: { sp: string; appId: string };
  /** Write `by` as the unified log documents it: the name and app id pairs before the object id. */
  documentedActor?: boolean;
}

function unifiedActor(c: Change): Row {
  if (!c.by)
    return {
      UserId: "admin@example.invalid",
      UserType: 0,
      Actor: [
        { ID: "admin@example.invalid", Type: 5 },
        { ID: `User_${ADMIN}`, Type: 2 },
        { ID: ADMIN, Type: 2 },
        { ID: "User", Type: 2 },
      ],
    };
  const objectId = [
    { ID: `ServicePrincipal_${c.by.sp}`, Type: 2 },
    { ID: c.by.sp, Type: 2 },
    { ID: "ServicePrincipal", Type: 2 },
  ];
  return c.documentedActor
    ? {
        UserId: `ServicePrincipal_${c.by.sp}`,
        UserType: 4,
        Actor: [{ ID: APP_NAME, Type: 1 }, { ID: c.by.appId, Type: 2 }, ...objectId],
      }
    : { UserId: c.by.appId, UserType: 5, Actor: [...objectId, { ID: APP_NAME, Type: 1 }] };
}

function twin(c: Change): Twin {
  const n = String(1000 + c.at).padStart(12, "0");
  const request = `44444444-dddd-4ddd-8ddd-${n}`;
  return {
    entra: {
      id: `Directory_${n}`,
      correlationId: request,
      activityDateTime: `${seconds(c.at)}.4310000Z`,
      activityDisplayName: c.operation,
      result: c.failed ? "failure" : "success",
      initiatedBy: c.by
        ? { app: { appId: c.by.appId, servicePrincipalId: c.by.sp, displayName: APP_NAME } }
        : { user: { id: ADMIN, userPrincipalName: "admin@example.invalid", ipAddress: "203.0.113.5" } },
      targetResources: [
        {
          type: c.target.type,
          id: c.target.id,
          ...(c.target.type === "User"
            ? { userPrincipalName: c.target.name }
            : { displayName: c.target.name }),
          modifiedProperties: c.props.map((p) => ({
            displayName: p.name,
            oldValue: p.oldValue ?? null,
            newValue: p.newValue,
          })),
        },
      ],
    },
    unified: {
      Id: `55555555-eeee-4eee-8eee-${n}`,
      CreationTime: seconds(c.at),
      Operation: `${c.operation}.`,
      OrganizationId: TWIN_TENANT,
      RecordType: 8,
      ResultStatus: c.failed ? "Failure" : "Success",
      Workload: "AzureActiveDirectory",
      InterSystemsId: request,
      ...unifiedActor(c),
      Target: [
        { ID: `${c.target.type}_${c.target.id}`, Type: 2 },
        { ID: c.target.id, Type: 2 },
        { ID: c.target.type, Type: 2 },
        { ID: c.target.name, Type: c.target.type === "User" ? 5 : 1 },
      ],
      ModifiedProperties: c.props.map((p) => ({
        Name: p.name,
        OldValue: p.oldValue ?? "",
        NewValue: p.newValue,
      })),
    },
  };
}

const keyText = (id: string): string =>
  `[KeyIdentifier=${id},KeyType=Password,KeyUsage=Verify,DisplayName=deploy]`;

/** A client secret taken off the application's service principal: a Low row. */
export const twinRemoval = (at: number): Twin =>
  twin({
    at,
    operation: "Remove service principal credentials",
    target: { type: "ServicePrincipal", id: APPS.a.sp, name: APP_NAME },
    props: [{ name: "KeyDescription", oldValue: JSON.stringify([keyText("k-old")]), newValue: "[]" }],
  });

/** A new client secret on the application's service principal. */
export const twinCredential = (
  o: { app?: AppName; at?: number; key?: string; failed?: boolean } = {},
): Twin =>
  twin({
    at: o.at ?? 0,
    operation: "Add service principal credentials",
    target: { type: "ServicePrincipal", id: APPS[o.app ?? "a"].sp, name: APP_NAME },
    props: [
      { name: "KeyDescription", oldValue: "[]", newValue: JSON.stringify([keyText(o.key ?? "k-new")]) },
    ],
    failed: o.failed,
  });

/** An application permission on Microsoft Graph; the default one controls the tenant. */
export const twinGrant = (o: { app?: AppName; at?: number; value?: string } = {}): Twin => {
  const { sp, appId } = APPS[o.app ?? "a"];
  return twin({
    at: o.at ?? 120,
    operation: "Add app role assignment to service principal",
    target: { type: "ServicePrincipal", id: GRAPH_SP, name: "Microsoft Graph" },
    props: [
      { name: "AppRole.Value", newValue: o.value ?? "RoleManagement.ReadWrite.Directory" },
      { name: "ServicePrincipal.ObjectID", newValue: sp },
      { name: "ServicePrincipal.AppId", newValue: appId },
      { name: "ServicePrincipal.DisplayName", newValue: APP_NAME },
      { name: "TargetId.ServicePrincipalNames", newValue: JSON.stringify([GRAPH_APP]) },
    ],
  });
};

/** The application makes a user Global Administrator. */
export const twinAction = (o: { documentedActor?: boolean } = {}): Twin =>
  twin({
    at: 360,
    operation: "Add member to role",
    target: { type: "User", id: VICTIM, name: "victim@example.invalid" },
    props: [
      { name: "Role.DisplayName", newValue: "Global Administrator" },
      { name: "Role.TemplateId", newValue: GLOBAL_ADMIN },
    ],
    by: APPS.a,
    documentedActor: o.documentedActor,
  });

/** The application's sign-in with the new secret; only the Entra sign-in log holds it. */
export const twinSignIn = (): Row => ({
  id: "sp-signin-1",
  createdDateTime: `${seconds(300)}Z`,
  appId: APPS.a.appId,
  servicePrincipalId: APPS.a.sp,
  servicePrincipalName: APP_NAME,
  resourceDisplayName: "Microsoft Graph",
  resourceServicePrincipalId: GRAPH_SP,
  resourceId: GRAPH_APP,
  ipAddress: "198.51.100.7",
  clientCredentialType: "clientSecret",
  servicePrincipalCredentialKeyId: "k-new",
  resourceTenantId: TWIN_TENANT,
  status: { errorCode: 0 },
});
