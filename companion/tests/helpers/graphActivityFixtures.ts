// Synthetic Microsoft Graph request rows (#3689) in both table shapes. Every id, address and name
// here is made up: documentation address ranges, zero-padded GUIDs, no real tenant or app.

type Row = Record<string, unknown>;

export const TENANT = "00000000-0000-4000-8000-0000000000aa";
export const USER = "00000000-0000-4000-8000-000000000001";
export const SP = "00000000-0000-4000-8000-000000000002";
export const APP = "00000000-0000-4000-8000-0000000000a1";
export const APP2 = "00000000-0000-4000-8000-0000000000a2";
export const IP = "203.0.113.10";
export const IP2 = "198.51.100.20";

const guid = (n: number): string => `00000000-0000-4000-9000-${String(n).padStart(12, "0")}`;

export interface Req {
  n: number; // request number → RequestId
  method?: string;
  uri?: string;
  status?: number;
  time?: string;
  user?: string;
  sp?: string;
  app?: string;
  ip?: string;
  token?: string;
  signIn?: string;
  session?: string;
  ua?: string;
}

/** A MicrosoftGraphActivityLogs (Log Analytics) row. */
export function mgal(r: Req): Row {
  return {
    TenantId: "00000000-0000-4000-8000-0000000000ff", // the workspace, not the Entra tenant
    TimeGenerated: r.time ?? "2026-11-01T10:00:00.0000000Z",
    Location: "West Europe",
    RequestId: guid(r.n),
    OperationId: guid(r.n),
    ClientRequestId: guid(r.n + 50_000),
    ApiVersion: "v1.0",
    RequestMethod: r.method ?? "GET",
    ResponseStatusCode: r.status ?? 200,
    AadTenantId: TENANT,
    IPAddress: r.ip ?? IP,
    UserAgent: r.ua ?? "",
    RequestUri: r.uri ?? "https://graph.microsoft.com/v1.0/me",
    DurationMs: 1200,
    ResponseSizeBytes: 512,
    SignInActivityId: r.signIn ?? "SyntheticSignIn0001",
    Roles: "",
    SessionId: r.session ?? "",
    DeviceId: "",
    UniqueTokenId: r.token ?? "SyntheticToken0001",
    TokenIssuedAt: "2026-11-01T09:30:00Z",
    AppId: r.app ?? APP,
    UserId: r.user ?? (r.sp ? "" : USER),
    ServicePrincipalId: r.sp ?? "",
    Scopes: "User.Read Mail.Read",
    IdentityProvider: `https://sts.windows.net/${TENANT}/`,
    Wids: "",
    Type: "MicrosoftGraphActivityLogs",
  };
}

/** The same request as a GraphAPIAuditEvents (Defender XDR advanced hunting) row. */
export function xdr(r: Req, reportId = 1): Row {
  return {
    IdentityProvider: "AAD",
    ApiVersion: "v1.0",
    ApplicationId: r.app ?? APP,
    ClientRequestId: guid(r.n + 50_000),
    OperationId: guid(r.n),
    AccountObjectId: r.user ?? (r.sp ? "" : USER),
    Location: "West Europe",
    RequestDuration: "1200",
    RequestMethod: r.method ?? "GET",
    Timestamp: r.time ?? "2026-11-01T10:00:00.0000000Z",
    ResponseStatusCode: String(r.status ?? 200),
    Scopes: "User.Read Mail.Read",
    EntityType: "user",
    ReportId: guid(reportId + 90_000),
    RequestUri: r.uri ?? "https://graph.microsoft.com/v1.0/me",
    UniqueTokenIdentifier: r.token ?? "SyntheticToken0001",
    RequestId: guid(r.n),
    IpAddress: r.ip ?? IP,
    ServicePrincipalId: r.sp ?? "",
    TargetWorkload: "Microsoft.DirectoryServices",
    ResponseSize: 512,
    TenantId: "",
    Type: "GraphAPIAuditEvents",
    TimeGenerated: r.time ?? "2026-11-01T10:00:00.0000000Z",
  };
}

export const jsonl = (rows: Row[]): string => rows.map((r) => JSON.stringify(r)).join("\n") + "\n";

export const G = "https://graph.microsoft.com/v1.0";
