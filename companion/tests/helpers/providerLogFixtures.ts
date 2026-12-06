// Synthetic provider-id records for the #3361 part B ledger tests: Okta, Google Workspace, Kubernetes
// audit, Azure Storage and CrowdStrike Falcon. Documentation addresses (RFC 5737), example.test
// accounts and made-up ids only — no real case data. Record `i` is `i` minutes into one hour, and every
// record of one builder folds into the same grouped event, so a count is the number of records.

type Row = Record<string, unknown>;

const HOUR = Date.parse("2026-03-01T11:00:00.000Z");
const at = (i: number): string => new Date(HOUR + i * 60_000).toISOString();
const hex = (i: number): string => i.toString(16).padStart(12, "0");

export const ndjson = (rows: readonly Row[]): string => rows.map((r) => JSON.stringify(r)).join("\n");
export const range = <T>(from: number, to: number, f: (i: number) => T): T[] =>
  Array.from({ length: to - from }, (_, k) => f(from + k));

/** A failed Okta `user.session.start` for alice@example.test from 198.51.100.7. */
export function oktaFailure(i: number, over: Row = {}): Row {
  return {
    uuid: `00000000-0000-4000-8000-${hex(i)}`,
    published: at(i),
    eventType: "user.session.start",
    severity: "WARN",
    actor: { id: "00u-test", type: "User", alternateId: "alice@example.test", displayName: "Alice" },
    client: { ipAddress: "198.51.100.7" },
    outcome: { result: "FAILURE", reason: "INVALID_CREDENTIALS" },
    ...over,
  };
}

/** A Google Workspace `login_failure` for bob@example.test from 198.51.100.7. */
export function gwsLoginFailure(i: number, over: Row = {}): Row {
  return {
    kind: "admin#reports#activity",
    id: { time: at(i), uniqueQualifier: `${1000 + i}`, applicationName: "login", customerId: "C0test" },
    actor: { email: "bob@example.test", profileId: "100" },
    ipAddress: "198.51.100.7",
    events: [{ type: "login", name: "login_failure", parameters: [] }],
    ...over,
  };
}

/** A Kubernetes `get secrets` by dev@example.test from 192.0.2.10. */
export function k8sGetSecret(i: number, over: Row = {}): Row {
  return {
    kind: "Event",
    // No apiVersion: the importer recognises an audit Event by its verb, objectRef and stage fields too.
    level: "Metadata",
    auditID: `00000000-0000-4000-9000-${hex(i)}`,
    stage: "ResponseComplete",
    requestReceivedTimestamp: at(i),
    stageTimestamp: at(i),
    user: { username: "dev@example.test", groups: ["system:authenticated"] },
    sourceIPs: ["192.0.2.10"],
    verb: "get",
    objectRef: { resource: "secrets", namespace: "prod", name: "db-creds" },
    responseStatus: { code: 200 },
    ...over,
  };
}

/** An Azure Storage `GetBlob` read from 198.51.100.7. */
export function storageGetBlob(i: number, over: Row = {}): Row {
  return {
    time: at(i),
    resourceId:
      "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/acctest/blobServices/default",
    category: "StorageRead",
    operationName: "GetBlob",
    statusCode: 200,
    correlationId: `00000000-0000-4000-a000-${hex(i)}`,
    callerIpAddress: "198.51.100.7:50000",
    uri: "https://acctest.blob.core.windows.net/data/report.csv",
    identity: {
      type: "OAuth",
      tokenHash: "test-fake-token-hash",
      requester: { upn: "carol@example.test" },
      authorization: [{ result: "Granted" }],
    },
    properties: { accountName: "acctest" },
    ...over,
  };
}

/** A CrowdStrike `NetworkConnectIP4` from WS-TEST to 198.51.100.7:443, with its own event `id`. */
export function csConnect(i: number, over: Row = {}): Row {
  const secs = HOUR / 1000 + i * 60;
  return {
    event_simpleName: "NetworkConnectIP4",
    id: `00000000-0000-4000-b000-${hex(i)}`,
    aid: "0123456789abcdef0123456789abcdef",
    ComputerName: "WS-TEST",
    timestamp: String(secs * 1000),
    ContextTimeStamp: `${secs}.000`,
    ContextProcessId: "4242",
    LocalAddressIP4: "192.0.2.10",
    LocalPort: "50000",
    RemoteAddressIP4: "198.51.100.7",
    RemotePort: "443",
    ...over,
  };
}
