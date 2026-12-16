// Synthetic Log Analytics StorageBlobLogs rows (#3709). Invented account, container, blob names and
// RFC 5737 addresses only; the SAS signature is a made-up marker the tests assert never survives.

export const SAS_SIG = "SYNTHSIGVALUE0000";
export const ATTACKER_IP = "203.0.113.20";
export const ACCOUNT = "stsynbackups";
export const CONTAINER = "backups-syn";

type Row = Record<string, unknown>;

/** One StorageBlobLogs row; `over` replaces any field. */
export function blobLogRow(over: Row = {}): Row {
  return {
    TimeGenerated: "2026-11-02T10:00:00.000Z",
    AccountName: ACCOUNT,
    Location: "westeurope",
    Protocol: "HTTPS",
    OperationName: "GetBlob",
    AuthenticationType: "SAS",
    StatusCode: "200",
    StatusText: "Success",
    DurationMs: 12,
    ServerLatencyMs: 4,
    Uri: `https://${ACCOUNT}.blob.core.windows.net:443/${CONTAINER}/payroll_2026-11.csv?sv=2022-11-02&se=2026-11-03&sp=r&sig=${SAS_SIG}`,
    CallerIpAddress: `${ATTACKER_IP}:51234`,
    CorrelationId: "00000000-0000-4000-a000-000000000001",
    ResponseBodySize: 1048576,
    RequestBodySize: 0,
    UserAgentHeader: "AzCopy/10.26.0 azsdk-go-azblob/v1.4.0",
    TenantId: "00000000-0000-4000-b000-000000000000",
    Category: "StorageRead",
    Type: "StorageBlobLogs",
    ...over,
  };
}

/** The issue's incident: six SAS GetBlob reads of backup files from one caller in two seconds. */
export function sasBurstRows(): Row[] {
  const files = ["payroll_2026-11.csv", "hr_db.bak", "finance_q3.bak", "crm.bak", "erp.bak", "mail.bak"];
  return files.map((name, i) =>
    blobLogRow({
      TimeGenerated: `2026-11-02T10:00:0${Math.floor(i / 3)}.${String(100 + i * 50)}Z`,
      Uri: `https://${ACCOUNT}.blob.core.windows.net:443/${CONTAINER}/${name}?sv=2022-11-02&sig=${SAS_SIG}`,
      CorrelationId: `00000000-0000-4000-a000-00000000010${i}`,
      ResponseBodySize: 2_000_000 + i,
    }),
  );
}

export const jsonl = (rows: Row[]): string => rows.map((r) => JSON.stringify(r)).join("\n");
