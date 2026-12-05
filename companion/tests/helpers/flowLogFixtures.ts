// Synthetic cloud flow-log records for the #3361 ledger tests. Documentation addresses only
// (RFC 5737 / RFC 1918) and made-up account, interface and resource ids.

const HOUR_START = 1772362800; // 2026-03-01T11:00:00Z

/** One default-format (v2) AWS VPC flow line, `minute` minutes into the hour, `bytes` sent out. */
export function awsFlowLine(minute: number, bytes: number): string {
  const start = HOUR_START + minute * 60;
  return `2 123456789012 eni-0a1b2c3d 10.0.1.5 203.0.113.10 49152 443 6 10 ${bytes} ${start} ${start + 60} ACCEPT OK`;
}

/** One Azure flowLogVersion 4 tuple with no counters (B or D state), `minute` minutes into the hour. */
export function azureTuple(minute: number, state: "B" | "D", src: string, dst: string): string {
  const ms = (HOUR_START + minute * 60) * 1000;
  const [sport, dport, dir] = state === "D" ? [55188, 22, "I"] : [23956, 443, "O"];
  return `${ms},${src},${dst},${sport},${dport},6,${dir},${state},NX,0,0,0,0`;
}

/** One measured (C state) outbound Azure tuple, `minute` minutes into the hour, `bytes` sent. */
export function azureMeasuredTuple(minute: number, bytes: number): string {
  const ms = (HOUR_START + minute * 60) * 1000;
  return `${ms},10.0.0.6,198.51.100.7,23956,443,6,O,C,NX,10,${bytes},5,0`;
}

/** An Azure VNet flow-log blob with one record and one flow group holding `tuples`. */
export function azureFlowBlob(tuples: string[]): string {
  return JSON.stringify({
    records: [
      {
        time: "2026-03-01T11:00:00.0000000Z",
        flowLogVersion: 4,
        macAddress: "112233445566",
        category: "FlowLogFlowEvent",
        targetResourceID:
          "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-test",
        operationName: "FlowLogFlowEvent",
        flowRecords: {
          flows: [
            {
              aclID: "acl-test",
              flowGroups: [{ rule: "DefaultRule_AllowInternetOutBound", flowTuples: tuples }],
            },
          ],
        },
      },
    ],
  });
}
