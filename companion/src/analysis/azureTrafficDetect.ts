// Detection of an Azure traffic analytics export (#3693): a sampled record of NTANetAnalytics,
// NTAIpDetails or NTATopologyDetails — by its `Type` column, or by the table's field signature when the
// export dropped it. Asked first among the cloud JSON signatures: these rows carry no field the other
// cloud predicates read, and the generic SIEM catch-all would otherwise claim them. Kept in its own
// file because importDetect.ts sits at the size cap.

import { trafficTable } from "./azureTrafficRows.js";

export function isAzureTrafficAnalytics(sample: Record<string, unknown> | null): boolean {
  return !!sample && trafficTable(sample) !== null;
}
