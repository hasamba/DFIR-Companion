// The `sources` names the Azure Application Gateway importer stamps (#3692): access (request and
// connection rows) and WAF. Kept at the bottom of the analysis layers so record identity
// (correlateRecordClusters.ts, #3774) can read a row's App Gateway category without importing the
// importer or the vendor-grade list, which both re-export these.

/** The source name of App Gateway access rows (requests and connection rows). */
export const AGW_ACCESS_SOURCE = "Azure Application Gateway";
/** The source name of App Gateway WAF rows. */
export const AGW_WAF_SOURCE = "Azure WAF";
