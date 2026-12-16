import { describe, it, expect } from "vitest";
import { allEvents, importLog, logLedgerApp, type LogLedgerApp } from "../helpers/logLedgerApp.js";

// #3688: Defender XDR advanced hunting ships the same sign-ins under the old and the new table name
// (AADSignInEventsBeta / EntraIdSignInEvents), row for row under one ReportId. Imported one after the
// other through the generic import route, the second table's copies are duplicates in the case's
// record ledger: an overlapping window counts each sign-in once.

type Row = Record<string, unknown>;

const TENANT = "00000000-0000-0000-0000-00000000bbbb";

function signIn(i: number, table: string): Row {
  const ts = `2026-03-01T10:${String(i).padStart(2, "0")}:00.0000000Z`;
  return {
    Timestamp: ts,
    TimeGenerated: ts,
    Type: table,
    TenantId: TENANT,
    ReportId: `rep-${i}`,
    AccountUpn: "alice@example.test",
    AccountObjectId: "22222222-0000-0000-0000-000000000001",
    Application: "Example Portal",
    ErrorCode: 530035, // blocked: a Low row that stays in the forensic timeline
    IPAddress: "203.0.113.10",
    LogonType: '["nonInteractiveUser"]',
    ConditionalAccessStatus: 2,
    RiskLevelAggregated: 0,
    RiskState: 0,
    ...(table === "EntraIdSignInEvents" ? { GatewayJA4: "t13d000000_000000000000_000000000000" } : {}),
  };
}

const exportOf = (from: number, to: number, table: string): string =>
  Array.from({ length: to - from }, (_, k) => JSON.stringify(signIn(from + k, table))).join("\n");

const countOf = async (h: LogLedgerApp): Promise<number> =>
  (await allEvents(h))
    .filter((e) => e.description.startsWith("Entra sign-in:") && e.description.includes("530035"))
    .reduce((n, e) => n + (e.count ?? 1), 0);

describe("AH sign-in twin tables through the record ledger (#3688)", () => {
  it("the new table's copies of sign-ins already imported from the old table are skipped", async () => {
    const h = await logLedgerApp();
    const noteA = await importLog(h, exportOf(0, 20, "AADSignInEventsBeta"), "aad.jsonl");
    expect(noteA).toContain("Defender advanced hunting import");
    expect(noteA).not.toContain("duplicate");
    const noteB = await importLog(h, exportOf(10, 30, "EntraIdSignInEvents"), "entra.jsonl");
    expect(noteB).toContain("10 duplicate record(s) skipped");
    expect(await countOf(h)).toBe(30);
  }, 60_000);
});
