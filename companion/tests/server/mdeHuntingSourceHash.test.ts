import { describe, it, expect } from "vitest";
import { sourceArtifactHash } from "../../src/analysis/canonicalEvent.js";
import { allEvents, importLog, logLedgerApp } from "../helpers/logLedgerApp.js";

// #4214: a Defender XDR advanced-hunting upload, through the generic import route. The stored sign-in
// rows name the uploaded file by its hash; a row that rests on several uploads names none.

const HOUR = 3_600_000;
// Recent, so the sign-ins stay inside the store's retention window (it is measured from now).
const T0 = Date.now() - 6 * HOUR;

const signIn = (i: number) => ({
  Timestamp: new Date(T0 + i * 60_000).toISOString(),
  Type: "AADSignInEventsBeta",
  ReportId: `rep-${i}`,
  RequestId: `req-${i}`,
  ResourceTenantId: "00000000-0000-4000-8000-0000000000aa",
  AccountUpn: `user${i}@example.test`,
  Application: "Example Portal",
  ErrorCode: 50126,
  IPAddress: "203.0.113.20",
  LogonType: '["interactiveUser"]',
});

/** A file as it is saved: one record a line, and a line break at the end. */
const upload = (from: number, to: number): string =>
  Array.from({ length: to - from }, (_, k) => `${JSON.stringify(signIn(from + k))}\n`).join("");

describe("Defender advanced hunting: the uploaded file's hash on stored rows (#4214)", () => {
  it("is on each sign-in, and not on a spray that two uploads make together", async () => {
    const h = await logLedgerApp();
    const [first, second] = [upload(0, 3), upload(3, 6)];
    await importLog(h, first, "day1.jsonl");
    await importLog(h, second, "day2.jsonl");

    const events = await allEvents(h);
    const hashOf = (account: string) =>
      events.find((e) => e.description.startsWith("Entra sign-in:") && e.description.includes(account))
        ?.canonical?.evidence.sourceArtifactHash;
    expect(hashOf("user0@example.test")).toBe(sourceArtifactHash(first));
    expect(hashOf("user5@example.test")).toBe(sourceArtifactHash(second));

    const spray = events.filter((e) => e.description.startsWith("Password-spray pattern"));
    expect(spray.length).toBeGreaterThan(0); // the burst reading and the low-and-slow one
    for (const row of spray) {
      expect(row.description).toContain("across 2 uploads");
      expect(row.canonical).toBeDefined();
      expect(row.canonical?.evidence.sourceArtifactHash).toBeUndefined();
    }
  }, 60_000);
});
