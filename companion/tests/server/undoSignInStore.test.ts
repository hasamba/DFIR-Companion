// #4063 — Undo of an upload forgets the sign-ins that upload added to the sign-in store, and Redo
// brings them back. A sign-in another upload also holds stays. Through the real import and undo routes.
import { describe, it, expect, vi } from "vitest";
import { allEvents, importLog, logLedgerApp, undoStep, type LogLedgerApp } from "../helpers/logLedgerApp.js";

const TENANT = "00000000-0000-4000-8000-00000000000a";
const ACCOUNT = "user-a@example.com";
const BAD = "203.0.113.7";
const OTHER = "198.51.100.20";
const UNRELATED = "198.51.100.77";
const BASE = Date.parse("2026-06-10T10:00:00Z");
const NOTE = "[later evidence: no longer supported — ";

let seq = 0;
function signIn(at: number, errorCode: number, ip = BAD, account = ACCOUNT) {
  return {
    id: `00000000-0000-4000-9000-${String(++seq).padStart(12, "0")}`,
    createdDateTime: new Date(BASE + at * 60_000).toISOString(),
    userPrincipalName: account,
    appDisplayName: "Microsoft Azure CLI",
    ipAddress: ip,
    userAgent: "Mozilla/5.0",
    isInteractive: true,
    resourceTenantId: TENANT,
    status: { errorCode },
  };
}
const takeover = () => [signIn(0, 50126), signIn(1, 50126), signIn(2, 50126), signIn(20, 0, OTHER)];

let files = 0;
const upload = (h: LogLedgerApp, records: unknown[]) =>
  importLog(h, JSON.stringify(records), `signins-${++files}.json`);

type App = LogLedgerApp & Pick<Awaited<ReturnType<typeof logLedgerApp>>, "signIns">;
const stored = async (h: App): Promise<string[]> =>
  (await h.signIns.queryPage("c1", {})).observations.map((o) => `${o.sourceIp} ${o.timestamp}`);

const takeoverRow = async (h: LogLedgerApp) => {
  const rows = (await allEvents(h)).filter((e) => e.description.startsWith("Sign-in after failures"));
  return rows[0];
};

describe("Undo and the sign-in store (#4063)", () => {
  it("an undone upload's sign-ins do not bring its note back on the next import", async () => {
    const h = await logLedgerApp();
    await upload(h, takeover());
    await upload(h, [signIn(-60, 0, OTHER)]);
    expect((await takeoverRow(h)).description).toContain(NOTE);
    await undoStep(h, "undo");
    expect((await takeoverRow(h)).description).not.toContain(NOTE);
    await upload(h, [signIn(40, 0, UNRELATED, "user-b@example.com")]);
    expect((await takeoverRow(h)).description).not.toContain(NOTE);
  }, 60_000);

  it("Redo brings the sign-ins back", async () => {
    const h = await logLedgerApp();
    await upload(h, takeover());
    const first = await stored(h);
    await upload(h, [signIn(-60, 0, OTHER)]);
    const both = await stored(h);
    expect(both).toHaveLength(first.length + 1);
    await undoStep(h, "undo");
    expect(await stored(h)).toEqual(first);
    await undoStep(h, "redo");
    expect(await stored(h)).toEqual(both);
  }, 60_000);

  it("keeps a sign-in a second upload also holds, until that one is undone too", async () => {
    const h = await logLedgerApp();
    const shared = signIn(10, 0, OTHER);
    await upload(h, [signIn(0, 50126), shared]);
    await upload(h, [shared, signIn(30, 0, UNRELATED)]); // the ledger skips the copy as a duplicate
    await undoStep(h, "undo");
    expect(await stored(h)).toHaveLength(2);
    await undoStep(h, "redo");
    await undoStep(h, "undo");
    await undoStep(h, "undo");
    expect(await stored(h)).toEqual([]);
  }, 60_000);

  it("a second upload's copy survives Undo of the first", async () => {
    const h = await logLedgerApp();
    const shared = signIn(10, 0, OTHER);
    await upload(h, [signIn(0, 50126), shared]);
    await upload(h, [shared, signIn(30, 0, UNRELATED)]);
    // Only the newest step can be undone, so switch the first upload's holds off directly.
    const note = (await h.stateStore.load("c1")).timeline.find((t) =>
      (t.sourceScreenshots ?? []).some((f) => f.endsWith(`signins-${files - 1}.json`)),
    );
    const first = await h.records.claimBatches("c1", note?.sourceScreenshots?.[0] ?? "");
    expect(first.length).toBeGreaterThan(0);
    await h.records.setBatchesActive("c1", first, false);
    expect(await stored(h)).toHaveLength(2);
  }, 60_000);

  it("a pure re-upload holds nothing: one Undo takes the sign-ins back", async () => {
    const h = await logLedgerApp();
    const records = takeover();
    await upload(h, records);
    await upload(h, records);
    await undoStep(h, "undo");
    expect(await stored(h)).toEqual([]);
  }, 60_000);

  it("the same file imported again after Undo counts its sign-ins again", async () => {
    const h = await logLedgerApp();
    const records = takeover();
    await upload(h, records);
    const first = await stored(h);
    await undoStep(h, "undo");
    expect(await stored(h)).toEqual([]);
    await upload(h, records);
    expect(await stored(h)).toEqual(first);
    expect(await takeoverRow(h)).toBeDefined();
    await upload(h, [signIn(-60, 0, OTHER)]);
    expect((await takeoverRow(h)).description).toContain(NOTE);
  }, 60_000);

  // #4070: the second later upload is the one whose arrival pushes the older sign-ins out.
  it("after Undo, a success still follows the failures a later upload had pushed out", async () => {
    const h = await logLedgerApp();
    const clock = Date.now.bind(Date);
    const month = 30 * 24 * 60;
    await upload(h, [signIn(0, 50126), signIn(1, 50126), signIn(2, 50126)]);
    const first = await stored(h);
    await upload(h, [signIn(month, 0, UNRELATED, "user-b@example.com")]);
    // Past the hourly throttle of the store the import itself uses.
    const later = vi.spyOn(Date, "now").mockImplementation(() => clock() + 2 * 3_600_000);
    await upload(h, [signIn(month + 1, 0, UNRELATED, "user-b@example.com")]);
    later.mockRestore();
    expect(await stored(h)).toHaveLength(2);
    await undoStep(h, "undo");
    await undoStep(h, "undo");
    expect(await stored(h)).toEqual(first);
    await upload(h, [signIn(20, 0, OTHER)]);
    expect(await takeoverRow(h)).toBeDefined();
  }, 60_000);
});
