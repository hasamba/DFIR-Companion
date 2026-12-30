// #4386 — Undo and Redo of the person sign-in record, through the real import and undo routes.
import { describe, it, expect } from "vitest";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { INVESTIGATION_DB_FILENAME } from "../../src/analysis/stateStore.js";
import { allEvents, importLog, logLedgerApp, undoStep } from "../helpers/logLedgerApp.js";

const records = JSON.stringify(
  [1, 2, 3].map((n) => ({
    id: `00000000-0000-4000-9000-${String(n).padStart(12, "0")}`,
    createdDateTime: `2026-06-1${n}T10:00:00Z`,
    userPrincipalName: "alice@acme.example",
    appDisplayName: "Office 365 Exchange Online",
    ipAddress: "192.0.2.10",
    resourceTenantId: "00000000-0000-4000-8000-00000000000a",
    status: { errorCode: 0 },
  })),
);

async function harness() {
  const h = await logLedgerApp();
  const people = async () => (await h.signIns.personSignInPage("c1")).signIns.length;
  const spray = async () => (await h.signIns.queryPage("c1", {})).observations.length;
  // A case imported before the record existed.
  const forgetPeople = () => {
    const db = new DatabaseSync(join(h.cases.stateDir("c1"), INVESTIGATION_DB_FILENAME));
    db.exec("DELETE FROM entities WHERE kind IN ('personSignIn', 'personSignInHold')");
    db.close();
  };
  return { ...h, people, spray, forgetPeople };
}

describe("Undo of the person sign-in record (#4386)", () => {
  it("Undo empties it and Redo fills it again", async () => {
    const h = await harness();
    await importLog(h, records, "signins-a.json");
    expect(await h.people()).toBe(3);
    await undoStep(h, "undo");
    expect(await h.people()).toBe(0);
    await undoStep(h, "redo");
    expect(await h.people()).toBe(3);
  }, 30_000);

  it("a re-import that fills an older case is its own step, and Undo takes back only that", async () => {
    const h = await harness();
    await importLog(h, records, "signins-a.json");
    h.forgetPeople();
    await importLog(h, records, "signins-b.json");
    expect(await h.people()).toBe(3);
    const events = await allEvents(h);
    const held = await h.spray();
    await undoStep(h, "undo");
    expect(await h.people()).toBe(0);
    expect(await allEvents(h)).toEqual(events);
    expect(await h.spray()).toBe(held);
  }, 30_000);
});
