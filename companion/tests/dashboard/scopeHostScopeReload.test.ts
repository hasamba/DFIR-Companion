// #3419: a scope window change can make a cleared host need review, so the Host Scope panel reloads
// its ledger — both for this tab's own Apply/Clear and for a change pushed from another tab.
import { describe, expect, it } from "vitest";
import { drainAll } from "../helpers/caseSwitchPage.js";
import { B_WINDOW, scopePage } from "../helpers/scopePage.js";

function withSpy() {
  const t = scopePage();
  const calls: string[] = [];
  (t.sb as unknown as { loadHostScope: (c: string) => void }).loadHostScope = (c) => calls.push(c);
  return { t, calls };
}

describe("scope changes reload the host scope ledger (#3419)", () => {
  it("a scope_changed push from another tab reloads it", () => {
    const { t, calls } = withSpy();
    t.sb.receiveScopePush("CASE-A", B_WINDOW);
    expect(calls).toEqual(["CASE-A"]);
  });

  it("this tab's accepted Apply/Clear reloads it", () => {
    const { t, calls } = withSpy();
    expect(t.sb.noteScopeConfirmed("CASE-A")).toBe(true);
    expect(calls).toEqual(["CASE-A"]);
  });
});

describe("a re-read that finds a moved window (#3419)", () => {
  it("reloads the ledger when a reconnect's read finds a changed window", async () => {
    const { t, calls } = withSpy();
    t.sb.loadScope("CASE-A");
    t.p.requests[0].answer({ start: null, end: null });
    await drainAll();
    expect(calls).toEqual([]); // the first read of a case is the case open, which loads the ledger itself
    t.sb.loadScope("CASE-A");
    t.p.requests[1].answer(B_WINDOW);
    await drainAll();
    expect(calls).toEqual(["CASE-A"]);
  });
});
