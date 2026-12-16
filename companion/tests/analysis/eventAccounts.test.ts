import { describe, it, expect } from "vitest";
import { eventAccounts } from "../../src/analysis/eventAccounts.js";
import { extractAccounts } from "../../src/analysis/assetGraph.js";

// #3664: the per-event account memo must answer exactly what extractAccounts answers, and never an
// older reading for an event whose description changed.
describe("eventAccounts (#3664)", () => {
  const text = "Logon by LAB\\jdoe from a.smith@lab.example; path D:\\Tools\\x.exe";

  it("equals extractAccounts over the description, and over an absent one", () => {
    expect([...eventAccounts({ description: text })]).toEqual(extractAccounts(text));
    expect([...eventAccounts({ description: undefined as unknown as string })]).toEqual([]);
  });

  it("hands back the same frozen array for repeat calls on one event", () => {
    const e = { description: text };
    const first = eventAccounts(e);
    expect(eventAccounts(e)).toBe(first);
    expect(Object.isFrozen(first)).toBe(true);
  });

  it("reads a replaced description again instead of answering from the memo", () => {
    const e = { description: text };
    const before = eventAccounts(e);
    e.description = "now by LAB\\admin2";
    const after = eventAccounts(e);
    expect(after).not.toBe(before);
    expect([...after]).toEqual(["LAB\\admin2"]);
  });

  it("keys on the event object: another event with the same text gets its own reading", () => {
    const a = eventAccounts({ description: text });
    const b = eventAccounts({ description: text });
    expect(b).not.toBe(a);
    expect(b).toEqual(a);
  });
});
