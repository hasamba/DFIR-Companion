import { describe, expect, it } from "vitest";
import { Scripted, final, lastTurn, reply, toolHarness } from "./roundToolsFixtures.js";

// #3776: a case closed after a round's last check, while the model answered, keeps no Watson reply,
// memory or proposal. The commit point reads the case's frozen state right before it saves, and the
// round is saved as stopped with the "case was closed" note.

const q = { question: "Did rclone run on WS-FAKE01?", why: "it copies files" };

describe("Watson's commit point on a case closed mid-round (#3776)", () => {
  it("a reply that comes back after Close is dropped; only the frozen note is saved", async () => {
    let state: "frozen" | null = null;
    const p = new Scripted([final(reply({ newQuestions: [q] }))], {
      onSend: () => void (state = "frozen"), // the close lands while the model answers
    });
    const h = await toolHarness(p, { ctx: { canContinue: async () => state } });
    const chat = await h.run();
    expect(p.sent).toHaveLength(1);
    expect(lastTurn(chat)).toMatchObject({ role: "system", error: true });
    expect(lastTurn(chat).text).toMatch(/closed or archived/);
    expect(chat.turns.some((t) => t.role === "watson")).toBe(false);
    expect(chat.proposals).toEqual([]);
  });

  it("an open case still saves the reply", async () => {
    const p = new Scripted([final(reply({ newQuestions: [q] }))]);
    const h = await toolHarness(p, { ctx: { canContinue: async () => null } });
    const chat = await h.run();
    expect(chat.turns.some((t) => t.role === "watson")).toBe(true);
    expect(chat.proposals.length).toBeGreaterThan(0);
  });
});
