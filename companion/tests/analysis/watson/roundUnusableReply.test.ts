import { describe, expect, it } from "vitest";
import { harness, lastWatsonTurn, reply } from "./superPromoteFixtures.js";

// #3788: a model reply that parses but carries nothing the analyst can see or act on is unreadable,
// so the analyst gets the "send again" error turn rather than a blank, charged Watson bubble.

const UNREADABLE = "The companion cannot read Watson's reply. Send your message again.";
const last = (turns: { role: string }[]) => turns.at(-1)!;

describe("Watson treats a reply with no usable content as unreadable (#3788)", () => {
  for (const [name, raw] of [
    ["an empty object", "{}"],
    ["a wrong-shaped object", JSON.stringify({ findings: [], summary: "x" })],
    ["a blank message", JSON.stringify({ message: "   " })],
    ["only a memory", JSON.stringify({ message: "", memory: "notes" })],
  ] as const) {
    it(`shows the unreadable error turn for ${name}, still charged`, async () => {
      const h = await harness([raw], { noRawSearch: true });
      const chat = await h.run("hello?");
      expect(last(chat.turns)).toMatchObject({ role: "system", text: UNREADABLE, error: true });
      expect(chat.turns.some((t) => t.role === "watson")).toBe(false);
      expect(chat.costUSD).toBeGreaterThan(0);
    });
  }

  it("keeps a reply whose only content is a request card", async () => {
    const card = { kind: "import", what: "the Security log", why: "logons" };
    const h = await harness([reply({ message: "", request: card })], { noRawSearch: true });
    const chat = await h.run("hello?");
    const turn = lastWatsonTurn(chat);
    expect(last(chat.turns).role).toBe("watson");
    expect(turn.request).toMatchObject({ kind: "import", what: "the Security log" });
  });
});
