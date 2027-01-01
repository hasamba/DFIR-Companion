import { describe, expect, it } from "vitest";
import { buildFalsePositiveMarker } from "../../src/routes/falsePositiveInput.js";

// Found by tests/guardrails/routeInput.test.ts: `{ ref: {…} }` was saved as the text "[object Object]".
describe("a false-positive marker takes text only", () => {
  const good = { kind: "ioc", ref: "203.0.113.7", reason: "other", note: "test" };
  const build = (over: object) => buildFalsePositiveMarker({ ...good, ...over });

  it("accepts text", () => expect(build({})).toMatchObject({ ref: "203.0.113.7", note: "test" }));
  it.each(["ref", "note", "label", "markedBy"])("refuses an object as %s", (field) => {
    expect(build({ [field]: { a: 1 } })).toBeNull();
    expect(build({ [field]: ["a"] })).toBeNull();
  });
});
