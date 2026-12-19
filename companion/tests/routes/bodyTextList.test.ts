import { describe, expect, it } from "vitest";
import { bodyText, bodyTextList, typeName } from "../../src/routes/bodyTextList.js";

// #3907: a request-body text list refuses a non-text entry instead of String()-coercing it into
// "1", "null" or "[object Object]" (the #3892 pattern, shared).
describe("bodyTextList", () => {
  it("refuses a non-text entry, naming the field, its 1-based position and its type", () => {
    expect(bodyTextList([1, null, { a: 1 }], "mitreTechniques")).toEqual({
      problem: "mitreTechniques entry 1 must be text, got a number",
    });
    expect(bodyTextList(["T1059", null], "clientIds")).toEqual({
      problem: "clientIds entry 2 must be text, got null",
    });
    expect(bodyTextList(["a", { a: 1 }], "labels")).toEqual({
      problem: "labels entry 2 must be text, got an object",
    });
    expect(bodyTextList([["x"]], "labels")).toEqual({ problem: "labels entry 1 must be text, got a list" });
  });

  it("trims entries and drops empty ones", () => {
    expect(bodyTextList([" T1059 ", "", "  ", "T1003"], "f")).toEqual({ list: ["T1059", "T1003"] });
  });

  it("treats a missing value as an empty list", () => {
    expect(bodyTextList(undefined, "f")).toEqual({ list: [] });
    expect(bodyTextList(null, "f")).toEqual({ list: [] });
  });

  it("splits one comma-separated string only when the comma form is allowed", () => {
    expect(bodyTextList("T1059, T1003,,", "f", { comma: true })).toEqual({ list: ["T1059", "T1003"] });
    expect(bodyTextList("T1059, T1003", "f")).toEqual({ problem: "f must be a list of text" });
  });

  it("refuses a value that is not a list", () => {
    expect(bodyTextList(42, "f")).toEqual({ problem: "f must be a list of text" });
    expect(bodyTextList({ a: 1 }, "f", { comma: true })).toEqual({
      problem: "f must be a list of text or one comma-separated string",
    });
  });
});

describe("bodyText", () => {
  it("returns trimmed text, an empty string for a missing value, and a problem otherwise", () => {
    expect(bodyText(" qa1 ", "id")).toEqual({ text: "qa1" });
    expect(bodyText(undefined, "id")).toEqual({ text: "" });
    expect(bodyText(123, "id")).toEqual({ problem: "id must be text, got a number" });
    expect(bodyText(["qa1"], "id")).toEqual({ problem: "id must be text, got a list" });
  });

  it("names types with the right article", () => {
    expect(typeName(undefined)).toBe("an undefined");
    expect(typeName(true)).toBe("a boolean");
  });
});
