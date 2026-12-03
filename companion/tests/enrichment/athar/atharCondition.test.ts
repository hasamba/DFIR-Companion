import { describe, expect, it } from "vitest";
import { parseCondition, evalCondition } from "../../../src/enrichment/athar/condition.js";
import type { Tri } from "../../../src/enrichment/athar/types.js";

const NAMES = ["selection_title", "selection_icon", "filter_a", "filter_b", "selection_cert"];

function run(cond: string, vals: Record<string, Tri>): Tri {
  const node = parseCondition(cond, NAMES);
  return evalCondition(node, (n) => vals[n] ?? false);
}

describe("Athar condition parser (#3168)", () => {
  it("parses and / or / not with not > and > or precedence", () => {
    expect(run("selection_title and selection_icon or selection_cert", { selection_cert: true })).toBe(true);
    expect(run("selection_title and not filter_a", { selection_title: true })).toBe(true);
    expect(run("selection_title and not filter_a", { selection_title: true, filter_a: true })).toBe(false);
    expect(run("not selection_title or selection_icon", { selection_title: true })).toBe(false);
  });

  it("honours parentheses", () => {
    expect(
      run("selection_title and (selection_icon or selection_cert)", {
        selection_title: true,
        selection_cert: true,
      }),
    ).toBe(true);
    expect(run("(selection_title and selection_icon) or selection_cert", { selection_title: true })).toBe(
      false,
    );
  });

  it("expands `1 of <prefix>*` as OR and `all of <prefix>*` as AND", () => {
    expect(run("1 of selection_*", { selection_icon: true })).toBe(true);
    expect(run("all of selection_*", { selection_icon: true })).toBe(false);
    expect(
      run("all of selection_*", { selection_title: true, selection_icon: true, selection_cert: true }),
    ).toBe(true);
    expect(run("selection_title and not 1 of filter_*", { selection_title: true, filter_b: true })).toBe(
      false,
    );
  });

  it("supports `1 of them` and `all of them`", () => {
    expect(run("1 of them", { filter_b: true })).toBe(true);
    expect(run("all of them", { filter_b: true })).toBe(false);
  });

  it("rejects an unknown selection, a pattern that names none, and a malformed expression", () => {
    expect(() => parseCondition("selection_missing", NAMES)).toThrow(/selection_missing/);
    expect(() => parseCondition("1 of nothing_*", NAMES)).toThrow(/nothing_\*/);
    expect(() => parseCondition("selection_title and", NAMES)).toThrow();
    expect(() => parseCondition("(selection_title", NAMES)).toThrow();
    expect(() => parseCondition("selection_title selection_icon", NAMES)).toThrow();
  });

  it("combines with Kleene three-valued logic: unknown is never a match", () => {
    expect(run("selection_title and not filter_a", { selection_title: true, filter_a: "unknown" })).toBe(
      "unknown",
    );
    expect(run("selection_title and filter_a", { selection_title: false, filter_a: "unknown" })).toBe(false);
    expect(run("selection_title or filter_a", { selection_title: true, filter_a: "unknown" })).toBe(true);
    expect(run("not filter_a", { filter_a: "unknown" })).toBe("unknown");
    expect(run("1 of filter_*", { filter_a: "unknown", filter_b: false })).toBe("unknown");
  });
});
