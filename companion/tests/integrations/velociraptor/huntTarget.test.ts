import { describe, expect, it } from "vitest";
import {
  huntConditionProblem,
  huntTargetClauses,
  huntTargetFromBody,
} from "../../../src/integrations/velociraptor/huntTarget.js";
import { HuntSpecError } from "../../../src/integrations/velociraptor/huntSpec.js";

// #3387: Velociraptor's hunt() keeps one targeting condition. These are the conditions a 0.77 server
// stored for each combination (paused probe hunts), which is what the plan has to respect.
describe("huntTargetClauses", () => {
  it("names the OS when no labels are set", () => {
    expect(huntTargetClauses({ os: "linux" })).toEqual({
      clauses: ["os='linux'"],
      include: [],
      exclude: [],
    });
  });

  it("leaves the OS out when include labels are set, and says which OS", () => {
    expect(huntTargetClauses({ includeLabels: ["in-scope"], os: "windows" })).toEqual({
      clauses: ["include_labels=['in-scope']"],
      include: ["in-scope"],
      exclude: [],
      osLeftOut: "windows",
    });
  });

  it("leaves the OS out for exclude labels alone too, which os= also drops", () => {
    expect(huntTargetClauses({ excludeLabels: ["dc"], os: "linux" }).clauses).toEqual([
      "exclude_labels=['dc']",
    ]);
  });

  // #3791: a label the safe charset would change is refused, never rewritten or dropped. Dropping an
  // include label left no label, so the hunt fell back to the OS clause and reached the whole fleet.
  it("refuses a label with a character that could end the quoted label", () => {
    expect(() => huntTargetClauses({ includeLabels: ["a'; DROP"] })).toThrow(HuntSpecError);
  });

  it.each([["财务"], ["!!!"], ["Dept (HR)"]])(
    "refuses include label %s rather than widen or rewrite",
    (l) => {
      expect(() => huntTargetClauses({ includeLabels: [l], os: "windows" })).toThrow(HuntSpecError);
      expect(() => huntTargetClauses({ includeLabels: [l], os: "windows" })).toThrow(
        /include label .* cannot be used in a hunt.*The hunt was not started/,
      );
    },
  );

  it("refuses an exclude label the charset would change, naming it", () => {
    expect(() => huntTargetClauses({ excludeLabels: ["财务"], os: "linux" })).toThrow(/exclude label "财务"/);
  });

  it("keeps valid labels as they are and still ignores blank entries", () => {
    expect(
      huntTargetClauses({ includeLabels: ["Finance", " srv-01 ", "", "  "], excludeLabels: ["dept.hr"] }),
    ).toEqual({
      clauses: ["include_labels=['Finance', 'srv-01']", "exclude_labels=['dept.hr']"],
      include: ["Finance", "srv-01"],
      exclude: ["dept.hr"],
    });
  });
});

describe("huntTargetFromBody", () => {
  it("reads comma lists and arrays, and keeps the OS", () => {
    expect(huntTargetFromBody({ includeLabels: "a, b", excludeLabels: ["c"] }, "windows")).toEqual({
      includeLabels: ["a", "b"],
      excludeLabels: ["c"],
      os: "windows",
    });
    expect(huntTargetFromBody(undefined, undefined)).toEqual({ includeLabels: [], excludeLabels: [] });
  });

  it("refuses a label the hunt could not carry before anything launches", () => {
    expect(() => huntTargetFromBody({ includeLabels: ["财务"] }, "windows")).toThrow(HuntSpecError);
  });
});

describe("huntConditionProblem", () => {
  const plan = { include: ["in-scope"], exclude: ["dc"] };

  it("is quiet when the stored labels match, in any order", () => {
    const rows = [
      {
        condition: { labels: { label: ["in-scope"] }, excluded_labels: { label: ["dc"] }, os: { os: "ALL" } },
      },
    ];
    expect(huntConditionProblem(rows, plan)).toBeUndefined();
  });

  it("warns when the server dropped the labels (the os= case)", () => {
    const rows = [
      { condition: { labels: { label: [] }, excluded_labels: { label: [] }, os: { os: "LINUX" } } },
    ];
    expect(huntConditionProblem(rows, plan)).toMatch(
      /include labels: none \(asked in-scope\), exclude labels: none \(asked dc\)/,
    );
  });

  it("reads an omitted label field as no labels", () => {
    expect(
      huntConditionProblem([{ condition: { os: { os: "ALL" } } }], { include: [], exclude: [] }),
    ).toBeUndefined();
  });

  it("says nothing when the condition could not be read", () => {
    expect(huntConditionProblem([], plan)).toBeUndefined();
    expect(huntConditionProblem([{ Hunt: {} }], plan)).toBeUndefined();
    expect(huntConditionProblem([{ condition: { labels: "x" } }], plan)).toBeUndefined();
  });
});
