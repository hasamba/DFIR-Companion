import { describe, expect, it } from "vitest";
import {
  huntConditionProblem,
  huntTargetClauses,
} from "../../../src/integrations/velociraptor/huntTarget.js";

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

  it("strips characters that could end the quoted label", () => {
    expect(huntTargetClauses({ includeLabels: ["a'; DROP"] }).clauses).toEqual(["include_labels=['a DROP']"]);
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
