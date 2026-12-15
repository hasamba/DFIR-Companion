// #3654: picking a second case while the first is still loading must not close the second case's
// loading overlay. Starting the second load aborts the first; the first load's two blocking reads
// (the case state and the case list) then settle at once, and the step that waited for both used to
// close the overlay — the one the newer load had just opened. That step now closes it only for a
// load that was not aborted. A load given up with the overlay's own click is hidden by that path.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const CONNECT = readFileSync(
  new URL("../../../public/js/dashboard-case-connect.js", import.meta.url),
  "utf8",
).replace(/\r\n/g, "\n");
const fnBody = (name: string) => {
  const start = CONNECT.indexOf(`function ${name}(`);
  if (start < 0) throw new Error(`no function ${name}`);
  return CONNECT.slice(start, CONNECT.indexOf("\n  }\n", start));
};

describe("a superseded case load never closes the newer load's overlay (#3654)", () => {
  it("the overlay closes after both blocking reads only when this load was not aborted", () => {
    const body = fnBody("proceedConnect");
    const wait = body.indexOf("Promise.allSettled([stateLoadPromise, lifecycleLoadPromise])");
    expect(wait).toBeGreaterThan(-1);
    const after = body.slice(wait, body.indexOf(";", body.indexOf("hideCaseLoadingOverlay", wait)) + 1);
    expect(after).toMatch(/if \(!loadSignal\.aborted\) hideCaseLoadingOverlay\(\)/);
    // never handed over bare, which would run for an aborted load too
    expect(after).not.toMatch(/\.then\(\s*hideCaseLoadingOverlay\s*,?\s*\)/);
  });

  it("a superseded load never moves the newer load's progress bar", () => {
    // Its lifecycle read settles on the abort; stamping that on the newer tracker showed 100% and
    // "Case loaded" while the newer case's own reads were still out.
    const body = fnBody("proceedConnect");
    expect(body).toMatch(/const stage = \(id\) => loadSignal\.aborted \|\| clpStage\(id\);/);
    expect(body).not.toMatch(/clpStage\("/); // no stage stamped past the guard
    for (const s of ["query", "download", "parse", "render", "lifecycle"])
      expect(body).toContain(`stage("${s}")`);
  });

  it("a load the analyst gives up on still hides the overlay through its own path", () => {
    expect(fnBody("abandonCaseLoad")).toMatch(/hideCaseLoadingOverlay\(\)/);
  });
});
