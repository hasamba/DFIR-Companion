import { describe, it, expect, vi } from "vitest";
import { join } from "node:path";
import { logExportSkip } from "../../src/routes/exportSkipLog.js";
import type { RouteContext } from "../../src/routes/context.js";

const CASE_DIR = join("/srv", "cases", "c1");

function fakeCtx() {
  const info = vi.fn();
  const warn = vi.fn();
  const ctx = {
    store: { caseDir: () => CASE_DIR },
    serverLogger: { info, warn },
  } as unknown as Pick<RouteContext, "store" | "serverLogger">;
  return { ctx, info, warn };
}

describe("logExportSkip (#3180)", () => {
  it("warns about an unreadable artifact, naming it case-relative with the error code", () => {
    const { ctx, info, warn } = fakeCtx();
    logExportSkip(
      ctx,
      "c1",
    )({
      artifactPath: join(CASE_DIR, "imports", "WS-A.csv"),
      reason: "unreadable",
      detail: "EACCES",
    });
    expect(info).not.toHaveBeenCalled();
    expect(warn).toHaveBeenCalledWith(
      `[export] case=c1: ${join("imports", "WS-A.csv")} not recorded as exported — unreadable: EACCES`,
      { caseId: "c1" },
    );
  });

  it("warns about a refused artifact outside the case with its absolute path", () => {
    const { ctx, warn } = fakeCtx();
    const outside = join("/evidence", "WS-A.E01");
    logExportSkip(ctx, "c1")({ artifactPath: outside, reason: "refused", detail: "not a regular file" });
    expect(warn.mock.calls[0][0]).toContain(
      `${outside} not recorded as exported — refused: not a regular file`,
    );
  });

  it("logs a missing artifact at info — the documented skip", () => {
    const { ctx, info, warn } = fakeCtx();
    logExportSkip(ctx, "c1")({ artifactPath: join(CASE_DIR, "gone.csv"), reason: "missing" });
    expect(warn).not.toHaveBeenCalled();
    expect(info.mock.calls[0][0]).toMatch(/gone\.csv not recorded as exported — missing$/);
  });
});
