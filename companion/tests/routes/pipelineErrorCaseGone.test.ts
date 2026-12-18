import type { Response } from "express";
import { describe, expect, it } from "vitest";
import { sendPipelineError } from "../../src/routes/presidioApproval.js";
import { CaseWriteRefusedError, type CaseWriteRefusal } from "../../src/storage/caseIncarnation.js";

// #3853: a write refused by the case-incarnation guard (the case was deleted, replaced, archived or
// restored while a request ran) used to reach the generic 500 and hand the analyst the internal
// "refused a late write to <absolute path>" text. It now answers 409 with plain text and no path.

function fakeRes(): Response & { statusCode: number; body: unknown } {
  const res = {
    statusCode: 200,
    body: undefined as unknown,
    status(code: number) {
      res.statusCode = code;
      return res;
    },
    json(payload: unknown) {
      res.body = payload;
      return res;
    },
  };
  return res as unknown as Response & { statusCode: number; body: unknown };
}

const PATH = "/x/cases/WD1/state/watson.json";
const REASONS: CaseWriteRefusal[] = ["deleted", "replaced", "moved"];

describe("sendPipelineError on a refused late write (#3853)", () => {
  it.each(REASONS)("answers 409 with plain text and no path when the case was %s", (reason) => {
    const res = fakeRes();
    sendPipelineError(res, new CaseWriteRefusedError(PATH, reason));
    expect(res.statusCode).toBe(409);
    const body = res.body as { error: string; code: string };
    expect(body.code).toBe("DFIR_CASE_WRITE_REFUSED");
    expect(body.error).toMatch(/Nothing was saved\./);
    expect(body.error).not.toContain("/x/cases");
    expect(body.error).not.toMatch(/refused a late write/);
    expect(JSON.stringify(res.body)).not.toContain(PATH);
  });

  it("gives each reason its own message", () => {
    const texts = REASONS.map((reason) => {
      const res = fakeRes();
      sendPipelineError(res, new CaseWriteRefusedError(PATH, reason));
      return (res.body as { error: string }).error;
    });
    expect(new Set(texts).size).toBe(REASONS.length);
  });
});
