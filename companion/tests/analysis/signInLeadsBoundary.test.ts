// #4386 — the person sign-in record and its leads stay out of the AI and the reports: only the files
// that store it, the panel's route and the long-unused-account check may read it. That check builds
// one Medium row for an account that registers MFA after 30 days without a sign-in (dormantMfa.ts).
import { describe, it, expect } from "vitest";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const SRC = fileURLToPath(new URL("../../src", import.meta.url));
const READERS = /personSignInPage|personSignInCount|SignInLeadBuilder/;
const ALLOWED = [
  "analysis/authObservationStore.ts",
  "analysis/caseSqliteWorkerPersonSignIns.ts",
  "analysis/caseSqliteWorkerPool.ts",
  "analysis/ingest/dormantMfaRows.ts",
  "analysis/signInLeads.ts",
  "routes/signInLeads.ts",
];

describe("who reads the unusual sign-ins (#4386)", () => {
  it("only the store, the worker and the panel route", () => {
    const readers = readdirSync(SRC, { recursive: true, encoding: "utf8" })
      .map((f) => f.replaceAll("\\", "/"))
      .filter((f) => f.endsWith(".ts") && READERS.test(readFileSync(join(SRC, f), "utf8")));
    expect(readers.filter((f) => !ALLOWED.includes(f))).toEqual([]);
    expect(readers).toContain("routes/signInLeads.ts");
  });
});
