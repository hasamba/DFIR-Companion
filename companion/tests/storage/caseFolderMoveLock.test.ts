// A folder move refused once by a transient lock (Windows: a file in the case is held open) is tried
// again, so that archiving a case does not leave it in the list.
import { existsSync } from "node:fs";
import { rm } from "node:fs/promises";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { tempCasesRoot } from "../guardrails/routeInputHarness.js";

const refused = vi.hoisted(() => ({ left: 0 }));
vi.mock("node:fs/promises", async (original) => {
  const real = await original<typeof import("node:fs/promises")>();
  const rename: typeof real.rename = async (from, to) => {
    if (refused.left > 0 && String(to).includes("_archived")) {
      refused.left--;
      throw Object.assign(new Error("EPERM: operation not permitted, rename"), { code: "EPERM" });
    }
    return real.rename(from, to);
  };
  return { ...real, rename, default: { ...real, rename } };
});

let root = "";
afterEach(async () => {
  if (root) await rm(dirname(root), { recursive: true, force: true });
});

describe("archiving a case while a file in it is held open", () => {
  it("tries the move again and archives the case", async () => {
    root = await tempCasesRoot();
    const store = new CaseStore(root);
    await store.createCase({ caseId: "held", name: "Invented", investigator: "alice", aiProvider: null });
    await store.updateCaseMeta("held", { status: "closed" });
    refused.left = 2;
    await store.archiveCaseFolder("held", "archived", true);
    expect(refused.left).toBe(0);
    expect(existsSync(join(root, "_archived", "held", "case.json"))).toBe(true);
    expect(existsSync(join(root, "held"))).toBe(false);
  });
});
