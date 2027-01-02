// Clock alignment needs the "different hosts" decisions. When that file cannot be read, the case
// still opens, with recorded times and a notice that says why.
import { describe, it, expect, vi, afterEach } from "vitest";
import { mkdir, mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ClockSkewStore } from "../../src/analysis/clockSkewStore.js";
import { HostDuplicateDismissalStore } from "../../src/analysis/hostDuplicateDismissals.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { getServerLogger } from "../../src/logging/serverLogger.js";

afterEach(() => vi.restoreAllMocks());

describe("GET /cases/:id/state when the host decisions cannot be read", () => {
  it("answers the timeline without alignment and says why", async () => {
    vi.spyOn(getServerLogger(), "warn").mockImplementation(() => {});
    const root = await mkdtemp(join(tmpdir(), "dfir-align-notice-"));
    const store = new CaseStore(root);
    await store.createCase({ caseId: "INC-1", name: "n", investigator: "i", aiProvider: null });
    const stateStore = new StateStore(store);
    await stateStore.save(emptyState("INC-1"));
    const clockSkewStore = new ClockSkewStore(store);
    await clockSkewStore.setAlign("INC-1", true);
    const app = createApp(store, {
      stateStore,
      clockSkewStore,
      hostDuplicateDismissalStore: new HostDuplicateDismissalStore(store),
    });
    const ok = await request(app).get("/cases/INC-1/state");
    expect(ok.body.clockAlignmentNotice).toBeUndefined();

    // Reading a folder fails (EISDIR), as a file that cannot be read does.
    await mkdir(join(store.stateDir("INC-1"), "host-duplicate-dismissals.json"));
    const res = await request(app).get("/cases/INC-1/state");
    expect(res.status).toBe(200);
    expect(res.body.clockAlignmentNotice).toMatch(/Clock alignment is off.*EISDIR/);
    expect(res.body.clockAlignmentNotice).not.toContain(root);
  });
});
