import { describe, it, expect, afterEach, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";

/**
 * GET /diagnostics/claude-code-status and /diagnostics/codex-status run the host's AI CLI and
 * report its sign-in (account email, plan). On the public demo (no login) that hands the
 * operator's account to any stranger, so demo mode refuses both, GET included (#3843).
 */
async function harness(demoMode: boolean) {
  const root = await mkdtemp(join(tmpdir(), "dfir-ai-cli-status-demo-"));
  const store = new CaseStore(root);
  const app = createApp(store, { stateStore: new StateStore(store), demoMode });
  return { app };
}

const STATUS_ROUTES = ["/diagnostics/claude-code-status", "/diagnostics/codex-status"];

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("AI CLI sign-in status routes in demo mode", () => {
  it.each(STATUS_ROUTES)("refuses GET %s with a message the status card can show", async (path) => {
    const { app } = await harness(true);
    const res = await request(app).get(path);
    expect(res.status).toBe(403);
    expect(res.body.demo).toBe(true);
    expect(res.body.ok).toBe(false);
    expect(res.body.error).toMatch(/demo mode/i);
    expect(typeof res.body.message).toBe("string");
    expect(res.body.message.length).toBeGreaterThan(0);
    expect(res.body).not.toHaveProperty("email");
    expect(res.body).not.toHaveProperty("subscriptionType");
    expect(res.body).not.toHaveProperty("authMethod");
  });

  // Express routes case-insensitively with an optional trailing slash, so each spelling reaches
  // the route. The gate must refuse them all, not only the canonical one.
  it.each([
    "/Diagnostics/Claude-Code-Status",
    "/diagnostics/claude-code-status/",
    "/diagnostics/claude%2Dcode-status",
    "/DIAGNOSTICS/CODEX-STATUS",
    "/diagnostics/codex-status/",
    "/diagnostics/codex%2Dstatus",
  ])("refuses the %s spelling too", async (path) => {
    const { app } = await harness(true);
    const res = await request(app).get(path);
    expect(res.status).toBe(403);
    expect(res.body.demo).toBe(true);
  });

  it.each(STATUS_ROUTES)("still serves %s when demo mode is off", async (path) => {
    // Point both CLIs at a binary that cannot exist, so the route answers without running the
    // real CLI on the test machine.
    const missing = join(tmpdir(), "dfir-no-such-ai-cli-binary");
    vi.stubEnv("DFIR_AI_CLAUDE_CODE_BIN", missing);
    vi.stubEnv("DFIR_AI_CODEX_BIN", missing);
    const { app } = await harness(false);
    const res = await request(app).get(path);
    expect(res.status).toBe(200);
    expect(res.body.ok).toBe(true);
    expect(res.body.state).toBe("not_installed");
  });
});
