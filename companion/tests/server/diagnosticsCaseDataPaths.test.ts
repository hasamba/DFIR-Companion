import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { McpServerStore } from "../../src/integrations/mcp/mcpServerStore.js";
import { createApp } from "../../src/server.js";
import { mcpDestination } from "../../src/routes/diagnosticsReport.js";
import { getServerLogger } from "../../src/logging/serverLogger.js";

// #3122: MCP investigations and a Presidio analyzer off this machine both send case data, so the
// Diagnostics "Case data" verdict names them — in the report, the copy text and the support bundle —
// by fixed labels only, never by server name or URL.
const SERVER_ID = "mcp-srv-distinctive-7731";
const PRESIDIO_URL = "http://10.0.0.5:5002";

async function setup(servers: { id: string; enabled: boolean }[]) {
  const root = await mkdtemp(join(tmpdir(), "dfir-diag-case-data-"));
  const mcpServerStore = new McpServerStore(join(root, "mcp-servers.json"));
  for (const s of servers) await mcpServerStore.add({ id: s.id, enabled: s.enabled });
  return { app: createApp(new CaseStore(join(root, "cases")), { mcpServerStore }), root };
}

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("Diagnostics case-data verdict — MCP investigations and Presidio (#3122)", () => {
  it("names both in the report, the copy text and the support bundle, without their addresses", async () => {
    vi.stubEnv("DFIR_PRESIDIO_URL", PRESIDIO_URL);
    const { app } = await setup([{ id: SERVER_ID, enabled: true }]);
    const res = await request(app).get("/diagnostics");
    expect(res.status).toBe(200);
    expect(res.body.report.ai.local).toBe(false);
    expect(res.body.report.ai.externalRoles).toEqual(
      expect.arrayContaining(["MCP investigations", "Presidio"]),
    );
    expect(res.body.text).toMatch(/case data: can leave this machine — .*MCP investigations.*Presidio/);
    const bundle = JSON.parse(res.body.supportPreview);
    expect(bundle.system.ai.externalRoles).toEqual(
      expect.arrayContaining(["MCP investigations", "Presidio"]),
    );
    for (const out of [JSON.stringify(res.body.report.ai), res.body.text, res.body.supportPreview]) {
      expect(out).not.toContain("10.0.0.5");
      expect(out).not.toContain(SERVER_ID);
    }
  });

  it("does not name MCP investigations when every MCP server is disallowed", async () => {
    vi.stubEnv("DFIR_PRESIDIO_URL", "");
    const { app } = await setup([{ id: SERVER_ID, enabled: false }]);
    const res = await request(app).get("/diagnostics");
    expect(res.body.report.ai.externalRoles).not.toContain("MCP investigations");
  });
});

describe("mcpDestination", () => {
  it("counts nothing without a store or with no MCP servers saved", async () => {
    expect(await mcpDestination(undefined)).toEqual([]);
    const root = await mkdtemp(join(tmpdir(), "dfir-diag-mcp-"));
    expect(await mcpDestination(new McpServerStore(join(root, "none.json")))).toEqual([]);
  });

  it("counts MCP investigations when the server list cannot be read, so it never reads as local", async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-diag-mcp-"));
    const file = join(root, "mcp-servers.json");
    await writeFile(file, `[{id: ${SERVER_ID}}]`);
    const warn = vi.spyOn(getServerLogger(), "warn").mockImplementation(() => undefined);
    const roles = (await mcpDestination(new McpServerStore(file))).map((d) => d.role);
    expect(roles).toEqual(["mcp"]);
    expect(warn).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(warn.mock.calls)).not.toContain(SERVER_ID);
    warn.mockRestore();
  });
});
