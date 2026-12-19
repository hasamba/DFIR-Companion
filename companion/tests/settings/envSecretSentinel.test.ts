import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { ENV_SECRET_SENTINEL, getEnvForSettings, updateEnv } from "../../src/settings/envManager.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, setServerLogger } from "../../src/server.js";
import { createConsoleLogger } from "../../src/logging/logger.js";

/**
 * THE MASKED PLACEHOLDER IS NEVER SAVED AS A SECRET (#3891).
 *
 * GET /settings/env replaces every set secret with a placeholder. A client that echoed that body
 * back to POST /settings/env overwrote each saved key and token with the placeholder, and the 200
 * hid it. The placeholder now means "unchanged" for a secret key, as it already does in the
 * server-set editor.
 */
const originalEnv = { ...process.env };
let dir: string;
let envFile: string;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "dfir-envsentinel-"));
  envFile = join(dir, ".env");
  process.env.DFIR_ENV_FILE = envFile;
});

afterEach(async () => {
  process.env = { ...originalEnv };
  await rm(dir, { recursive: true, force: true });
});

describe("updateEnv with the masked secret placeholder", () => {
  it("keeps the stored secret when GET's masked value is written back", async () => {
    await writeFile(envFile, "DFIR_NOTION_TOKEN=fakefixture123\n", "utf8");
    const shown = await getEnvForSettings();
    expect(shown.DFIR_NOTION_TOKEN).toBe(ENV_SECRET_SENTINEL);

    await updateEnv({ DFIR_NOTION_TOKEN: shown.DFIR_NOTION_TOKEN });

    const written = await readFile(envFile, "utf8");
    expect(written).toContain("DFIR_NOTION_TOKEN=fakefixture123");
    expect(written).not.toContain(ENV_SECRET_SENTINEL);
  });

  it("applies the other updates of a mixed save and skips only the placeholder", async () => {
    await writeFile(
      envFile,
      "DFIR_NOTION_TOKEN=fakefixture123\nDFIR_IRIS_API_KEY=oldfixture\nDFIR_LOCAL_TELEMETRY=on\n",
      "utf8",
    );
    await updateEnv({
      DFIR_NOTION_TOKEN: ENV_SECRET_SENTINEL,
      DFIR_IRIS_API_KEY: "newfixture456",
      DFIR_LOCAL_TELEMETRY: "off",
    });

    const written = await readFile(envFile, "utf8");
    expect(written).toContain("DFIR_NOTION_TOKEN=fakefixture123");
    expect(written).toContain("DFIR_IRIS_API_KEY=newfixture456");
    expect(written).toContain("DFIR_LOCAL_TELEMETRY=off");
  });

  it("still overwrites a secret with a real new value", async () => {
    await writeFile(envFile, "DFIR_NOTION_TOKEN=fakefixture123\n", "utf8");
    await updateEnv({ DFIR_NOTION_TOKEN: "replacedfixture" });
    expect(await readFile(envFile, "utf8")).toContain("DFIR_NOTION_TOKEN=replacedfixture");
  });

  it("does not append a secret key that is absent from the file", async () => {
    await writeFile(envFile, "DFIR_LOCAL_TELEMETRY=on\n", "utf8");
    await updateEnv({ DFIR_NOTION_TOKEN: ENV_SECRET_SENTINEL });
    expect(await readFile(envFile, "utf8")).not.toContain("DFIR_NOTION_TOKEN");
  });
});

describe("POST /settings/env echoing GET /settings/env", () => {
  it("answers 200 and leaves every saved secret untouched", async () => {
    const original = "DFIR_NOTION_TOKEN=fakefixture123\nDFIR_IRIS_API_KEY=oldfixture\n";
    await writeFile(envFile, original, "utf8");
    setServerLogger(createConsoleLogger("info"));
    const app = createApp(new CaseStore(await mkdtemp(join(dir, "cases-"))), {});

    const got = await request(app).get("/settings/env");
    expect(got.status).toBe(200);
    const res = await request(app).post("/settings/env").send({ updates: got.body.env });

    expect(res.status).toBe(200);
    expect(await readFile(envFile, "utf8")).toBe(original);
  });
});
