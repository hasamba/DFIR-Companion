import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { chmod, mkdtemp, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { updateEnv, updateEnvFrom } from "../../src/settings/envManager.js";

/**
 * #3856: a Settings save rewrote companion/.env at the umask default (0644 at umask 022), and
 * because atomicWrite replaces the file, an operator's own `chmod 600 .env` was undone on the
 * next save. .env holds the provider API keys, so every save must leave it owner-only.
 */
describe.skipIf(process.platform === "win32")("Settings save keeps .env owner-only (#3856)", () => {
  const originalEnv = { ...process.env };
  let envFile: string;

  beforeEach(async () => {
    const dir = await mkdtemp(join(tmpdir(), "dfir-envmode-"));
    envFile = join(dir, ".env");
    await writeFile(envFile, "DFIR_EXISTING=keep-me\n", "utf8");
    await chmod(envFile, 0o644);
    process.env.DFIR_ENV_FILE = envFile;
  });

  afterEach(() => {
    process.env = { ...originalEnv };
  });

  it("updateEnv writes .env as 0600", async () => {
    await updateEnv({ DFIR_VT_API_KEY: "synthetic-key" });
    expect((await stat(envFile)).mode & 0o777).toBe(0o600);
  });

  it("updateEnvFrom writes .env as 0600", async () => {
    await updateEnvFrom(() => ({ updates: { DFIR_MOVED: "synthetic" }, result: null }));
    expect((await stat(envFile)).mode & 0o777).toBe(0o600);
  });
});
