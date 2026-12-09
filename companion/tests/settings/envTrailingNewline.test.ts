import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { appendFile, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readEnvFile, updateEnv } from "../../src/settings/envManager.js";

/**
 * A SETTINGS SAVE LEAVES .env ENDING IN A LINE BREAK.
 *
 * The writer joined lines without a final newline. A line added to the file afterwards (a script,
 * `echo KEY=value >> .env`) then landed on the same line as the last saved setting, so both keys
 * broke: the saved value became `0DFIR_OTHER=…` and the appended key was never set.
 */
const originalEnv = { ...process.env };
let dir: string;
let envFile: string;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "dfir-envnewline-"));
  envFile = join(dir, ".env");
  process.env.DFIR_ENV_FILE = envFile;
});

afterEach(async () => {
  process.env = { ...originalEnv };
  await rm(dir, { recursive: true, force: true });
});

describe("updateEnv trailing newline", () => {
  it("ends the file with a newline after appending a new key", async () => {
    await writeFile(envFile, "DFIR_A=1\n", "utf8");
    await updateEnv({ DFIR_DISK_WARN_PCT: "0" });
    expect(await readFile(envFile, "utf8")).toBe("DFIR_A=1\nDFIR_DISK_WARN_PCT=0\n");
  });

  it("adds the newline when the existing file had none", async () => {
    await writeFile(envFile, "DFIR_A=1", "utf8");
    await updateEnv({ DFIR_A: "2" });
    expect(await readFile(envFile, "utf8")).toBe("DFIR_A=2\n");
  });

  it("does not pile up blank lines over repeated saves", async () => {
    await writeFile(envFile, "DFIR_A=1\n\n", "utf8");
    await updateEnv({ DFIR_B: "x" });
    await updateEnv({ DFIR_C: "y" });
    expect(await readFile(envFile, "utf8")).toBe("DFIR_A=1\nDFIR_B=x\nDFIR_C=y\n");
  });

  it("keeps a line appended after a save as its own key", async () => {
    await writeFile(envFile, "", "utf8");
    await updateEnv({ DFIR_DISK_WARN_PCT: "0" });
    await appendFile(envFile, "DFIR_ALLOWED_HOSTS=example.test\n", "utf8");
    const parsed = await readEnvFile();
    expect(parsed.DFIR_DISK_WARN_PCT).toBe("0");
    expect(parsed.DFIR_ALLOWED_HOSTS).toBe("example.test");
  });

  it("leaves an empty file empty when nothing is written", async () => {
    await writeFile(envFile, "", "utf8");
    await updateEnv({ DFIR_A: "" });
    expect(await readFile(envFile, "utf8")).toBe("");
  });
});
