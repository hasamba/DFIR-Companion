import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  MODEL_SHA256,
  judgeSearch,
  modelMatches,
  parseSmokeArgs,
  smokeEnv,
} from "../../scripts/releaseOcrSmoke.mjs";

describe("releaseOcrSmoke — argument parsing (#3257)", () => {
  it("takes the command to launch after --", () => {
    const opts = parseSmokeArgs(["--model", "m", "--", "app.AppImage", "--appimage-extract-and-run"]);
    expect(opts).toMatchObject({
      model: "m",
      command: "app.AppImage",
      commandArgs: ["--appimage-extract-and-run"],
    });
  });

  it("accepts --prefetch-model alone (no command)", () => {
    expect(parseSmokeArgs(["--prefetch-model", ".ocr-model"])).toMatchObject({
      prefetchModel: ".ocr-model",
      command: undefined,
    });
  });

  it("refuses a smoke run without a command or model", () => {
    expect(() => parseSmokeArgs(["--model", "m"])).toThrow(/command/);
    expect(() => parseSmokeArgs(["--", "node"])).toThrow(/--model/);
  });

  it("refuses an unknown flag instead of ignoring it", () => {
    expect(() => parseSmokeArgs(["--modle", "m", "--", "node"])).toThrow(/unknown/);
  });
});

describe("releaseOcrSmoke — model integrity", () => {
  it("accepts only the pinned model bytes", () => {
    const bytes = Buffer.from("not the model");
    expect(modelMatches(bytes)).toBe(false);
    expect(MODEL_SHA256).toMatch(/^[0-9a-f]{64}$/);
    expect(createHash("sha256").update(bytes).digest("hex")).not.toBe(MODEL_SHA256);
  });
});

describe("releaseOcrSmoke — search verdict", () => {
  const file = "0001-shot.png";
  it("keeps polling while nothing is indexed yet", () => {
    expect(judgeSearch({ indexed: 0, hits: [] }, file)).toBe("pending");
  });

  it("passes when a hit names the stored screenshot", () => {
    expect(judgeSearch({ indexed: 1, hits: [{ screenshotFile: file }] }, file)).toBe("found");
  });

  it("fails at once when the screenshot was indexed without the word", () => {
    expect(judgeSearch({ indexed: 1, hits: [] }, file)).toBe("wrong");
    expect(judgeSearch({ indexed: 1, hits: [{ screenshotFile: "other.png" }] }, file)).toBe("wrong");
  });

  it("fails when OCR search reports itself disabled", () => {
    expect(judgeSearch({ enabled: false, indexed: 0, hits: [] }, file)).toBe("disabled");
  });
});

describe("releaseOcrSmoke — child environment", () => {
  const env = smokeEnv(
    {
      PATH: "/bin",
      DFIR_OCR_CACHE: "/somewhere",
      DFIR_AI_PROVIDER: "anthropic",
      NODE_PATH: "/checkout/node_modules",
      NODE_OPTIONS: "--require x",
    },
    { port: 5123, workDir: "/w", tempDir: "/w/tmp" },
  );

  it("drops inherited DFIR_* settings and Node module overrides", () => {
    expect(env.DFIR_OCR_CACHE).toBeUndefined();
    expect(env.DFIR_AI_PROVIDER).toBeUndefined();
    expect(env.NODE_PATH).toBeUndefined();
    expect(env.NODE_OPTIONS).toBeUndefined();
    expect(env.PATH).toBe("/bin");
  });

  it("points the server at a throwaway case root, port and temp dir", () => {
    expect(env).toMatchObject({
      DFIR_HOST: "127.0.0.1",
      DFIR_PORT: "5123",
      DFIR_OCR_SEARCH: "on",
      TMPDIR: "/w/tmp",
      TEMP: "/w/tmp",
      TMP: "/w/tmp",
    });
    expect(env.DFIR_CASES_ROOT).toBe(join("/w", "cases"));
    expect(env.DFIR_ENV_FILE).toBe(join("/w", "absent.env"));
  });
});

describe("releaseOcrSmoke — fixture", () => {
  it("ships the synthetic PNG the smoke posts", () => {
    const png = fileURLToPath(new URL("../fixtures/ocr-smoke/ocr-smoke.png", import.meta.url));
    expect(existsSync(png)).toBe(true);
    expect(readFileSync(png).subarray(1, 4).toString("ascii")).toBe("PNG");
  });
});
