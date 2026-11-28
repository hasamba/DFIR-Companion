import { describe, it, expect } from "vitest";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import sharp from "sharp";
import { syntheticVerifyImage } from "../../src/analysis/ai/syntheticVerifyImage.js";

// #3114: `npm run verify:ai` sends a built-in synthetic image and never reads case screenshots.

describe("syntheticVerifyImage", () => {
  it("is a small PNG generated in memory", async () => {
    const img = await syntheticVerifyImage();
    expect(img.mimeType).toBe("image/png");
    const meta = await sharp(Buffer.from(img.base64, "base64")).metadata();
    expect(meta.format).toBe("png");
    expect(meta.width).toBeGreaterThan(0);
    expect(meta.width).toBeLessThanOrEqual(1024);
    expect(meta.height).toBeLessThanOrEqual(1024);
  });

  it("is the same image every time", async () => {
    const [a, b] = await Promise.all([syntheticVerifyImage(), syntheticVerifyImage()]);
    expect(a.base64).toBe(b.base64);
  });
});

describe("verify-ai script", () => {
  it("never reads a case's screenshots", async () => {
    const src = await readFile(fileURLToPath(new URL("../../scripts/verify-ai.ts", import.meta.url)), "utf8");
    expect(src).not.toMatch(/["'`]screenshots["'`]/);
    expect(src).not.toMatch(/readdir|readFile|CASES_ROOT|CaseStore/);
    expect(src).toMatch(/syntheticVerifyImage/);
  });
});

describe("reanalyze script", () => {
  it("builds its runtime and pipeline through the shared CLI wiring", async () => {
    const src = await readFile(fileURLToPath(new URL("../../scripts/reanalyze.ts", import.meta.url)), "utf8");
    expect(src).toMatch(/buildCliAiRuntime/);
    expect(src).toMatch(/buildCliPipeline/);
    expect(src).not.toMatch(/new AnalysisPipeline\(/);
    expect(src).not.toMatch(/buildProviderFrom/);
  });
});
