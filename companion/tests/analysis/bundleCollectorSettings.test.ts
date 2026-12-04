import { describe, expect, it } from "vitest";
import {
  CollectorSettingsError,
  resolveCollectorSettings,
  sanitizeCollectorSettings,
} from "../../src/analysis/bundleCollectorSettings.js";

describe("bundle collector settings (#3336)", () => {
  it("defaults: auto password, JSON lines, level 5, the stock file name, no folder, no CPU limit", () => {
    expect(resolveCollectorSettings(undefined)).toEqual({
      encryption: "auto",
      format: "jsonl",
      compression: 5,
      fileNameTemplate: "Collection-%Hostname%-%TIMESTAMP%",
      outputDirectory: "",
      cpuLimit: 0,
    });
  });

  it("keeps only the known settings — never a password", () => {
    expect(
      sanitizeCollectorSettings({ encryption: "none", compression: "0", cpuLimit: 50, password: "p" }),
    ).toEqual({ encryption: "none", compression: 0, cpuLimit: 50 });
    expect(sanitizeCollectorSettings({})).toBeUndefined();
    expect(sanitizeCollectorSettings(null)).toBeUndefined();
  });

  it.each([
    [{ encryption: "x509" }, /encryption/],
    [{ format: "xml" }, /format/],
    [{ compression: 10 }, /compression/],
    [{ cpuLimit: -1 }, /CPU/],
    [{ fileNameTemplate: "..\\evil" }, /file name/],
    [{ fileNameTemplate: "a/b" }, /file name/],
    [{ outputDirectory: "C:\\x\nD:\\y" }, /folder/],
  ])("refuses %j", (raw, msg) => {
    expect(() => sanitizeCollectorSettings(raw)).toThrow(CollectorSettingsError);
    expect(() => sanitizeCollectorSettings(raw)).toThrow(msg);
  });

  it("keeps a Unicode or quoted folder byte for byte (it travels as JSON, never as VQL text)", () => {
    expect(sanitizeCollectorSettings({ outputDirectory: "C:\\Évidence 'x'" })).toEqual({
      outputDirectory: "C:\\Évidence 'x'",
    });
  });
});
