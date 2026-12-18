import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { chmodSync, mkdtempSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { restrictToOwner } from "../../src/storage/restrictToOwner.js";
import { NotificationConfigStore } from "../../src/analysis/notificationStore.js";
import { AuditExportStore } from "../../src/analysis/auditExportStore.js";
import { getServerLogger, setServerLogger } from "../../src/logging/serverLogger.js";

/**
 * #3856: a secret-holding file written before #3849 (or chmod-ed loose by hand) stays 0644 until
 * it is saved again. restrictToOwner tightens it once, at startup or store construction.
 * POSIX modes are not meaningful on Windows, so these run on Linux/macOS only.
 */
const posix = process.platform !== "win32";
const modeOf = (p: string): number => statSync(p).mode & 0o777;

describe.skipIf(!posix)("restrictToOwner (#3856)", () => {
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "dfir-restrict-"));
  });

  it("tightens a world-readable file to 0600", () => {
    const file = join(dir, "secret");
    writeFileSync(file, "x");
    chmodSync(file, 0o644);
    restrictToOwner(file);
    expect(modeOf(file)).toBe(0o600);
  });

  it("leaves an already owner-only file alone (ctime unchanged)", async () => {
    const file = join(dir, "secret");
    writeFileSync(file, "x");
    chmodSync(file, 0o400);
    const before = statSync(file).ctimeMs;
    await new Promise((r) => setTimeout(r, 20));
    restrictToOwner(file);
    expect(modeOf(file)).toBe(0o400);
    expect(statSync(file).ctimeMs).toBe(before);
  });

  it("does nothing and does not throw for a missing file", () => {
    expect(() => restrictToOwner(join(dir, "absent"))).not.toThrow();
  });

  describe("failure logging", () => {
    const original = getServerLogger();
    afterEach(() => setServerLogger(original));

    it("logs a warning, without throwing, when the file cannot be inspected", () => {
      const warn = vi.fn();
      setServerLogger({ ...original, warn });
      // A path through a regular file fails with ENOTDIR, a non-ENOENT error.
      const file = join(dir, "plain");
      writeFileSync(file, "x");
      expect(() => restrictToOwner(join(file, "child"))).not.toThrow();
      expect(warn).toHaveBeenCalledTimes(1);
      expect(String(warn.mock.calls[0]?.[0])).toContain("child");
    });
  });

  it("NotificationConfigStore tightens an existing config.json on construction", () => {
    const file = join(dir, "config.json");
    writeFileSync(file, "[]");
    chmodSync(file, 0o644);
    new NotificationConfigStore(file);
    expect(modeOf(file)).toBe(0o600);
  });

  it("AuditExportStore tightens an existing config.json on construction", () => {
    const file = join(dir, "config.json");
    writeFileSync(file, "[]");
    chmodSync(file, 0o644);
    new AuditExportStore(file);
    expect(modeOf(file)).toBe(0o600);
  });

  it("stores construct without error when config.json does not exist", () => {
    expect(() => new NotificationConfigStore(join(dir, "n", "config.json"))).not.toThrow();
    expect(() => new AuditExportStore(join(dir, "a", "config.json"))).not.toThrow();
  });
});
