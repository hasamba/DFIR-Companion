import { describe, expect, it } from "vitest";
import { createHash } from "node:crypto";
import {
  GENERIC_COLLECTOR_OS,
  initialCollectorOs,
  isSafeFileName,
  isTooLargeToEmbed,
  locateProgram,
  programChunkProgram,
  programToolFor,
  readProgram,
  runCommandFor,
} from "../../src/integrations/velociraptor/collectorProgram.js";
import type { CollectorVelo } from "../../src/integrations/velociraptor/collectorServer.js";

// #3377: Velociraptor's Generic collector — a package run with the server's own, unmodified
// Velociraptor program. The pure choices and the program read.

const HASH = "a".repeat(64);
const STORE = "b".repeat(64);

function fakeVelo(row: Record<string, unknown> | null, payload = Buffer.from("program-bytes")) {
  const calls: string[] = [];
  const velo: CollectorVelo = {
    runProgram: async (p) => {
      calls.push(p);
      if (p.includes("inventory_get(")) return { rows: row ? [row] : [], reason: "" };
      if (p.includes("read_file(")) {
        const m = /offset=(\d+), length=(\d+)/.exec(p)!;
        const off = Number(m[1]);
        return {
          rows: [{ Chunk: payload.subarray(off, off + Number(m[2])).toString("base64") }],
          reason: "",
        };
      }
      return { rows: [], reason: "" };
    },
  };
  return { velo, calls };
}

describe("which collector, and which program runs it (#3377)", () => {
  it("macOS always builds a Generic collector; Windows and Linux start embedded", () => {
    expect(initialCollectorOs("macos", "arm64")).toBe(GENERIC_COLLECTOR_OS);
    expect(initialCollectorOs("macos", "amd64")).toBe(GENERIC_COLLECTOR_OS);
    expect(initialCollectorOs("windows", "amd64")).toBe("Windows");
    expect(initialCollectorOs("windows", "arm64")).toBe("WindowsArm64");
    expect(initialCollectorOs("linux", "amd64")).toBe("Linux");
    expect(initialCollectorOs("windows", "x86")).toBeUndefined();
  });

  it("maps each OS/CPU to the server's inventory tool; the server holds no macOS program", () => {
    expect(programToolFor("windows", "amd64")).toBe("VelociraptorWindows");
    expect(programToolFor("windows", "arm64")).toBe("VelociraptorWindowsArm64");
    expect(programToolFor("linux", "amd64")).toBe("VelociraptorLinux");
    expect(programToolFor("macos", "arm64")).toBeUndefined();
  });

  it("recognises only the server's too-large-to-embed refusal", () => {
    expect(isTooLargeToEmbed("client_repack: config file is too large to embed.")).toBe(true);
    expect(isTooLargeToEmbed("tool not found")).toBe(false);
    expect(isTooLargeToEmbed("")).toBe(false);
  });

  it("accepts only plain file names", () => {
    expect(isSafeFileName("velociraptor-v0.77.3-linux-amd64-musl")).toBe(true);
    expect(isSafeFileName("Collector_velociraptor-collector")).toBe(true);
    for (const bad of ["", "a b", "a;rm", "../x", "a/b", "a\\b", "$(x)", "a`b", "..", "."])
      expect(isSafeFileName(bad)).toBe(false);
  });
});

describe("the run command (#3377)", () => {
  it("Windows: the program with the package, from an administrator prompt", () => {
    const r = runCommandFor(
      "windows",
      "velociraptor-v0.77.3-windows-amd64.exe",
      "Collector_velociraptor-collector",
    );
    expect(r.command).toBe(
      ".\\velociraptor-v0.77.3-windows-amd64.exe -- --embedded_config Collector_velociraptor-collector",
    );
    expect(r.note).toMatch(/administrator/i);
  });

  it("Linux: exec bit on the program only, then sudo", () => {
    const r = runCommandFor(
      "linux",
      "velociraptor-v0.77.3-linux-amd64-musl",
      "Collector_velociraptor-collector",
    );
    expect(r.command).toBe(
      "chmod +x velociraptor-v0.77.3-linux-amd64-musl && sudo ./velociraptor-v0.77.3-linux-amd64-musl -- --embedded_config Collector_velociraptor-collector",
    );
    expect(r.note).toMatch(/sudo/);
  });

  it("macOS: sudo, with the program the analyst downloads", () => {
    const r = runCommandFor("macos", "velociraptor-darwin-arm64", "Collector_velociraptor-collector");
    expect(r.command).toBe(
      "chmod +x velociraptor-darwin-arm64 && sudo ./velociraptor-darwin-arm64 -- --embedded_config Collector_velociraptor-collector",
    );
  });
});

describe("locateProgram / readProgram (#3377)", () => {
  const good = {
    FileName: "velociraptor-v0.77.3-windows-amd64.exe",
    StorePath: STORE,
    Hash: HASH,
    Version: "0.77.3",
    Size: 13,
  };

  it("reads the tool's name, store path, size and the server's own hash", async () => {
    const { velo, calls } = fakeVelo(good);
    const p = await locateProgram(velo, "VelociraptorWindows");
    expect(p).toEqual({
      tool: "VelociraptorWindows",
      fileName: "velociraptor-v0.77.3-windows-amd64.exe",
      storePath: `/public/${STORE}`,
      size: 13,
      sha256: HASH,
      version: "0.77.3",
    });
    expect(calls[0]).toContain("inventory_get(tool='VelociraptorWindows')");
    expect(calls[0]).not.toMatch(/serve_url|URL/);
  });

  it("fails clearly when the server holds no such program, or has no hash for it", async () => {
    await expect(locateProgram(fakeVelo({ FileName: null }).velo, "VelociraptorLinux")).rejects.toThrow(
      /no VelociraptorLinux program/,
    );
    await expect(locateProgram(fakeVelo({ ...good, Hash: "" }).velo, "VelociraptorWindows")).rejects.toThrow(
      /SHA-256/,
    );
  });

  it("refuses an unsafe file name or store path from the server", async () => {
    await expect(
      locateProgram(fakeVelo({ ...good, FileName: "x;rm -rf" }).velo, "VelociraptorWindows"),
    ).rejects.toThrow(/file name/);
    await expect(
      locateProgram(fakeVelo({ ...good, StorePath: "../etc" }).velo, "VelociraptorWindows"),
    ).rejects.toThrow(/store path/);
  });

  it("the chunk read is confined to the public store", () => {
    expect(() => programChunkProgram("/clients/x", 0, 10)).toThrow();
    expect(() => programChunkProgram(`/public/${STORE}/../x`, 0, 10)).toThrow();
    expect(programChunkProgram(`/public/${STORE}`, 0, 10)).toContain("read_file(accessor='fs'");
  });

  it("streams the program in chunks", async () => {
    const payload = Buffer.from("0123456789abcdef");
    const { velo } = fakeVelo(good, payload);
    const hash = createHash("sha256");
    const n = await readProgram(
      velo,
      { storePath: `/public/${STORE}`, size: payload.length },
      (c) => {
        hash.update(c);
      },
      5,
    );
    expect(n).toBe(16);
    expect(hash.digest("hex")).toBe(createHash("sha256").update(payload).digest("hex"));
  });
});
