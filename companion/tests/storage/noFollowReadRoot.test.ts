// #4357: under a read root (the case's drop/ folder) a file reached through a linked SUBFOLDER is refused.
// O_NOFOLLOW only refuses a link at the last path component.
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp, mkdir, writeFile, symlink, rename, unlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ImportLock } from "../../src/analysis/importLock.js";
import { LinkGuardError, readFileNoFollow, withReadRoot } from "../../src/storage/noFollowRead.js";

const hooks = vi.hoisted(() => ({
  onRealpath: null as null | ((path: string) => Promise<void>),
  onReadlink: null as null | (() => Promise<void>),
}));
vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs/promises")>();
  return {
    ...actual,
    realpath: (async (path: string) => {
      const out = await actual.realpath(path);
      await hooks.onRealpath?.(path);
      return out;
    }) as typeof actual.realpath,
    readlink: (async (path: string) => {
      await hooks.onReadlink?.();
      return actual.readlink(path);
    }) as typeof actual.readlink,
  };
});

const platform = process.platform;
afterEach(() => {
  hooks.onRealpath = null;
  hooks.onReadlink = null;
  Object.defineProperty(process, "platform", { value: platform });
});

let base: string;
let drop: string;
let outside: string;

beforeEach(async () => {
  base = await mkdtemp(join(tmpdir(), "dfir-readroot-"));
  drop = join(base, "drop");
  outside = join(base, "outside");
  await mkdir(join(drop, "sub"), { recursive: true });
  await mkdir(outside);
  await writeFile(join(outside, "host.json"), "outside", "utf8");
  await writeFile(join(drop, "sub", "host.json"), "inside", "utf8");
  await symlink(outside, join(drop, "linked"), "junction");
});

const read = (root: string, path: string) =>
  withReadRoot(root, async () => (await readFileNoFollow(path)).toString("utf8"));

describe("openNoFollow under a read root (#4357)", () => {
  it("refuses a file behind a linked subfolder that leads outside the root", async () => {
    const err = await read(drop, join(drop, "linked", "host.json")).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(LinkGuardError);
    expect((err as LinkGuardError).kind).toBe("symlink");
  });

  it("reads an ordinary file, also in a folder whose name starts with two dots", async () => {
    await mkdir(join(drop, "..notes"));
    await writeFile(join(drop, "..notes", "a.txt"), "dots", "utf8");
    expect(await read(drop, join(drop, "sub", "host.json"))).toBe("inside");
    expect(await read(drop, join(drop, "..notes", "a.txt"))).toBe("dots");
  });

  it("accepts a root that is itself a link, or reached through one", async () => {
    await symlink(base, `${base}-alias`, "junction");
    await symlink(drop, join(base, "drop-alias"), "junction");
    for (const root of [join(`${base}-alias`, "drop"), join(base, "drop-alias")]) {
      expect(await read(root, join(root, "sub", "host.json"))).toBe("inside");
      await expect(read(root, join(root, "linked", "host.json"))).rejects.toBeInstanceOf(LinkGuardError);
    }
  });

  it("leaves a path outside the root, and a read without a root, as they were", async () => {
    expect(await read(drop, join(outside, "host.json"))).toBe("outside");
    expect((await readFileNoFollow(join(drop, "linked", "host.json"))).toString("utf8")).toBe("outside");
  });

  it("work that outlives the scope still reads outside the root, and is still checked under it", async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const later = withReadRoot(drop, async () => {
      await gate;
      const out = (await readFileNoFollow(join(outside, "host.json"))).toString("utf8");
      const refused = await readFileNoFollow(join(drop, "linked", "host.json")).catch((e: unknown) => e);
      return { out, refused };
    });
    release();
    const { out, refused } = await later;
    expect(out).toBe("outside");
    expect(refused).toBeInstanceOf(LinkGuardError);
  });

  // The batch readers run inside the case's import section: a queued import must keep its sweep's root.
  it("holds for an import that waited in the section behind work from outside the scope", async () => {
    const lock = new ImportLock();
    const release = await lock.acquire("c1");
    const queued = withReadRoot(drop, () =>
      lock.runPastHolds("c1", () => readFileNoFollow(join(drop, "linked", "host.json"))),
    );
    release();
    await expect(queued).rejects.toBeInstanceOf(LinkGuardError);
  });

  // The platforms without a handle path (no /proc): an atomic rewrite during the check is retried.
  it("retries, and does not report a link, when the file is replaced during the check", async () => {
    Object.defineProperty(process, "platform", { value: "win32" });
    const target = join(drop, "sub", "host.json");
    let swaps = 0;
    hooks.onRealpath = async (path) => {
      if (path !== target || swaps++ > 0) return;
      await rename(target, join(base, "old.json"));
      await writeFile(target, "rewritten", "utf8");
    };
    expect(await read(drop, target)).toBe("rewritten");
    expect(swaps).toBeGreaterThan(1);
  });

  it("gives up with a refusal when the file is replaced on every attempt", async () => {
    Object.defineProperty(process, "platform", { value: "win32" });
    const target = join(drop, "sub", "host.json");
    let swaps = 0;
    hooks.onRealpath = async (path) => {
      if (path !== target) return;
      await rename(target, join(base, `old${swaps++}.json`));
      await writeFile(target, "rewritten", "utf8");
    };
    await expect(read(drop, target)).rejects.toBeInstanceOf(LinkGuardError);
    expect(swaps).toBeGreaterThan(5);
  });

  it.runIf(platform === "linux")("retries when the handle's own path is gone (Linux)", async () => {
    const target = join(drop, "sub", "host.json");
    let swaps = 0;
    hooks.onReadlink = async () => {
      if (swaps++ > 0) return;
      await unlink(target);
      await writeFile(target, "rewritten", "utf8");
    };
    expect(await read(drop, target)).toBe("rewritten");
  });
});
