import { describe, it, expect, vi, beforeEach } from "vitest";
import { mkdir, mkdtemp, readdir, readFile, stat, writeFile } from "node:fs/promises";
import type { FileHandle } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join, relative } from "node:path";

// #4442: a held or failed member appears under its name only when it is complete. Synthetic values only.

const fsState = vi.hoisted(() => ({
  renameErrors: [] as string[],
  beforeRename: null as null | (() => Promise<void>),
}));

vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs/promises")>();
  return {
    ...actual,
    rename: async (from: string, to: string) => {
      await fsState.beforeRename?.();
      const code = fsState.renameErrors.shift();
      if (code) throw Object.assign(new Error(`${code}: rename '${from}'`), { code });
      return actual.rename(from, to);
    },
  };
});

const { extractHeldMember, extractFailedMember, moveStagedToFailed, createStagingFile } =
  await import("../../src/composition/dropHuntExtract.js");
const { listHeld, decideHeldFile } = await import("../../src/analysis/dropHeldFiles.js");
const { HuntHeldStore } = await import("../../src/analysis/huntHeldStore.js");
const { isTransientCasePath } = await import("../../src/analysis/caseTransientPaths.js");
const { DROP_FAILED, DROP_HELD } = await import("../../src/analysis/dropScan.js");

const ZIP = "hunt.zip";
const MEMBER = "WS-ALPHA/results/rows.json";
const HELD = `_held/hunt/${MEMBER}`;
const FAILED = `_failed/hunt/${MEMBER}`;
const BODY = "0123456789abcdefg";

const newDrop = async (): Promise<string> => {
  const drop = join(await mkdtemp(join(tmpdir(), "dfir-extract-")), "drop");
  await mkdir(drop, { recursive: true });
  return drop;
};

async function walk(dir: string, base = dir): Promise<string[]> {
  const out: string[] = [];
  for (const e of await readdir(dir, { withFileTypes: true })) {
    const full = join(dir, e.name);
    if (e.isDirectory()) out.push(...(await walk(full, base)));
    else out.push(relative(base, full).replace(/\\/g, "/"));
  }
  return out.sort();
}

const listed = async (drop: string, folder = DROP_HELD) =>
  (await listHeld(drop, folder)).map((f) => [f.rel, f.size]);

const fillWith = (body: string) => (out: FileHandle) => out.writeFile(body);

/** Writes BODY in two parts and runs `midway` between them. */
const slowFill = (midway: () => Promise<void>) => async (out: FileHandle) => {
  await out.write(BODY.slice(0, 4));
  await midway();
  await out.write(BODY.slice(4));
};

const failingFill = async (out: FileHandle): Promise<void> => {
  await out.write("0123");
  throw new Error("synthetic read failure");
};

beforeEach(() => {
  fsState.renameErrors = [];
  fsState.beforeRename = null;
});

describe("hunt zip member extraction publishes only complete files (#4442)", () => {
  it.each([
    ["held", extractHeldMember, DROP_HELD, HELD],
    ["failed", extractFailedMember, DROP_FAILED, FAILED],
  ] as const)("does not list a %s member while it is being written", async (_n, extract, folder, rel) => {
    const drop = await newDrop();
    let during: unknown;
    let names: string[] = [];
    const out = await extract(
      drop,
      ZIP,
      MEMBER,
      slowFill(async () => {
        during = await listed(drop, folder);
        names = await walk(drop);
      }),
    );
    expect(during).toEqual([]);
    expect(out.replace(/\\/g, "/")).toBe(rel);
    expect(await listed(drop, folder)).toEqual([[rel, BODY.length]]);
    expect(await walk(drop)).toEqual([rel]);
    // The one file on disk mid-write is hidden, and both case archive writers skip it.
    expect(names).toHaveLength(1);
    expect(basename(names[0])).toMatch(/^\./);
    expect(isTransientCasePath(`drop/${names[0]}`)).toBe(true);
  });

  it("does not list the reserved name before the bytes are renamed onto it", async () => {
    const drop = await newDrop();
    let during: unknown;
    fsState.beforeRename = async () => {
      during = await listed(drop);
    };
    await extractHeldMember(drop, ZIP, MEMBER, fillWith(BODY));
    expect(during).toEqual([]);
  });

  it("keeps an existing file and takes the next name", async () => {
    const drop = await newDrop();
    await extractHeldMember(drop, ZIP, MEMBER, fillWith("first"));
    const second = await extractHeldMember(drop, ZIP, MEMBER, fillWith(BODY));
    expect(second).toBe(HELD.replace(/\.json$/, "_1.json"));
    expect(await readFile(join(drop, HELD), "utf8")).toBe("first");
    expect(await readFile(join(drop, second), "utf8")).toBe(BODY);
  });

  it("ignores a temporary file left by a crash and still uses the plain name", async () => {
    const drop = await newDrop();
    const dir = join(drop, "_held", "hunt", "WS-ALPHA", "results");
    const leftover = ".extract.00000000-0000-4000-8000-000000000000.tmp";
    await mkdir(dir, { recursive: true });
    await writeFile(join(dir, leftover), "0123");
    expect(await listed(drop)).toEqual([]);
    expect(await extractHeldMember(drop, ZIP, MEMBER, fillWith(BODY))).toBe(HELD);
  });

  it.each([
    ["held", extractHeldMember],
    ["failed", extractFailedMember],
  ] as const)("leaves nothing when writing a %s member fails", async (_n, extract) => {
    const drop = await newDrop();
    await expect(extract(drop, ZIP, MEMBER, failingFill)).rejects.toThrow("synthetic read failure");
    expect(await walk(drop)).toEqual([]);
  });

  it("leaves nothing when the rename fails", async () => {
    const drop = await newDrop();
    fsState.renameErrors = ["ENOSPC"];
    await expect(extractHeldMember(drop, ZIP, MEMBER, fillWith(BODY))).rejects.toThrow("ENOSPC");
    expect(await walk(drop)).toEqual([]);
  });

  it("retries a rename a scanner blocks for a moment", async () => {
    const drop = await newDrop();
    fsState.renameErrors = ["EPERM"];
    await extractHeldMember(drop, ZIP, MEMBER, fillWith(BODY));
    expect(await readFile(join(drop, HELD), "utf8")).toBe(BODY);
    expect((await stat(join(drop, HELD))).size).toBe(BODY.length);
    expect(await walk(drop)).toEqual([HELD]);
  });

  it("leaves no empty file in _failed/ when a staged member cannot be moved there", async () => {
    const drop = await newDrop();
    const staged = await createStagingFile(drop);
    await staged.handle.writeFile(BODY);
    await staged.handle.close();
    fsState.renameErrors = ["EXDEV"];
    await expect(moveStagedToFailed(drop, ZIP, MEMBER, staged.path)).rejects.toThrow("EXDEV");
    expect((await walk(drop)).filter((f) => f.startsWith("_failed/"))).toEqual([]);
  });

  it("refuses a decision on a file still being written or a reserved name", async () => {
    const drop = await newDrop();
    const store = new HuntHeldStore(() => join(drop, "..", "state"));
    const errors: (string | undefined)[] = [];
    const decide = async (rel: string): Promise<void> => {
      errors.push((await decideHeldFile(store, "c1", drop, rel, "skip")).error);
    };
    fsState.beforeRename = async () => {
      fsState.beforeRename = null;
      await decide(HELD);
    };
    await extractHeldMember(
      drop,
      ZIP,
      MEMBER,
      slowFill(async () => decide((await walk(drop))[0])),
    );
    expect(errors).toEqual(["not a held file", "not a held file"]);
    expect(await walk(drop)).toEqual([HELD]);
    expect(await readFile(join(drop, HELD), "utf8")).toBe(BODY);
  });
});
