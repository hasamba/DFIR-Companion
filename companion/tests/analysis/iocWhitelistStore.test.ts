import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { IocWhitelistDamagedError, IocWhitelistStore } from "../../src/analysis/iocWhitelistStore.js";

// #3857: a damaged whitelist file must fail OPEN for readers that only match against the rules
// (IOC risk, the import-time sweep) and fail CLOSED for writers, which would otherwise overwrite
// every rule the analyst wrote with a one-rule file.
const TRUNCATED = '[{"match":"cidr","pattern":"10.0.0.0/8"';

describe("IocWhitelistStore damaged file (#3857)", () => {
  let dir: string;
  let file: string;
  let messages: string[];
  let store: IocWhitelistStore;

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "wl-damaged-"));
    await mkdir(join(dir, "whitelist"));
    file = join(dir, "whitelist", "ioc-whitelist.json");
    messages = [];
    store = new IocWhitelistStore(file, { onDamaged: (m) => messages.push(m) });
    await writeFile(file, TRUNCATED, "utf8");
  });
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it("loadForMatching() returns no rules and reports the damage once, naming the file but not its path or bytes", async () => {
    expect(await store.loadForMatching()).toEqual([]);
    expect(await store.loadForMatching()).toEqual([]);
    expect(messages).toHaveLength(1);
    expect(messages[0]).toContain("whitelist/ioc-whitelist.json");
    expect(messages[0]).toContain("not valid JSON");
    expect(messages[0]).not.toContain(dir);
    expect(messages[0]).not.toContain("10.0.0.0/8");
  });

  it("load() rejects with IocWhitelistDamagedError carrying the same message", async () => {
    const err = await store.load().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(IocWhitelistDamagedError);
    const message = (err as Error).message;
    expect(message).toContain("whitelist/ioc-whitelist.json");
    expect(message).toContain("not valid JSON");
    expect(message).toMatch(/fix or remove the file/i);
    expect(message).not.toContain(dir);
    expect(message).not.toContain("10.0.0.0/8");
  });

  it("add(), addMany() and remove() reject and leave the damaged file byte-for-byte unchanged", async () => {
    await expect(store.add({ match: "exact", pattern: "safe.example.com" })).rejects.toBeInstanceOf(
      IocWhitelistDamagedError,
    );
    await expect(store.addMany([{ match: "exact", pattern: "x.example.com" }])).rejects.toBeInstanceOf(
      IocWhitelistDamagedError,
    );
    await expect(store.remove("some-id")).rejects.toBeInstanceOf(IocWhitelistDamagedError);
    expect(await readFile(file, "utf8")).toBe(TRUNCATED);
  });

  it("recovers after the file is fixed, and reports a later new damage again", async () => {
    await store.loadForMatching();
    await writeFile(file, JSON.stringify([{ match: "cidr", pattern: "10.0.0.0/8" }]), "utf8");
    const rules = await store.loadForMatching();
    expect(rules.map((r) => r.pattern)).toEqual(["10.0.0.0/8"]);
    await writeFile(file, "{not json", "utf8");
    expect(await store.loadForMatching()).toEqual([]);
    expect(messages).toHaveLength(2);
  });

  it("a removed file reads as empty and is not reported as damaged", async () => {
    await rm(file);
    expect(await store.loadForMatching()).toEqual([]);
    expect(messages).toHaveLength(0);
  });
});
