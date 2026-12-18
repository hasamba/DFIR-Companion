import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { KevStore } from "../../src/analysis/kevStore.js";

// #3846 — a damaged kev/catalog.json must not throw a bare JSON parse error into synthesis,
// reports, IOC risk and GET /kev. KEV is optional enrichment: fail open, say which file is damaged.

const ENTRY = {
  cveID: "CVE-2021-44228",
  vendorProject: "Apache",
  product: "Log4j2",
  vulnerabilityName: "Apache Log4j2 Remote Code Execution Vulnerability",
  dateAdded: "2021-12-10",
};

describe("KevStore — damaged catalog file (#3846)", () => {
  let root: string;
  let file: string;

  beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), "kevstore-"));
    await mkdir(join(root, "kev"), { recursive: true });
    file = join(root, "kev", "catalog.json");
  });
  afterEach(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it("returns an empty catalog instead of throwing, and reports the damage once", async () => {
    await writeFile(file, "{truncated", "utf8");
    const onDamaged = vi.fn();
    const store = new KevStore(file, { onDamaged });

    const catalog = await store.loadCatalog();
    expect(catalog.size).toBe(0);
    await store.loadCatalog();
    expect(onDamaged).toHaveBeenCalledTimes(1);
    const msg = String(onDamaged.mock.calls[0]?.[0]);
    expect(msg).toContain("kev/catalog.json");
    expect(msg).toContain("Load from CISA feed");
    expect(msg).not.toContain(root);
  });

  it("meta() answers with count 0 and the damage message", async () => {
    await writeFile(file, "{truncated", "utf8");
    const store = new KevStore(file);
    const meta = await store.meta();
    expect(meta.count).toBe(0);
    expect(meta.damaged).toContain("kev/catalog.json");
    expect(meta.damaged).not.toContain(root);
  });

  it("a re-import repairs the damaged state", async () => {
    await writeFile(file, "{truncated", "utf8");
    const store = new KevStore(file);
    await store.loadCatalog();
    await store.ingestFromJson({ vulnerabilities: [ENTRY] });
    const meta = await store.meta();
    expect(meta.count).toBe(1);
    expect(meta.damaged).toBeUndefined();
  });

  it("a raw-feed import also repairs the damaged state", async () => {
    await writeFile(file, "{truncated", "utf8");
    const store = new KevStore(file);
    await store.loadCatalog();
    await store.ingestRaw({ catalogVersion: "2024.01.01", vulnerabilities: [ENTRY] });
    const meta = await store.meta();
    expect(meta.count).toBe(1);
    expect(meta.damaged).toBeUndefined();
  });

  it("a missing file is still an empty catalog with no damage", async () => {
    const onDamaged = vi.fn();
    const store = new KevStore(file, { onDamaged });
    expect((await store.loadCatalog()).size).toBe(0);
    expect((await store.meta()).damaged).toBeUndefined();
    expect(onDamaged).not.toHaveBeenCalled();
  });
});
