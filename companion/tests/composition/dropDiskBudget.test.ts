import { describe, expect, it } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  assertDiskRoom,
  DiskBudgetError,
  diskRoomReason,
  DROP_DISK_HEADROOM_BYTES,
  dropDiskBudget,
  isDiskFullError,
  statfsFree,
} from "../../src/composition/dropDiskBudget.js";

// #3673: what the drop folder may write is the disk's free space minus a reserve.

describe("dropDiskBudget", () => {
  it("reads a folder not created yet from its nearest existing parent", async () => {
    const dir = await mkdtemp(join(tmpdir(), "dfir-disk-"));
    const free = await statfsFree(join(dir, ".hunt-zip-staging", "deeper"));
    expect(free).toBeGreaterThan(0);
  });

  it("is free space minus the reserve, and unknown when the probe cannot read it", async () => {
    expect(await dropDiskBudget("/x", async () => DROP_DISK_HEADROOM_BYTES + 10)).toEqual({
      free: DROP_DISK_HEADROOM_BYTES + 10,
      budget: 10,
    });
    expect(await dropDiskBudget("/x", async () => undefined)).toBeUndefined();
  });

  it("refuses a write that would cut into the reserve, never one the probe cannot judge", async () => {
    const probe = async () => DROP_DISK_HEADROOM_BYTES + 100;
    await expect(assertDiskRoom("/x", 100, probe)).resolves.toBeUndefined();
    await expect(assertDiskRoom("/x", 101, probe)).rejects.toBeInstanceOf(DiskBudgetError);
    await expect(assertDiskRoom("/x", 10 ** 15, async () => undefined)).resolves.toBeUndefined();
  });

  it("names the free space, the reserve and the next step", () => {
    const r = diskRoomReason(3 * 1024 ** 3, "decompress it", "drop it again");
    expect(r).toBe(
      "not enough free disk space to decompress it (3 GB free; the drop folder keeps 1 GB free for the case) — drop it again",
    );
    expect(diskRoomReason(undefined, "x", "y")).toContain("the disk filled up while writing");
    expect(isDiskFullError(Object.assign(new Error("full"), { code: "ENOSPC" }))).toBe(true);
    expect(isDiskFullError(new Error("other"))).toBe(false);
  });
});
