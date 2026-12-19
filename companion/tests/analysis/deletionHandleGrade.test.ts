import { describe, it, expect } from "vitest";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import {
  deleteAccessOf,
  lifecycleOf,
  pairedHandleRows,
  raiseHandleRow,
  type HandleLifecycleRow,
} from "../../src/analysis/deletionHandleGrade.js";

// #3920: which 4656 / 4660 rows a DELETE 4663 on the same host, pid, logon and handle ties to its
// deletion. Synthetic rows only.

const T0 = Date.parse("2026-06-01T09:10:00.000Z");
const at = (ms: number) => new Date(T0 + ms).toISOString();

type Kind = "access" | "handle-request" | "handle-closed" | "object-deleted";

function row(
  id: string,
  type: Kind,
  offsetMs: number,
  o: {
    mask?: string;
    handle?: string;
    pid?: number;
    logon?: string;
    severity?: ForensicEvent["severity"];
  } = {},
): ForensicEvent {
  return {
    id,
    timestamp: at(offsetMs),
    description: `${type} ${id}`,
    severity: o.severity ?? (type === "access" ? "Low" : "Info"),
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset: "HOST-A.example.com",
    canonical: {
      event: { category: "file", type },
      process: { pid: o.pid ?? 420 },
      authentication: { sessionId: o.logon ?? "0x5a3c1" },
      file: {
        access: {
          rights: [],
          classes: [],
          handleId: o.handle ?? "0x2c4",
          ...(o.mask ? { mask: o.mask } : {}),
        },
      },
    },
  } as unknown as ForensicEvent;
}

/** The ids `events` would raise, joined the way the settle step joins them. */
function raised(events: ForensicEvent[]): string[] {
  const accesses = new Map<string, number[]>();
  for (const e of events) {
    const a = deleteAccessOf(e);
    if (a) accesses.set(a.key, [...(accesses.get(a.key) ?? []), a.at]);
  }
  const lifecycles = new Map<string, HandleLifecycleRow[]>();
  for (const e of events) {
    const l = lifecycleOf(e);
    if (l && accesses.has(l.key)) lifecycles.set(l.key, [...(lifecycles.get(l.key) ?? []), l.row]);
  }
  return [...pairedHandleRows(accesses, lifecycles)].sort();
}

describe("handle rows tied to a DELETE access (#3920)", () => {
  it("raises the 4656 before a DELETE 4663 and the 4660 after it", () => {
    expect(
      raised([
        row("open", "handle-request", 0),
        row("del-access", "access", 100, { mask: "0x10000" }),
        row("deleted", "object-deleted", 200),
      ]),
    ).toEqual(["deleted", "open"]);
  });

  it("pairs rows truncated to the same instant", () => {
    expect(
      raised([
        row("open", "handle-request", 0),
        row("del-access", "access", 0, { mask: "0x10000" }),
        row("deleted", "object-deleted", 0),
      ]),
    ).toEqual(["deleted", "open"]);
  });

  it("raises nothing for an access without DELETE (a read)", () => {
    expect(
      raised([
        row("open", "handle-request", 0),
        row("read", "access", 100, { mask: "0x1" }),
        row("deleted", "object-deleted", 200),
      ]),
    ).toEqual([]);
  });

  it("raises nothing on another handle, pid or logon session", () => {
    expect(
      raised([
        row("del-access", "access", 100, { mask: "0x10000" }),
        row("other-handle", "object-deleted", 200, { handle: "0x3d8" }),
        row("other-pid", "object-deleted", 200, { pid: 999 }),
        row("other-logon", "handle-request", 0, { logon: "0x77" }),
      ]),
    ).toEqual([]);
  });

  it("does not pair a 4660 outside the delete window", () => {
    expect(
      raised([
        row("open", "handle-request", 0),
        row("del-access", "access", 100, { mask: "0x10000" }),
        row("late", "object-deleted", 100 + 5 * 60_000 + 1),
        row("before", "object-deleted", 50),
      ]),
    ).toEqual(["open"]);
  });

  it("does not mis-pair a reused handle value", () => {
    // Lifecycle 1 opens and reads the handle; lifecycle 2 gets the same value back and deletes.
    // Lifecycle 3 opens it once more and deletes inside the window of lifecycle 2's access.
    expect(
      raised([
        row("open-1", "handle-request", 0),
        row("read-1", "access", 100, { mask: "0x1" }),
        row("close-1", "handle-closed", 200),
        row("open-2", "handle-request", 1_000),
        row("del-access-2", "access", 1_100, { mask: "0x10000" }),
        row("deleted-2", "object-deleted", 1_200),
        row("close-2", "handle-closed", 1_300),
        row("open-3", "handle-request", 2_000),
        row("deleted-3", "object-deleted", 2_100),
      ]),
    ).toEqual(["deleted-2", "open-2"]);
  });

  it("never raises a row the tagger already graded, or a held Watson row", () => {
    const held = { ...row("held", "object-deleted", 200), gradePending: "held" as const };
    expect(
      raised([
        row("open", "handle-request", 0, { severity: "Medium" }),
        row("del-access", "access", 100, { mask: "0x10000" }),
        held,
      ]),
    ).toEqual([]);
  });

  it("needs the DELETE access itself to be graded above Info", () => {
    expect(
      raised([
        row("open", "handle-request", 0),
        row("del-access", "access", 100, { mask: "0x10000", severity: "Info" }),
      ]),
    ).toEqual([]);
  });

  it("raises Info to Low and never lowers a grade", () => {
    expect(raiseHandleRow(row("a", "object-deleted", 0)).severity).toBe("Low");
    const high = row("b", "object-deleted", 0, { severity: "High" });
    expect(raiseHandleRow(high)).toBe(high);
  });
});
