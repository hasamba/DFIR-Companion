// #3951: the NEW badge keys rows the way the server's import diff does — time, description and the
// short host. One message at one second on two hosts is two rows; importing host B's twin must not
// badge host A's row, and a row whose host is spelled as its FQDN still matches its short name.
import { describe, expect, it } from "vitest";
import { keyOf } from "../../src/analysis/timelineDiff.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

type Row = { timestamp: string; description: string; asset?: string };

async function isNewAfter(added: Row[]): Promise<(e: Row) => boolean> {
  const banner = { innerHTML: "", style: { display: "" } };
  const mod = loadDashboardModule<{ loadImportMeta(caseId: string): void; isNewEvent(e: Row): boolean }>(
    "dashboard-import-changes.js",
    ["dashboard-escape.js"],
    {
      document: { getElementById: (id: string) => (id === "importMeta" ? banner : null) },
      DfirState: { lastFt: () => null, lastState: () => null },
      relTime: () => "just now",
      fetch: async () => ({
        ok: true,
        json: async () => ({
          lastImportedAt: "2026-11-09T10:00:00Z",
          addedCount: added.length,
          lastDiff: { added, removed: [] },
        }),
      }),
    },
  );
  mod.loadImportMeta("c1");
  await new Promise((r) => setTimeout(r, 0));
  await new Promise((r) => setTimeout(r, 0));
  return (e) => mod.isNewEvent(e);
}

const AT = "2026-01-01T00:00:00Z";
const MSG = "sshd Failed password for alice from 203.0.113.9";

describe("import NEW badge — host in the key (#3951)", () => {
  it("badges only the host the import added", async () => {
    const isNew = await isNewAfter([{ timestamp: AT, description: MSG, asset: "APP-02" }]);
    expect(isNew({ timestamp: AT, description: MSG, asset: "APP-02" })).toBe(true);
    expect(isNew({ timestamp: AT, description: MSG, asset: "app-02.corp.example.test" })).toBe(true);
    expect(isNew({ timestamp: AT, description: MSG, asset: "APP-01" })).toBe(false);
    expect(isNew({ timestamp: AT, description: MSG })).toBe(false);
  });

  it("keeps an IP host whole and matches a host-less row as before", async () => {
    const isNew = await isNewAfter([
      { timestamp: AT, description: "deny", asset: "203.0.113.8" },
      { timestamp: AT, description: "logon 4624" },
    ]);
    expect(isNew({ timestamp: AT, description: "deny", asset: "203.0.113.8" })).toBe(true);
    expect(isNew({ timestamp: AT, description: "deny", asset: "203.0.113.77" })).toBe(false);
    expect(isNew({ timestamp: AT, description: " Logon  4624 " })).toBe(true);
  });
});

// #3972: the dashboard keeps its own copy of the server's host rule (shortHostKey), so pin the two
// together: for every pair of hosts, "is b new after importing a" must equal "do the server keys of
// a and b agree". A drift in either copy fails here, not as a false NEW badge in front of an analyst.
const HOSTS: (string | undefined)[] = [
  "ws-01",
  "WS-01",
  "  ws-01  ",
  "ws-01.corp.example.test",
  "WS-01.Other.Example.Test",
  "ws-02.corp.example.test",
  "203.0.113.8",
  "203.0.113.77",
  "2001:db8::1",
  "2001:DB8::1",
  "2001:db8::2",
  "::ffff:192.0.2.5",
  "::ffff:192.0.2.6",
  "192.0.2.5",
  "   ",
  "",
  undefined,
];

describe("import NEW badge — host key parity with the server (#3972)", () => {
  for (const a of HOSTS) {
    it(`importing ${JSON.stringify(a)} agrees with the server key for every other host`, async () => {
      const rowA: Row = { timestamp: AT, description: MSG, asset: a };
      const isNew = await isNewAfter([rowA]);
      for (const b of HOSTS) {
        const rowB: Row = { timestamp: AT, description: MSG, asset: b };
        expect(isNew(rowB), `a=${JSON.stringify(a)} b=${JSON.stringify(b)}`).toBe(
          keyOf(rowA) === keyOf(rowB),
        );
      }
    });
  }
});
