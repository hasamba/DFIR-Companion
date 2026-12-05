import { describe, it, expect } from "vitest";
import { createHash } from "node:crypto";
import {
  createLineIdentifier,
  normalizeLogLine,
  zeekConnIdentity,
} from "../../src/analysis/logRecordIdentity.js";

// #3294 §1: the record identities the five log importers write to the case's record ledger.

const sha = (s: string): string => createHash("sha256").update(s).digest("hex");
const LINE = "date=2026-03-01 time=11:05:00 devname=fw01 logdesc=SSL VPN login fail user=alice";

describe("normalizeLogLine", () => {
  it("removes a trailing carriage return and surrounding whitespace, nothing else", () => {
    expect(normalizeLogLine(`  ${LINE}\r`)).toBe(LINE);
    expect(normalizeLogLine("a  b\tc")).toBe("a  b\tc");
  });
});

describe("createLineIdentifier", () => {
  it("keys a line by importer, line hash and occurrence; the payload is the line hash", () => {
    const id = createLineIdentifier("fortigate")(`${LINE}\r`, "2026-03-01T11:05:00Z");
    expect(id).toEqual({
      key: `log:fortigate|sha256:${sha(LINE)}|#1`,
      payloadHash: sha(LINE),
      hashIdentified: true,
    });
  });

  it("counts identical lines per occurrence, so two copies in one file are two records", () => {
    const identify = createLineIdentifier("syslog");
    const a = identify(LINE, "2026-03-01T11:05:00Z");
    const b = identify(LINE, "2026-03-01T11:05:00Z");
    expect(a.key.endsWith("|#1")).toBe(true);
    expect(b.key.endsWith("|#2")).toBe(true);
    expect(a.payloadHash).toBe(b.payloadHash);
  });

  it("a second file's copies match the first file's one for one", () => {
    const first = createLineIdentifier("asa");
    const second = createLineIdentifier("asa");
    const keys = (f: typeof first, n: number) =>
      Array.from({ length: n }, () => f(LINE, "2026-03-01T11:05:00Z").key);
    expect(keys(second, 3).slice(0, 2)).toEqual(keys(first, 2));
  });

  it("different importers never share a key for the same text", () => {
    const a = createLineIdentifier("fortigate")(LINE, "");
    const b = createLineIdentifier("panos")(LINE, "");
    expect(a.key).not.toBe(b.key);
  });

  it("evicts a minute bucket once the newest time is more than 10 minutes past it", () => {
    const identify = createLineIdentifier("fortigate");
    expect(identify(LINE, "2026-03-01T11:05:00Z").key.endsWith("#1")).toBe(true);
    identify("other line", "2026-03-01T11:15:30Z"); // 10.5 minutes past the 11:05 bucket
    // The known limitation: an identical line far out of file order restarts at #1.
    expect(identify(LINE, "2026-03-01T11:05:00Z").key.endsWith("#1")).toBe(true);
  });

  it("keeps a bucket within 10 minutes of the newest time", () => {
    const identify = createLineIdentifier("fortigate");
    identify(LINE, "2026-03-01T11:05:00Z");
    identify("other line", "2026-03-01T11:14:59Z");
    expect(identify(LINE, "2026-03-01T11:05:00Z").key.endsWith("#2")).toBe(true);
  });

  it("puts undated lines in one bucket that is never evicted", () => {
    const identify = createLineIdentifier("syslog");
    identify(LINE, "");
    identify("other", "2026-03-01T23:59:00Z");
    identify("other", "2026-03-05T23:59:00Z");
    expect(identify(LINE, "").key.endsWith("#2")).toBe(true);
  });
});

describe("zeekConnIdentity", () => {
  const row = {
    uid: "CAbc123",
    ts: "1772362800.123456",
    orig_bytes: 100,
    resp_bytes: 2000,
    orig_pkts: 3,
    resp_pkts: 4,
    duration: 1.5,
  };

  it("keys a conn record by uid and the raw ts; the payload hashes its counters", () => {
    const id = zeekConnIdentity(row, "", createLineIdentifier("zeek-conn"));
    expect(id).toEqual({
      key: "log:zeek-conn|CAbc123|1772362800.123456",
      payloadHash: sha("100|2000|3|4|1.5"),
      hashIdentified: false,
    });
  });

  it("the same uid and ts with different counters keep the key and change the payload (a conflict)", () => {
    const identify = createLineIdentifier("zeek-conn");
    const a = zeekConnIdentity(row, "", identify);
    const b = zeekConnIdentity({ ...row, resp_pkts: 5 }, "", identify);
    expect(b.key).toBe(a.key);
    expect(b.payloadHash).not.toBe(a.payloadHash);
  });

  it("a conn row with no uid falls back to its line hash and occurrence", () => {
    const identify = createLineIdentifier("zeek-conn");
    const { uid: _uid, ...noUid } = row;
    const line = "1772362800.123456\t10.0.0.5\t51000\t198.51.100.7\t443";
    const id = zeekConnIdentity(noUid, line, identify);
    expect(id).toEqual({
      key: `log:zeek-conn|sha256:${sha(line)}|#1`,
      payloadHash: sha(line),
      hashIdentified: true,
    });
  });
});

describe("zeekConnIdentity with an out-of-range ts (#3294)", () => {
  it("does not throw for a uid-less row whose ts is finite but outside the Date range", () => {
    const identify = createLineIdentifier("zeek-conn");
    const row = { ts: 1e20, "id.orig_h": "10.0.0.5", "id.resp_h": "198.51.100.7" };
    expect(() => zeekConnIdentity(row, "", identify)).not.toThrow();
  });
});
