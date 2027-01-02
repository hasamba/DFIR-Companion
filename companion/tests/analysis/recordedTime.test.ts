import { describe, expect, it } from "vitest";
import { readRecordedTime, settleEventTimes } from "../../src/analysis/recordedTime.js";

describe("readRecordedTime", () => {
  it.each([
    ["2026-05-14T12:00:00.123456Z", "2026-05-14T12:00:00.123456Z"],
    ["2026-05-14 12:00:00", "2026-05-14T12:00:00Z"],
    ["2026-05-14 12:00:00 +0000 UTC", "2026-05-14T12:00:00Z"],
    ["2026/05/14 12:00:00", "2026-05-14T12:00:00.000Z"],
    ["20260514T120000Z", "2026-05-14T12:00:00.000Z"],
    ["14/May/2026:12:00:00 +0000", "2026-05-14T12:00:00.000Z"],
    ["Thu May 14 12:00:00 2026", "2026-05-14T12:00:00.000Z"],
    ["Thu, 14 May 2026 12:00:00 GMT", "2026-05-14T12:00:00.000Z"],
    ["18/12/2026 14:00", "18/12/2026 14:00"],
    ["", ""],
  ])("reads %j", (raw, time) => {
    expect(readRecordedTime(raw)).toEqual({ time });
  });

  it("assumes the current year for a time with none, and says so", () => {
    const year = new Date().getUTCFullYear();
    expect(readRecordedTime("May 14 12:00:00")).toEqual({
      time: `${year}-05-14T12:00:00.000Z`,
      yearInferred: true,
    });
  });

  it.each(["yesterday-ish", "12:00", "0000-00-00", "2026-13-01T00:00:00Z", "1747224000", "May 2026"])(
    "stores no time for %j",
    (raw) => {
      expect(readRecordedTime(raw)).toEqual({ time: "", unread: raw });
    },
  );

  it("keeps the event and shows the text it could not read", () => {
    const event = { timestamp: "yesterday\nish", description: "Logon by alice" };
    expect(settleEventTimes(event)).toEqual({
      timestamp: "",
      description: "Logon by alice (time as written: yesterday ish)",
    });
  });
});
