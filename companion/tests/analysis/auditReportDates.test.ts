import { describe, it, expect } from "vitest";
import { parseAuditdLog, parseAuditdLogGated } from "../../src/analysis/auditdImport.js";
import { fakeLedger } from "../helpers/logLedgerFixtures.js";

// #4255: `aureport` prints its dates in the language of the computer, as `ausearch -i` does. All rows
// here are synthetic: invented accounts and documentation addresses.

const row = (date: string, n = 1, acct = `user${n}`) =>
  `${n}. ${date} 10:00:00 ${acct} 198.51.100.7 ssh /usr/sbin/sshd yes ${230 + n}`;
const parse = (...lines: string[]) => parseAuditdLog(lines.join("\n"));
const times = (...lines: string[]) =>
  Object.fromEntries(
    parse(...lines).events.map((e) => [/user\d/.exec(e.description)?.[0] ?? "?", e.timestamp]),
  );

describe("aureport dates (#4255)", () => {
  it.each(["25/12/26", "12/25/26", "25/12/2026", "25.12.2026", "25-12-26", "2026-12-25"])(
    "reads a row dated %s",
    (date) => {
      const r = parse(row(date));
      expect(r.format).toBe("aureport");
      expect(r.events[0].timestamp).toBe("2026-12-25T10:00:00.000Z");
      expect(r).toMatchObject({ localClock: true, untimed: 0 });
    },
  );

  it.each(["03/04/2026", "03/04/26", "2026/12/25"])(
    "keeps a row dated %s without a time when nothing settles it",
    (date) => {
      const r = parse(row(date));
      expect(r.events).toHaveLength(1);
      expect(r.events[0].timestamp).toBe("");
      expect(r.iocs.map((i) => i.value)).toContain("198.51.100.7");
      expect(r).toMatchObject({ localClock: false, untimed: 1 });
    },
  );

  it("reads an ambiguous row by another date of the file", () => {
    expect(times(row("25/12/2026", 1), row("03/04/2026", 2))).toEqual({
      user1: "2026-12-25T10:00:00.000Z",
      user2: "2026-04-03T10:00:00.000Z",
    });
    expect(times(row("12/25/2026", 1), row("03/04/2026", 2)).user2).toBe("2026-03-04T10:00:00.000Z");
  });

  it("takes the order from the range line of a summary", () => {
    const range = "Range of time in logs: 03/04/26 09:00:00.100 - 13/04/26 11:00:00.200";
    expect(times(range, row("03/04/26")).user1).toBe("2026-04-03T10:00:00.000Z");
  });

  it("takes the order from a readable record, and gives it to one", () => {
    const readable = (date: string) =>
      `type=USER_LOGIN msg=audit(${date} 08:15:30.250:7001) : pid=9 uid=root msg='op=login acct=dana res=failed' `;
    expect(times(readable("25/12/26"), row("03/04/26")).user1).toBe("2026-04-03T10:00:00.000Z");
    const [e] = parse(readable("03/04/26"), row("25/12/26")).events.filter((x) => /dana/.test(x.description));
    expect(e.timestamp).toBe("2026-04-03T08:15:30.250Z");
  });

  it("leaves only the ambiguous row undated in a file with both orders", () => {
    expect(times(row("25/12/2026", 1), row("12/26/2026", 2), row("03/04/2026", 3))).toEqual({
      user1: "2026-12-25T10:00:00.000Z",
      user2: "2026-12-26T10:00:00.000Z",
      user3: "",
    });
  });

  it("does not take a row that starts with an address for a date", () => {
    expect(parse("1. 192.168.0.1 10:00:00 root yes").format).toBe("empty");
  });

  it("adds nothing when the same file is imported again", async () => {
    const first = fakeLedger();
    const text = [row("25/12/26", 1), row("03/04/2026", 2), row("2026/12/25", 3)].join("\n");
    expect((await parseAuditdLogGated(text, { recordLedger: first.ledger })).events).toHaveLength(3);
    const again = await parseAuditdLogGated(text, { recordLedger: fakeLedger(first.keys()).ledger });
    expect(again).toMatchObject({ events: [], dropped: 0 });
  });
});
