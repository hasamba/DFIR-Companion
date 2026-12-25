import { describe, expect, it, vi } from "vitest";
import { parseGraphActivity } from "../../src/analysis/graphActivityImport.js";
import { readGraphRequest } from "../../src/analysis/graphActivityRecord.js";
import { createAppWideReadCounter } from "../../src/analysis/graphAppWideRead.js";
import { createGraphBulkReadCounter, graphBulkReadSummaries } from "../../src/analysis/graphBulkRead.js";
import { raiseAppCredentialReads } from "../../src/analysis/entraAppCredentialRead.js";
import { mergeLoadAlways, mergeTrigger } from "../../src/analysis/mergeIndex.js";
import { parseM365Audit } from "../../src/analysis/m365Import.js";
import { runTimelineChain } from "../../src/analysis/stateMerge.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { APP, G, SP, USER, jsonl, mgal } from "../helpers/graphActivityFixtures.js";

// An application that signs in as itself (no user) and goes through several mailboxes and file stores
// within an hour. Each request alone is an Info row. Synthetic ids only.

const person = (i: number) => `aaaaaaaa-0000-4000-8000-${String(i).padStart(12, "0")}`;
const mail = (i: number) => `${G}/users/${person(i)}/messages?$top=50`;
const drive = (i: number) => `${G}/users/${person(i)}/drive/root/children`;
const site = (i: number) =>
  `${G}/sites/files.example.test,${person(i)},${person(i)}/lists/${person(i)}/items`;
const START = Date.parse("2026-11-01T10:50:00Z");
const at = (minutes: number) => new Date(START + minutes * 60_000).toISOString();

let n = 0;
const byApp = (uri: string, minutes = 0, over: Record<string, unknown> = {}) => ({
  ...mgal({ n: ++n, uri }),
  TimeGenerated: at(minutes),
  UserId: "",
  AppId: APP,
  ServicePrincipalId: SP,
  UniqueTokenId: "",
  ...over,
});
const wide = (rows: object[]) =>
  graphBulkReadSummaries(rows as never[]).filter((e) => /^Graph API app /.test(e.description));
const five = [0, 1, 2, 3, 4];

describe("an app that reads many mailboxes and file stores on its own", () => {
  it("is one Medium row when it reads mail and files", () => {
    const rows = [mail(1), mail(2), mail(3), drive(1), site(1), site(2)].map((u, i) => byApp(u, i * 4));
    const out = wide([...rows, ...rows.map((r) => ({ ...r, RequestId: `again-${n++}` }))]);
    expect(out).toHaveLength(1);
    expect(out[0].severity).toBe("Medium");
    expect(out[0].description).toContain("3 mailboxes");
    expect(out[0].description).toContain("1 personal drive");
    expect(out[0].description).toContain("2 sites");
    expect(out[0].description).toContain(APP);
    expect(out[0].mitreTechniques).toEqual(["T1114.002", "T1213.002", "T1530"]);
    expect(out[0].timestamp).toBe(new Date(START).toISOString());
    expect(out[0].endTimestamp).toBe(at(20));
  });

  it("is Low when it reads only mail, or only files: a mail or backup service does this all day", () => {
    expect(wide(five.map((i) => byApp(mail(i), i))).map((e) => e.severity)).toEqual(["Low"]);
    expect(wide(five.map((i) => byApp(site(i), i))).map((e) => e.severity)).toEqual(["Low"]);
  });

  it("keeps nothing about an app whose reads all came after the limit (#4127)", () => {
    const counter = createAppWideReadCounter(5);
    const stored = vi.spyOn(Map.prototype, "set");
    const note = (row: object) => counter.note(readGraphRequest(row as never));
    five.forEach((i) => note(byApp(mail(i), i)));
    five.forEach((i) => note(byApp(mail(i), i, { AppId: person(900 + i) })));
    note(byApp(mail(0), 6)); // the first app's own place is still followed
    const kept = stored.mock.calls.map(([key]) => String(key)).filter((key) => key.includes("|"));
    stored.mockRestore();
    expect(kept.some((key) => key.endsWith(APP.toLowerCase()))).toBe(true);
    expect(kept.filter((key) => key.includes(person(900).slice(0, -3)))).toEqual([]);
    const rows = counter.finish();
    expect(rows).toHaveLength(2);
    expect(rows[0].endTimestamp).toBe(at(6));
    expect(rows[1].description).toContain("5 request(s) were not checked");
  });

  it("is one row per app, however many hours it goes on", () => {
    const days = Array.from({ length: 40 }, (_, h) => five.map((i) => byApp(mail(i), h * 60 + i))).flat();
    expect(wide(days)).toHaveLength(1);
  });

  it("stays silent for few places, places spread over days, a person's own token, and refused reads", () => {
    const all = [mail(1), mail(2), mail(3), drive(1), site(1), site(2)];
    expect(wide(all.slice(0, 4).map((u) => byApp(u)))).toEqual([]);
    expect(wide(all.map((u, i) => byApp(u, i * 600)))).toEqual([]);
    expect(wide(all.map((u) => byApp(u, 0, { UserId: USER })))).toEqual([]);
    expect(wide(all.map((u) => byApp(u, 0, { ResponseStatusCode: 403 })))).toEqual([]);
    expect(wide(all.map((u) => byApp(u, 0, { RequestMethod: "POST" })))).toEqual([]);
    expect(wide(five.map((i) => byApp(`${G}/users/${person(i)}`)))).toEqual([]);
  });

  it("counts each tenant alone: one app id can serve several", () => {
    const rows = [mail(1), mail(2), mail(3), drive(1), site(1), site(2)];
    const split = rows.map((u, i) => byApp(u, i, { AadTenantId: person(900 + (i % 2)) }));
    expect(wide(split)).toEqual([]);
    const both = [900, 901].flatMap((t) => rows.map((u, i) => byApp(u, i, { AadTenantId: person(t) })));
    expect(wide(both)).toHaveLength(2);
  });

  it("grades mail and files the same in any order, however many mailboxes there are", () => {
    const rows = [...Array.from({ length: 150 }, (_, i) => byApp(mail(i))), byApp(site(1))];
    const [there] = wide(rows);
    const [back] = wide([...rows].reverse());
    expect([there.severity, back.severity]).toEqual(["Medium", "Medium"]);
    expect(there.description).toContain("100+ mailboxes and 1 site ");
    expect(back.description).toBe(there.description);
  });

  it("survives an app that never stops", () => {
    const c = createGraphBulkReadCounter();
    const template = byApp(mail(0));
    for (let hour = 0; hour < 26_000; hour += 1)
      c.add(five.map((i) => ({ ...template, RequestUri: mail(i), TimeGenerated: at(hour * 30) })));
    expect(c.finish()).toHaveLength(1);
  });

  it("reads records in any order and in batches, as a large file is read", () => {
    const rows = [mail(1), mail(2), mail(3), drive(1), site(1), site(2)].map((u, i) => byApp(u, i * 4));
    const c = createGraphBulkReadCounter();
    for (const r of [...rows].reverse()) c.add([r] as never[]);
    expect(c.finish()).toEqual(graphBulkReadSummaries(rows));
  });
});

describe("the same app, just given a new secret", () => {
  let ids = 0;
  const held = (events: object[]): ForensicEvent[] =>
    events.map(
      (e) =>
        ({
          mitreTechniques: [],
          relatedFindingIds: [],
          sourceScreenshots: [],
          ...e,
          id: `e${++ids}`,
        }) as unknown as ForensicEvent,
    );
  const secretAdded = (activityDateTime: string, target = SP, over: Record<string, unknown> = {}) =>
    held(
      parseM365Audit(
        JSON.stringify([
          {
            id: `audit-${activityDateTime}`,
            activityDateTime,
            activityDisplayName: "Add service principal credentials",
            result: "success",
            initiatedBy: { user: { id: USER, userPrincipalName: "admin@example.invalid" } },
            targetResources: [
              {
                type: "ServicePrincipal",
                id: target,
                displayName: "vendor-app",
                modifiedProperties: [
                  {
                    displayName: "KeyDescription",
                    oldValue: "[]",
                    newValue: JSON.stringify([
                      `[KeyIdentifier=${person(9)},KeyType=Password,KeyUsage=Verify,DisplayName=added]`,
                    ]),
                  },
                ],
              },
            ],
            ...over,
          },
        ]),
        { aggregate: false },
      ).events,
    );
  const reads = () => held(parseGraphActivity(jsonl(five.map((i) => byApp(mail(i), i)))).events);
  const wideRow = (events: readonly ForensicEvent[]) =>
    events.find((e) => /^Graph API app /.test(e.description))!;

  it("is High and says when the secret was added and by whom", () => {
    const row = wideRow(raiseAppCredentialReads([...reads(), ...secretAdded(at(-90))]));
    expect(row.severity).toBe("High");
    expect(row.description).toMatch(/\[new credential read: .*admin@example\.invalid/);
    expect(row.mitreTechniques).toContain("T1098.001");
  });

  it("joins a secret added to the application itself, which names the app id in the details", () => {
    const objectId = person(500); // the application's own object, which no Graph request names
    const details = (value: unknown) => ({
      activityDisplayName: "Update application – Certificates and secrets management ",
      additionalDetails: value,
    });
    const named = [
      { key: "User-Agent", value: "Synthetic" },
      { key: "AppId", value: APP },
    ];
    for (const value of [named, JSON.stringify(named)]) {
      const events = [...reads(), ...secretAdded(at(-3), objectId, details(value))];
      expect(wideRow(raiseAppCredentialReads(events)).severity).toBe("High");
    }
    const events = [...reads(), ...secretAdded(at(-3), objectId, details([{ key: "AppId", value: "x" }]))];
    expect(wideRow(raiseAppCredentialReads(events)).severity).toBe("Low");
  });

  it("is raised by a case merge, whichever file came first, and only once", () => {
    const events = [...secretAdded(at(-90)), ...reads()];
    const once = runTimelineChain(events, [], at(600));
    expect(wideRow(once).severity).toBe("High");
    const twice = wideRow(runTimelineChain(once, [], at(600)));
    expect(twice.description.match(/new credential read:/g)).toHaveLength(1);
    expect(mergeLoadAlways(wideRow(events))).toBe(true);
    expect(mergeTrigger(wideRow(once))).toBeNull();
  });

  it("stays as it is for an old secret, a later one, or another app's", () => {
    for (const add of [secretAdded(at(-60 * 30)), secretAdded(at(30)), secretAdded(at(-90), person(77))])
      expect(wideRow(raiseAppCredentialReads([...reads(), ...add])).severity).toBe("Low");
  });
});
