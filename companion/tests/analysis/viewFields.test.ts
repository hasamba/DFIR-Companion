import { describe, expect, it } from "vitest";
import { renderEventLine, renderTaggedEventLine } from "../../src/analysis/ai/eventLine.js";
import { superRow } from "../../src/analysis/ai/watson/superTimelineSearch.js";
import { withAttackerRaise } from "../../src/analysis/attackerAddressRaise.js";
import { parseCiscoAsaLog } from "../../src/analysis/ciscoAsaImport.js";
import { correlateEvents as correlate } from "../../src/analysis/correlate.js";
import { aggregateEvents } from "../../src/analysis/siemImport.js";
import { parseFortigateLog } from "../../src/analysis/fortigateImport.js";
import { parseM365Audit } from "../../src/analysis/m365Import.js";
import { parseOktaSystemLog } from "../../src/analysis/oktaImport.js";
import { parsePanosLog } from "../../src/analysis/panosImport.js";
import { deltaSchema, stripAiExtractedFrom } from "../../src/analysis/responseSchema.js";
import { eventMatchesSearch } from "../../src/analysis/searchFilter.js";
import { createAnonymizer, deriveKnownEntities } from "../../src/analysis/anonymize.js";
import { applyAnonDeep, redactedExportPolicy } from "../../src/analysis/redactedExport.js";
import { upsertForensicEvents } from "../../src/analysis/stateMerge.js";
import { dedupeAppend } from "../../src/analysis/superTimeline.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { viewFieldsOf } from "../../src/analysis/viewFields.js";

const forti = (action: string): string =>
  `date=2026-01-05 time=10:00:00 devname="ACME-FW01" logid="0000000013" type="traffic" subtype="forward" ` +
  `srcip=198.51.100.7 srcport=50000 dstip=192.0.2.10 dstport=3389 proto=6 action="${action}"`;

const PANOS =
  "<14>Jan  5 10:00:00 ACME-FW01 1,2026/01/05 10:00:00,001,TRAFFIC,end,1,2026/01/05 10:00:00," +
  "198.51.100.7,192.0.2.10,0.0.0.0,0.0.0.0,rule1,alice,,ssl,vsys1,trust,untrust,ae1,ae2,fwd," +
  "2026/01/05 10:00:00,1,1,50000,3389,0,0,0x0,tcp,deny,0,0,0,0";

const ASA =
  "<166>Jan  5 10:00:00 ACME-FW01 %ASA-4-106023: Deny tcp src outside:198.51.100.7/50000 " +
  "dst inside:192.0.2.10/3389 by access-group";

const ENTRA = JSON.stringify([
  {
    id: "1",
    createdDateTime: "2026-01-05T10:00:00Z",
    userPrincipalName: "alice@acme.example",
    appDisplayName: "Demo Portal",
    ipAddress: "198.51.100.7",
    status: { errorCode: 0 },
  },
]);

const OKTA = JSON.stringify([
  {
    uuid: "u1",
    eventType: "user.session.start",
    published: "2026-01-05T10:00:00Z",
    actor: { alternateId: "bob@acme.example" },
    client: { ipAddress: "198.51.100.7" },
    outcome: { result: "SUCCESS" },
    target: [{ type: "AppInstance", displayName: "Demo App" }],
  },
]);

const ev = (p: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id: "e1",
  timestamp: "2026-01-05T10:00:00Z",
  description: "FortiGate traffic deny @ ACME-FW01",
  severity: "Low",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: "ACME-FW01",
  srcIp: "198.51.100.7",
  dstIp: "192.0.2.10",
  port: 3389,
  ...p,
});
const marks = { protocol: "ZZPROTO", action: "zzaction", user: "mallory", sourceAddress: "203.0.113.77" };

describe("importers write the column values (#4389)", () => {
  it("firewalls write protocol and action", () => {
    expect(parseFortigateLog(forti("deny")).events[0].viewFields).toEqual({
      protocol: "TCP",
      action: "deny",
    });
    expect(parsePanosLog(PANOS).events[0].viewFields).toEqual({ protocol: "TCP", action: "deny" });
    const parsed = parseCiscoAsaLog(ASA, { assumeYear: 2026 });
    expect(parsed.events[0].viewFields).toEqual({ protocol: "TCP", action: "deny" });
  });

  it("Entra writes the application; Okta writes user, address and application", () => {
    expect(parseM365Audit(ENTRA).events[0].viewFields).toEqual({ application: "Demo Portal" });
    expect(parseOktaSystemLog(OKTA).events[0].viewFields).toEqual({
      application: "Demo App",
      user: "bob@acme.example",
      sourceAddress: "198.51.100.7",
    });
  });

  it("survives a protocol that names an object property, and keeps the grade", () => {
    const grade = (e: { severity: string }) => e.severity;
    for (const proto of ["constructor", "__proto__", "toString", "hasOwnProperty"]) {
      const out = parseFortigateLog(forti("deny").replace("proto=6", `proto=${proto}`)).events;
      expect(out.map(grade)).toEqual(parseFortigateLog(forti("deny")).events.map(grade));
      expect(out[0].viewFields?.protocol).toBe(proto.toUpperCase());
      const panos = parsePanosLog(PANOS.replace(",tcp,", `,${proto},`)).events;
      expect(panos.map(grade)).toEqual(parsePanosLog(PANOS).events.map(grade));
    }
  });

  it("survives a number or an object where a text value belongs", () => {
    expect(() => parseM365Audit(ENTRA.replace('"Demo Portal"', "5"))).not.toThrow();
    const okta = OKTA.replace('"bob@acme.example"', "{}").replace('"198.51.100.7"', "5");
    expect(parseOktaSystemLog(okta).events).toHaveLength(1);
  });

  it("bounds a value and writes nothing for a blank one", () => {
    expect(viewFieldsOf({ action: " ", user: undefined })).toEqual({});
    expect(viewFieldsOf({ action: `a\nb${"x".repeat(300)}` }).viewFields?.action).toHaveLength(200);
  });
});

describe("the importers' grade, text and time are what they were (#4389)", () => {
  const shown = (events: { severity: string; description: string; timestamp: string }[]) =>
    events.map((e) => [e.severity, e.timestamp, e.description]);

  it("for each importer that writes a column value", () => {
    const rows = {
      forti: shown(parseFortigateLog(forti("deny")).events),
      panos: shown(parsePanosLog(PANOS).events),
      asa: shown(parseCiscoAsaLog(ASA, { assumeYear: 2026 }).events),
      entra: shown(parseM365Audit(ENTRA).events),
      okta: shown(parseOktaSystemLog(OKTA).events),
    };
    expect(rows).toMatchInlineSnapshot(`
      {
        "asa": [
          [
            "Low",
            "2026-01-05T10:00:00.000Z",
            "ASA: Denied TCP connection 198.51.100.7:50000 → 192.0.2.10:3389 @ ACME-FW01",
          ],
        ],
        "entra": [
          [
            "Info",
            "2026-01-05T10:00:00Z",
            "Entra sign-in: alice@acme.example from 198.51.100.7 via Demo Portal",
          ],
        ],
        "forti": [
          [
            "Low",
            "2026-01-05T10:00:00.000Z",
            "FortiGate traffic proto 6 198.51.100.7:50000 → 192.0.2.10:3389 deny @ ACME-FW01",
          ],
        ],
        "okta": [
          [
            "Info",
            "2026-01-05T10:00:00Z",
            "Okta user.session.start by bob@acme.example → Demo App from 198.51.100.7",
          ],
        ],
        "panos": [
          [
            "Low",
            "2026-01-05T10:00:00.000Z",
            "PAN-OS traffic ssl 198.51.100.7:50000 → 192.0.2.10:3389 deny rule rule1 user alice (sent 0b, received 0b) @ ACME-FW01",
          ],
        ],
      }
    `);
  });
});

describe("the column values change nothing else (#4389)", () => {
  const without = <T extends { viewFields?: unknown }>({ viewFields: _v, ...rest }: T) => rest;

  it("aggregation keeps the grade, key and count, and follows the shown row", () => {
    const mapped = (p: object) => ({
      timestamp: "2026-01-05T10:00:00Z",
      description: "deny",
      severity: "Low" as const,
      mitre: [],
      aggKey: "k",
      ...p,
    });
    const plain = aggregateEvents([mapped({}), mapped({})]).events;
    const seen = aggregateEvents([mapped({ viewFields: marks }), mapped({})]).events;
    expect(seen.map(without)).toEqual(plain);
    expect(seen[0].viewFields).toEqual(marks);
  });

  it("merge and correlation give the same rows, with the value kept on the shown row", () => {
    // A stored event is a wider type than a delta event; the fields under test are in both.
    const asDelta = (e: ForensicEvent) =>
      ({ forensicEvents: [e] }) as unknown as Parameters<typeof upsertForensicEvents>[1];
    const merge = (incoming: ForensicEvent) => {
      const timeline: ForensicEvent[] = [];
      for (const e of [incoming, incoming])
        upsertForensicEvents(timeline, asDelta(e), {
          sourceScreenshots: [],
          timestamp: "2026-01-05T11:00:00Z",
          changeSource: "test",
        });
      return timeline;
    };
    const merged = merge(ev({ viewFields: marks }));
    expect(merged.map(without)).toEqual(merge(ev()));
    expect(merged[0].viewFields).toEqual(marks);
    const pair = (v: Partial<ForensicEvent>) => [
      ev({ id: "a", sources: ["FortiGate"], ...v }),
      ev({ id: "b", sources: ["Zeek"] }),
    ];
    // The one with the higher grade is the row a merged group shows.
    const shown = { severity: "High" as const };
    const joined = correlate(pair({ ...shown, viewFields: marks }));
    const bare = correlate(pair(shown));
    expect(joined).toHaveLength(1);
    expect(joined.map(without)).toEqual(bare.map(without));
    expect(joined[0].viewFields).toEqual(marks);
  });

  it("the super-timeline's content key and the attacker-address raise ignore them", () => {
    expect(dedupeAppend([ev()], [ev({ id: "e2", viewFields: marks })])).toHaveLength(1);
    const raise = (e: ForensicEvent) => withAttackerRaise(e, new Set(["198.51.100.7"])).severity;
    const denied = ev({ viewFields: { action: "deny" } });
    expect(raise(denied)).toBe(raise(ev()));
  });

  it("no prompt row, and no text search, reads them", () => {
    const row = ev({ viewFields: marks });
    for (const render of [renderEventLine, renderTaggedEventLine, superRow]) {
      expect(render(row)).toBe(render(ev()));
      expect(render(row)).not.toMatch(/mallory|203\.0\.113\.77|ZZPROTO|zzaction/);
    }
    expect(eventMatchesSearch(row, "mallory")).toBe(false);
  });

  it("a delta keeps them through the schema, and a model's delta loses them", () => {
    const delta = deltaSchema.parse({
      findings: [],
      iocs: [],
      mitreTechniques: [],
      forensicEvents: [ev({ viewFields: marks })],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "",
      summary: "",
    });
    expect(delta.forensicEvents?.[0].viewFields).toEqual(marks);
    expect(stripAiExtractedFrom(delta).forensicEvents?.[0]).not.toHaveProperty("viewFields");
  });

  it("the redacted export masks an identity value here as it does in the existing fields", () => {
    const user = "bob@acme.example";
    const row = ev({
      description: `Okta user.session.start by ${user} from 198.51.100.7`,
      canonical: { account: { name: user } } as never,
      viewFields: { user, sourceAddress: "198.51.100.7" },
    });
    const anon = createAnonymizer(
      redactedExportPolicy(),
      deriveKnownEntities({ forensicTimeline: [row], findings: [], iocs: [] } as never),
    );
    const out = applyAnonDeep(row, (v) => anon.apply(v));
    expect(out.viewFields?.user).toBe(out.canonical?.account?.name);
    expect(out.viewFields?.user).not.toBe(user);
    expect(out.viewFields?.sourceAddress).toBe(out.srcIp);
  });
});
