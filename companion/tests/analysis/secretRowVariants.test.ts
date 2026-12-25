import { describe, expect, it } from "vitest";
import { parseAppGateway } from "../../src/analysis/appGatewayImport.js";
import { parseCombinedLog } from "../../src/analysis/combinedLogImport.js";
import { createSecretRows, SECRET_ROWS_MAX } from "../../src/analysis/secretRowVariants.js";
import { secretSpillSignal } from "../../src/analysis/secretSpillRules.js";
import { MAX_ATTACK_VARIANTS } from "../../src/analysis/webRequestDecode.js";
import { parseSyslog } from "../../src/analysis/syslogImport.js";
import { accessRow, jsonl } from "../helpers/appGatewayFixtures.js";

// #4146: two different keys sent to one web address are two rows, up to a limit. Every key is assembled
// at runtime and worthless.

const aws = (n: number): string => ["AKIA", `EVIDENCEFORGE${"ABCDEFGHIJKL"[n]}AK`].join("");
const jwt = (n: number): string =>
  ["eyJhbGciOiJIUzI1NiJ9", `eyJzdWIiOiIx${n}${"a".repeat(8)}`, `q49IPRweqJIPujRX6DlF${n}`].join(".");
const PG = ["post", "gres"].join("");

interface Sent {
  minute: number;
  query: string;
  client?: string;
}
type Row = { severity: string; count?: number; description: string };
const time = (minute: number): string => String(minute).padStart(2, "0");

const apache = (sent: Sent[]): Row[] =>
  parseCombinedLog(
    sent
      .map(
        (s) =>
          `${s.client ?? "192.0.2.7"} - - [01/Mar/2026:08:${time(s.minute)}:00 +0000] "GET /cb?${s.query} HTTP/1.1" 200 12 "-" "Mozilla/5.0"`,
      )
      .join("\n"),
  ).events;
const iis = (sent: Sent[]): Row[] =>
  parseCombinedLog(
    [
      "#Software: Microsoft Internet Information Services 10.0",
      "#Version: 1.0",
      "#Date: 2026-03-01 08:00:00",
      "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken",
      ...sent.map(
        (s) =>
          `2026-03-01 08:${time(s.minute)}:00 192.0.2.10 GET /cb ${s.query} 443 - ${s.client ?? "192.0.2.7"} Mozilla/5.0 200 0 0 5`,
      ),
    ].join("\r\n"),
  ).events;
const gateway = (sent: Sent[]): Row[] =>
  parseAppGateway(
    jsonl(
      sent.map((s) =>
        accessRow(s.minute, {
          TimeGenerated: `2026-03-01T08:${time(s.minute)}:00Z`,
          RequestUri: "/cb",
          RequestQuery: s.query,
          ClientIp: s.client ?? "192.0.2.7",
        }),
      ),
    ),
  ).events;

const LOGS: [string, (sent: Sent[]) => Row[]][] = [
  ["an Apache or nginx log", apache],
  ["an IIS log", iis],
  ["an Azure Application Gateway log", gateway],
];
const LIMIT_WORDS = `more than ${SECRET_ROWS_MAX} different keys`;

describe.each(LOGS)("different keys in %s (#4146)", (_name, read) => {
  it("are one row each, and repeats of one key stay one row", () => {
    const rows = read([
      { minute: 1, query: `k=${aws(0)}` },
      { minute: 2, query: `k=${aws(1)}` },
      { minute: 3, query: `k=${aws(0)}&page=2` },
    ]);
    expect(rows).toHaveLength(2);
    expect(rows.every((r) => r.severity === "Medium")).toBe(true);
    expect(rows.find((r) => r.description.includes(aws(0)))?.count).toBe(2);
    expect(rows.find((r) => r.description.includes(aws(1)))?.count ?? 1).toBe(1);
  });

  it("share one row past the limit, which says so and loses no request", () => {
    const sent = Array.from({ length: SECRET_ROWS_MAX + 4 }, (_, i) => ({ minute: i, query: `k=${aws(i)}` }));
    const rows = read([...sent, { minute: 30, query: `k=${aws(1)}` }]);
    expect(rows).toHaveLength(SECRET_ROWS_MAX + 1);
    const shared = rows.filter((r) => r.description.includes(LIMIT_WORDS));
    expect(shared).toHaveLength(1);
    expect(shared[0].count).toBe(4);
    expect(rows.reduce((n, r) => n + (r.count ?? 1), 0)).toBe(sent.length + 1);
  });

  it("count single keys, not the ways a request can combine them", () => {
    const sets = [[0], [1], [2], [0, 1], [0, 2], [1, 2], [0, 1, 2], [3]];
    const rows = read(
      sets.map((set, i) => ({ minute: i, query: set.map((n) => `k${n}=${aws(n)}`).join("&") })),
    );
    expect(rows).toHaveLength(sets.length);
    expect(rows.some((r) => r.description.includes(LIMIT_WORDS))).toBe(false);
  });

  it("have a limit for each client", () => {
    const from = (client: string) =>
      Array.from({ length: SECRET_ROWS_MAX }, (_, i) => ({ minute: i, query: `k=${aws(i)}`, client }));
    const rows = read([...from("192.0.2.7"), ...from("192.0.2.8")]);
    expect(rows).toHaveLength(2 * SECRET_ROWS_MAX);
    expect(rows.some((r) => r.description.includes(LIMIT_WORDS))).toBe(false);
  });

  it("do not count sign-in tokens, which a web app changes all the time", () => {
    const rows = read([1, 2, 3].map((n) => ({ minute: n, query: `t=${jwt(n)}` })));
    expect(rows).toHaveLength(1);
    expect(rows[0].count).toBe(3);
  });
});

describe("an nginx log with a request time after each line (#4146)", () => {
  const read = (sent: { key: number; target?: string }[]): Row[] =>
    parseCombinedLog(
      sent
        .map(
          (s, i) =>
            `192.0.2.7 - - [01/Mar/2026:08:00:${time(i)} +0000] "GET /cb?${s.target ?? ""}k=${aws(s.key)} HTTP/1.1" 200 12 "-" "Mozilla/5.0" 0.${100 + i}`,
        )
        .join("\n"),
    ).events;

  it("keeps one row for a key and one shared row", () => {
    const keys = [0, 1, 2, 3, 4, 5, 6, 7, 0, 0];
    const rows = read(keys.map((key) => ({ key })));
    expect(rows).toHaveLength(SECRET_ROWS_MAX + 1);
    expect(rows.reduce((n, r) => n + (r.count ?? 1), 0)).toBe(keys.length);
    expect(rows.find((r) => r.description.includes(LIMIT_WORDS))?.count).toBe(3);
  });

  it("does not multiply the limit of attack rows on one page", () => {
    const sent = Array.from({ length: 6 * 40 }, (_, i) => ({
      key: i % 6,
      target: `id=1%27%20UNION%20SELECT%20${i}%20FROM%20users--&`,
    }));
    const rows = read(sent);
    expect(rows.length).toBeLessThanOrEqual(MAX_ATTACK_VARIANTS + SECRET_ROWS_MAX + 1);
    expect(rows.reduce((n, r) => n + (r.count ?? 1), 0)).toBe(sent.length);
  });
});

describe("the identity of a key (#4146)", () => {
  const keys = (text: string): string[] => secretSpillSignal(text)?.keys ?? [];

  it("is the same wherever and however often it is written, and never holds the key", () => {
    const [id] = keys(`a ${aws(0)}`);
    expect(keys(`GET /x?k=${aws(0)} ${aws(0)}`)).toEqual([id]);
    expect(id).toMatch(/^[0-9a-f]+$/);
    expect(keys(`b ${aws(1)}`)).not.toEqual([id]);
    expect(keys(`${aws(1)} ${aws(0)}`)).toEqual(keys(`${aws(0)} ${aws(1)}`));
    expect(keys(`${aws(1)} ${aws(0)}`)).toHaveLength(2);
  });

  // A password can be guessed from a digest of it, and a token changes all the time.
  it("leaves out tokens and passwords, also in a database address", () => {
    expect(secretSpillSignal(`${PG}://app:Fake-Pass1@db-01.example.test/x`)).toMatchObject({
      families: ["db_uri"],
      keys: [],
    });
    expect(keys(`t=${jwt(1)}`)).toEqual([]);
    expect(keys("password=EvidenceForgeFake0Yl4!")).toEqual([]);
  });
});

describe("a gateway file read in batches (#4146)", () => {
  it("has one limit for the whole file", () => {
    const secretRows = createSecretRows();
    const batch = (from: number) =>
      parseAppGateway(
        jsonl(
          Array.from({ length: SECRET_ROWS_MAX }, (_, i) =>
            accessRow(from + i, { RequestUri: "/cb", RequestQuery: `k=${aws(from + i)}` }),
          ),
        ),
        { secretRows, rowsOnly: true, aggregate: false },
      ).mapped ?? [];
    const rows = [...batch(0), ...batch(SECRET_ROWS_MAX)];
    expect(new Set(rows.map((r) => r.aggKey)).size).toBe(SECRET_ROWS_MAX + 1);
  });
});

describe("syslog (#4146)", () => {
  it("keeps two keys of one program apart", () => {
    const line = (n: number) => `<14>Mar  1 08:0${n}:00 app01 deploy[311]: using ${aws(n)}`;
    expect(parseSyslog([line(0), line(1), line(0)].join("\n")).events).toHaveLength(2);
  });
});
