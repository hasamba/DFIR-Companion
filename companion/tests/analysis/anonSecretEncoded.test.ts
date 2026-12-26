import { describe, expect, it } from "vitest";
import { redactSecretText, SECRET_PLACEHOLDER as PH } from "../../src/analysis/anonSecrets.js";
import { parseAppGateway } from "../../src/analysis/appGatewayImport.js";
import { parseCombinedLog } from "../../src/analysis/combinedLogImport.js";
import { accessRow, jsonl } from "../helpers/appGatewayFixtures.js";
import { expectLinearScan } from "../helpers/growth.js";
import { masked } from "./cutMaskingFixtures.js";

// #4256: a web request holds the command as it was sent, and only the decoded copy lost its password.
// Every value is made up.

/** Reads the same encoded and not. */
const PLAIN = ["Winter", "2031x"].join("");
/** Holds signs that a request must encode. */
const SIGNS = ["Win!ter", "+#20", "31$"].join("");
const VENDOR_KEY = ["AKIA", "Q7RTY2UXW6LK4VB5"].join("");

const enc = encodeURIComponent;
const plus = (s: string): string => enc(s).replace(/%20/g, "+");
const twice = (s: string): string => enc(enc(s));

const COMMANDS: readonly (readonly [string, (value: string) => string])[] = [
  ["net user", (v) => `net user svcweb ${v} /add`],
  ["SQL Server", (v) => `CREATE LOGIN svcweb WITH PASSWORD = '${v}'--`],
  ["SQL Server, N", (v) => `1;CREATE LOGIN svcweb WITH PASSWORD=N'${v}'`],
  ["MySQL statement", (v) => `1;CREATE USER svcweb IDENTIFIED BY '${v}'`],
  ["mysql -p", (v) => `mysql -uroot -p${v} shop`],
  ["mysql --password", (v) => `mysql --password=${v} -e x`],
  ["curl -u", (v) => `curl -u svcweb:${v} http://srv01/`],
  ["net use", (v) => `net use \\\\srv01\\c$ ${v} /user:svcweb`], // #4265
];

const request = (value: string): string => `GET /s.aspx?cmd=${value}&x=1 (512b) (ua Mozilla/5.0)`;

describe("a password inside an encoded request value (#4256)", () => {
  describe.each(COMMANDS)("%s", (_name, command) => {
    it.each([
      ["%20", enc],
      ["+", plus],
      ["encoded twice", twice],
    ])("hides only the password, %s", (_form, encode) => {
      for (const value of [PLAIN, SIGNS]) {
        const sent = request(encode(command(value)));
        const [head, tail] = encode(command("SPLIT")).split("SPLIT");
        const out = redactSecretText(sent);
        expect(out).toBe(request(`${head}${PH}${tail}`));
        expect(redactSecretText(out)).toBe(out);
      }
    });
  });

  it("the AI still reads what the request ran", () => {
    const out = masked(request(enc(`net user svcweb ${PLAIN} /add`)));
    expect(out).not.toContain(PLAIN);
    expect(out).toContain("GET /s.aspx?cmd=net%20user%20svcweb%20");
    expect(out).toContain("%20%2Fadd&x=1");
  });

  it("keeps nothing of a value that was hidden whole before (guard)", () => {
    expect(redactSecretText(`/a?token=${VENDOR_KEY}%21tail&x=1`)).toBe(`/a?token=${PH}&x=1`);
    expect(redactSecretText("/a?password=ab%26cdefgh&x=1")).toBe(`/a?password=${PH}&x=1`);
    expect(redactSecretText(`/a?X-Amz-Credential=${VENDOR_KEY}%2F20310101%2Fus&x=1`)).toBe(
      `/a?X-Amz-Credential=${PH}&x=1`,
    );
  });

  it.each([
    "GET /search?q=net+user+guide&x=1",
    "GET /a?q=a%20b%26c&t=1%2B2",
    "GET /s?q=how+to+create+user+in+sql&p=2",
    "GET /s?q=identified+by+the+team",
    "GET /l?next=%2Fhome%3Fa%3D1%26b%3D2",
    "GET /x?data=QUJD+REVG/abc==&n=%C3%A9",
    "GET /x?a=%zz+%2&b=%",
  ])("leaves %j as it is", (text) => {
    expect(redactSecretText(text)).toBe(text);
  });
});

describe("rows of the web importers (#4256)", () => {
  const cmd = enc(`net user svcweb ${PLAIN} /add`);

  it("an Apache row hides both copies of the password", () => {
    const line = `203.0.113.5 - - [01/Mar/2031:08:00:00 +0000] "GET /s.php?cmd=${cmd} HTTP/1.1" 200 512 "-" "Mozilla/5.0"`;
    const [event] = parseCombinedLog(line).events;
    expect(event.description).toContain(PLAIN);
    expect(masked(event.description)).not.toContain(PLAIN);
    expect(masked(event.description)).toContain("net%20user%20svcweb%20");
  });

  it.each(["GET", "POST"])("an IIS %s row", (method) => {
    const log = [
      "#Software: Microsoft Internet Information Services 10.0",
      "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip sc-status",
      `2031-03-01 08:00:00 192.0.2.10 ${method} /s.aspx cmd=${cmd.replace(/%20/g, "+")} 443 203.0.113.5 200`,
    ].join("\r\n");
    const [event] = parseCombinedLog(log).events;
    expect(event.description).toContain(PLAIN);
    expect(masked(event.description)).not.toContain(PLAIN);
  });

  it("an Application Gateway row, which holds only the copy as sent", () => {
    const [event] = parseAppGateway(jsonl([accessRow(1, { RequestQuery: `cmd=${cmd}` })]), {
      aggregate: false,
    }).events;
    expect(event.description).toContain(PLAIN);
    expect(masked(event.description)).not.toContain(PLAIN);
    expect(masked(event.description)).toContain("net%20user%20svcweb%20");
  });
});

describe("encoded values in linear time (#4256)", () => {
  it.each([
    ["values", "&a=net%20user%20b%20c"],
    ["encoded spaces in one value", "%20"],
    ["percent signs", "%25"],
    ["commands in one value", "net+user+a+b1+"],
    ["equal signs", "&a="],
  ])("repeated %s", (_name, unit) => {
    expectLinearScan(`encoded: ${unit}`, (n) => redactSecretText(`/x?q=${unit.repeat(n)}`), 500);
  });
});
