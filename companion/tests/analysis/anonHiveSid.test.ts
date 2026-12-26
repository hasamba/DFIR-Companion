import { describe, it, expect } from "vitest";
import {
  createAnonymizer,
  type AnonPolicy,
  type CustomEntity,
  type KnownEntities,
} from "../../src/analysis/anonymize.js";

// #4253: an account SID that is a path segment behind a short root (`HKU\<SID>\Software`,
// `C:\$Recycle.Bin\<SID>\…`). The account pass read `HKU\S-1-5-21-a-b-c` as DOMAIN\user, so the SID
// pass never saw the SID and its last number went to the AI in clear. The piece was saved to the case
// as well, and on a later call it cut other SIDs apart. Synthetic values only.

const policy: AnonPolicy = {
  enabled: true,
  redactSecrets: true,
  maskPublicIps: false,
  categories: {
    IP: true,
    EMAIL: true,
    USER: true,
    HOST: true,
    DOMAIN: true,
    PATH: true,
    CMD: true,
    REG: true,
    CARD: true,
    PHONE: true,
    NATID: true,
  },
};
const anonymizer = (custom: CustomEntity[] = []) => {
  const known: KnownEntities = { hosts: ["SRV-DEMO"], accounts: [], internalDomains: [], custom };
  return createAnonymizer(policy, known);
};

const DOMAIN_SID = "S-1-5-21-1111111111-2222222222-3333333333-1001";
const ENTRA_SID = "S-1-12-1-1444444444-1255555555-2666666666-3777777777";

/** The numbers of the SID that identify the user or the domain, as they would read in clear. */
const numbersOf = (sid: string) => sid.split("-").slice(4);
function expectNoNumber(out: string, sid: string) {
  for (const n of numbersOf(sid)) expect(out).not.toContain(n);
}

const SHAPES: Array<[string, (sid: string) => string]> = [
  ["a user hive path", (s) => `SetValue HKU\\${s}\\Software\\Demo`],
  ["a user classes hive path", (s) => `SetValue HKU\\${s}_Classes\\CLSID\\Demo`],
  ["a user hive at the end of the text", (s) => `hive loaded HKU\\${s}`],
  ["a lower-case hive path", (s) => `setvalue hku\\${s.toLowerCase()}\\software`],
  ["a Recycle Bin path", (s) => `C:\\$Recycle.Bin\\${s}\\$RDEMO01.exe`],
  ["a hive path with doubled backslashes", (s) => `{"k":"HKU\\\\${s}\\\\Software"}`],
  [
    "a Recycle Bin path with doubled backslashes",
    (s) => `{"p":"C:\\\\$Recycle.Bin\\\\${s}\\\\$RDEMO01.exe"}`,
  ],
];

describe.each([
  ["domain", DOMAIN_SID],
  ["Entra", ENTRA_SID],
])("#4253 a %s account SID as a path segment", (_form, sid) => {
  it.each(SHAPES)("masks the whole SID as one token in %s", (_label, shape) => {
    const a = anonymizer();
    const input = shape(sid);
    const out = a.apply(input);
    const plain = a.apply(`profile ${sid} loaded`);
    const token = /ANON_REG_\d+/.exec(plain)?.[0] ?? "";
    expect(plain).toBe(`profile ${token} loaded`);
    expect(out).toBe(shape("<sid>").replace(/<sid>/, token));
    expectNoNumber(out, sid);
    expect(a.restore(out)).toBe(input);
  });

  it.each([
    ["a system hive", "HKU\\S-1-5-18\\Software"],
    ["a Recycle Bin path", `C:\\$Recycle.Bin\\${sid}\\$RDEMO01.exe`],
    ["a user hive", `HKU\\${sid}\\Software`],
  ])("a second call with the values saved from %s leaves no number", (_label, first) => {
    const one = anonymizer();
    one.apply(first);
    const two = anonymizer(one.discoveries());
    for (const [, shape] of SHAPES) {
      const input = shape(sid);
      const out = two.apply(input);
      expectNoNumber(out, sid);
      expect(two.restore(out).toLowerCase()).toBe(input.toLowerCase());
    }
    expectNoNumber(two.apply(`profile ${sid} loaded`), sid);
  });

  it("keeps an account with the SID glued to its user half as an account and a SID", () => {
    const a = anonymizer();
    const input = `logon CORP\\demo-a-${sid} ok`;
    const out = a.apply(input);
    expect(out).toMatch(/^logon ANON_DOMAIN_\d+\\ANON_USER_\d+-ANON_REG_\d+ ok$/);
    expect(a.restore(out)).toBe(input);
  });
});

describe("#4253 what the account pass still does", () => {
  it.each(["S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-80-1111111111-2222222222"])(
    "leaves the well-known SID %s readable and saves nothing",
    (sid) => {
      for (const input of [`HKU\\${sid}\\Software`, `HKU\\${sid}`, `HKU\\\\${sid}\\\\Software`]) {
        const a = anonymizer();
        expect(a.apply(input)).toBe(input);
        expect(a.discoveries()).toEqual([]);
      }
    },
  );

  it("still masks a plain account, and one whose name starts like a SID", () => {
    const a = anonymizer();
    expect(a.apply("logon CORP\\demo-a ok")).toMatch(/^logon ANON_DOMAIN_\d+\\ANON_USER_\d+ ok$/);
    expect(a.apply("logon CORP\\s-1-demo ok")).toMatch(/^logon ANON_DOMAIN_\d+\\ANON_USER_\d+ ok$/);
  });

  it("still masks an incomplete domain SID behind a root", () => {
    const out = anonymizer().apply("HKU\\S-1-5-21-1111111111-2222222222-3333333333 seen");
    expect(out).toMatch(/^ANON_USER_\d+ seen$/);
  });
});
