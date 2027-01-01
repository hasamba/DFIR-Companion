import { describe, expect, it } from "vitest";
import { piiSpans } from "../../src/analysis/ai/previewLeaksPii.js";
import { createAnonymizer } from "../../src/analysis/anonymize.js";
import { KNOWN, POLICY } from "../guardrails/anonymizerFuzzCases.js";

// #4441: a phone number written URL-encoded, with "+" as the query space, or with a slash after the
// area code went to the AI in clear.

const mask = (text: string, maskPublicIps = true) => {
  const a = createAnonymizer({ ...POLICY, maskPublicIps }, KNOWN);
  const out = a.apply(text);
  expect(a.restore(out)).toBe(text);
  return out;
};

describe("phone numbers with an encoded plus", () => {
  it.each([
    "%2B442079460958",
    "%2b442079460958",
    "%2B972505550100",
    "%2B44%2020%207946%200958",
    "%2B44+20+7946+0958",
    "%2B44-20-7946-0958",
    "%2B44.20.7946.0958",
    "%2B44%20(0)20%207946%200958",
    "%2B1%20555%20010%200123",
    "%2B1+555+010+0123",
    "%2B33.1.99.00.12.34",
    "%2B33%201%2099%2000%2012%2034",
  ])("masks %s whole", (n) => {
    expect(mask(`GET /send?phone=${n}&x=1`)).toBe("GET /send?phone=ANON_PHONE_1&x=1");
    expect(mask(`text=call%20${n}`, false)).toBe("text=call%20ANON_PHONE_1");
    expect(mask(`GET /send?to=${n} HTTP/1.1`)).toBe("GET /send?to=ANON_PHONE_1 HTTP/1.1");
  });

  it("leaves the next column of a web log outside the number", () => {
    const n = "%2B44%2020%207946%200958";
    expect(mask(`to=${n} 443 - 203.0.113.77`)).toBe("to=ANON_PHONE_1 443 - ANON_EXTIP_1");
    expect(mask("to=%2B44-20-7946-0958 200 512")).toBe("to=ANON_PHONE_1 200 512");
  });

  it("restores each spelling of the encoded plus as written, also from saved tokens", () => {
    const text = "a=%2B442079460958 b=%2b442079460958";
    const a = createAnonymizer(POLICY, KNOWN);
    const out = a.apply(text);
    expect(out).toBe("a=ANON_PHONE_1 b=ANON_PHONE_2");
    expect(a.restore(out)).toBe(text);
    const again = createAnonymizer(POLICY, KNOWN, a.pairs());
    expect(again.restore(again.apply(text))).toBe(text);
  });

  it.each([
    "t=2026-05-14T12%3A05%3A00%2B0200",
    "sig=abc%2B1234567890",
    "v=1.0.0%2B20130313144700",
    "x=%2B44.5",
    "x=%2B44-20&y=1",
    "q=10%2B20%2B30",
  ])("leaves %s alone", (text) => {
    expect(mask(text, false)).toBe(text);
  });

  it("marks an encoded number left in the masked text for the AI preview", () => {
    expect(piiSpans("to=%2B442079460958&x=1", "phone")).toEqual([{ start: 3, end: 18 }]);
  });
});

describe("phone numbers with + as the space in a query string", () => {
  it.each([
    "+44+20+7946+0958",
    "+972+50+555+0100",
    "+44+2079460958",
    "+44+(0)20+7946+0958",
    "+44(0)20+7946+0958",
    "+44-207946+0958",
    "+1+555+010+0123",
    "+33+1+99+00+12+34",
  ])("masks %s whole", (n) => {
    expect(mask(`GET /send?phone=${n}&x=1`)).toBe("GET /send?phone=ANON_PHONE_1&x=1");
  });

  it("keeps the words joined after the number", () => {
    expect(mask("to=+44+20+7946+0958+hello")).toBe("to=ANON_PHONE_1+hello");
    expect(mask("to=+442079460958+hello")).toBe("to=ANON_PHONE_1+hello");
    expect(mask("to=+44(0)20 7946 0958")).toBe("to=ANON_PHONE_1");
  });

  it.each([
    "q=+10+20+30",
    "q=+20+30+40+50",
    "q=+2026+05+14",
    "q=+44+14/05/2026",
    "q=x+44+20+7946",
    "total +20+30+40+50+60",
    "diff +44+20+7946+0958",
    "id=+4624+4625+4634",
  ])("leaves %s alone", (text) => {
    expect(mask(text, false)).toBe(text);
  });
});

describe("international numbers with a slash after the area code", () => {
  it.each([
    "+49 (0)30/5550100",
    "+49 30/5550100",
    "+49(0)30/5550100",
    "+43 1/5550100",
    "+49 30/555 01 00",
    "+49 30 / 5550100",
    "+49 (0)30 / 5550100",
  ])("masks %s whole", (n) => {
    expect(mask(`Tel ${n}`)).toBe("Tel ANON_PHONE_1");
    expect(mask(`Tel: ${n}.`)).toBe("Tel: ANON_PHONE_1.");
  });

  it.each([
    "+49 14/05/2026",
    "+7 2026/05/14",
    "+44 5/2026",
    "+12 3/4",
    "+49 30/5550100/logs",
    "+44 20/10.20.30",
    "GET /2026/05/14/ +0200",
    "path=/a/+49/5550100",
    "moved +200 100 / 300",
    "+49 30 / 5550100/logs",
    "+49 30 / 10.20.30",
    "to=%2B49%2030 / 5550100",
  ])("leaves %s alone", (text) => {
    expect(mask(text, false)).toBe(text);
  });

  it("does not take a date or a second number written after a slash", () => {
    expect(mask("+44 20 7946 0958 14/05/2026")).toBe("ANON_PHONE_1 14/05/2026");
    expect(mask("+44 20 7946 0958/0959")).toBe("ANON_PHONE_1/0959");
  });

  it("stays fast on long runs of the new shapes", () => {
    const started = Date.now();
    for (const run of ["%2B44%20", "%2B", "%20", "=+44+20", "=+44+(0)", "+49 30/", "=+1.", "%2B1+"])
      createAnonymizer(POLICY, KNOWN).apply(run.repeat(5000));
    createAnonymizer(POLICY, KNOWN).apply(`%2B${"4".repeat(50_000)}`);
    createAnonymizer(POLICY, KNOWN).apply(`=+${"4-".repeat(25_000)}`);
    expect(Date.now() - started).toBeLessThan(5000);
  });
});
