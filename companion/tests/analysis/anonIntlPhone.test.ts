import { describe, expect, it } from "vitest";
import { createAnonymizer } from "../../src/analysis/anonymize.js";
import { piiSpans } from "../../src/analysis/ai/previewLeaksPii.js";
import { KNOWN, POLICY } from "../guardrails/anonymizerFuzzCases.js";

// #4435: an international number written with separators went to the AI in clear.

const mask = (text: string, maskPublicIps = true) => {
  const a = createAnonymizer({ ...POLICY, maskPublicIps }, KNOWN);
  const out = a.apply(text);
  expect(a.restore(out)).toBe(text);
  return out;
};

describe("international phone numbers written with separators", () => {
  it.each([
    "+44 20 7946 0958",
    "+49-30-5550-0100",
    "+972-52-123-4567",
    "+972 52 1234567",
    "+44 2079460958",
    "+44.2079460958",
    "+354.5551234",
    "+44.20.7946.0958",
    "+33 1 23 45 67 89",
    "+33.1.23.45.67.89",
    "+44 (0)20 7946 0958",
    "+44(0)20 7946 0958",
    "+972 (0)52-123-4567",
    "+7 (495) 123-45-67",
    "+1 555 010 0123",
    "+1-555-010-0123",
    "+1 (555) 010-0123",
    "+1.5555550100",
    "+61 412 345 678",
    "+91 98765 43210",
  ])("masks %s whole", (n) => {
    expect(mask(`call ${n} to pay`)).toBe("call ANON_PHONE_1 to pay");
    expect(mask(`Tel:${n}.`)).toBe("Tel:ANON_PHONE_1.");
    expect(mask(`"${n}"`, false)).toBe('"ANON_PHONE_1"');
  });

  it.each([
    "14/May/2026:12:05:00 +0000] 200 524",
    "Thu, 14 May 2026 12:05:00 +0200 2026 4624",
    "12:05:00 +1000 2026 4624 4625",
    "2026-05-14T12:05:00+00:00 4624 4625",
    "offset +0530 10 20 30 40",
    "kernel32.dll+44 20 7946 0958",
    "version 1.0.0+20 130313 144700",
    "diff +10 20 30 40 50",
    "@@ -12,7 +12 345 678 901",
    "+1 4624 4625 4634 4648",
    "+7 2026-05-14 12",
    "+42 2026-05-14",
    "+61 12:05:00 4624",
    "delta +0.000123456 s",
    "took +1.234567 s",
    "+44 20 794",
    "[  +12.123456] usb 1-1: new device",
    "[  +123.123456] eth0 up",
    "clock +3.14159265",
    "col +44\t20\t7946\t0958",
    "+44\n20 7946 0958",
  ])("leaves %s alone", (text) => {
    expect(mask(text, false)).toBe(text);
  });

  it("reads the address after a plus as an address, not a phone", () => {
    expect(mask("route +203.0.113.77 up")).toBe("route +ANON_EXTIP_1 up");
    expect(mask("+192.168.100.200")).toBe("+ANON_IP_1");
  });

  it("does not take a time, a date or an address that follows the number", () => {
    const n = "+44 20 7946 0958";
    expect(mask(`${n} 12:05:00`)).toBe("ANON_PHONE_1 12:05:00");
    expect(mask(`${n} 2026-05-14`)).toBe("ANON_PHONE_1 2026-05-14");
    expect(mask(`${n} 14/05/2026`)).toBe("ANON_PHONE_1 14/05/2026");
    expect(mask(`${n} 10.20.30.40`)).toBe("ANON_PHONE_1 ANON_IP_1");
    expect(mask(`${n}:443`)).toBe("ANON_PHONE_1:443");
    expect(mask(`${n}-10.20.30.40`)).toBe("ANON_PHONE_1-ANON_IP_1");
  });

  it("drops the numbers of a column past fifteen digits, and never the number itself", () => {
    expect(mask("+44 20 7946 0958 4624 4625 4634")).toBe("ANON_PHONE_1 4624 4625 4634");
    expect(mask("+44 20 7946 09581234")).toBe("ANON_PHONE_1");
  });

  it("takes digits glued after the number, so the token restores", () => {
    expect(mask("+44 20 7946 09584111111111111111")).toBe("ANON_PHONE_1");
    expect(mask("+1 555 010 01234111111111111111")).toBe("ANON_PHONE_1");
  });

  it("masks a number in front of an e-mail domain or a glued identity", () => {
    expect(mask("+44 20 7946 0958@acme.example")).not.toMatch(/7946|0958/);
    expect(mask("alice@acme.example+44 20 7946 0958")).not.toMatch(/7946|0958/);
    expect(mask("10.20.30.40:443+44 20 7946 0958")).not.toMatch(/7946|0958/);
  });

  it("marks a separated number left in the masked text for the AI preview", () => {
    expect(piiSpans("call +44 20 7946 0958 now", "phone")).toEqual([{ start: 5, end: 21 }]);
  });

  it("stays fast on long runs of groups and separators", () => {
    const started = Date.now();
    for (const run of ["+1 2 3 ", "+44 20 ", "+44 (0)", "+ - . ", "44.44."])
      createAnonymizer(POLICY, KNOWN).apply(run.repeat(5000));
    expect(Date.now() - started).toBeLessThan(5000);
  });
});
