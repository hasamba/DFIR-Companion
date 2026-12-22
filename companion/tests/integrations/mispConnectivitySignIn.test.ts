import { describe, expect, it } from "vitest";
import {
  mispPingBodyMessage,
  mispPingStatusMessage,
  mispTransportMessage,
} from "../../src/integrations/misp/mispConnectivity.js";

// #4033: DFIR_MISP_URL may hold a sign-in. These messages name the address, so they must drop it.
const PASSWORDS = ["fake-pass-example", "12#34-fake-example", "a/b-fake-example", "a?b-fake-example"];
const PATH = "misp.example.test/servers/getVersion";
const coded = (code: string): Error => Object.assign(new Error("fetch failed"), { cause: { code } });

describe("MISP connectivity messages and a sign-in in the address (#4033)", () => {
  it.each(PASSWORDS)("names the address without the sign-in (%s)", (password) => {
    const url = `https://svc:${password}@${PATH}`;
    const messages = [
      ...["ECONNREFUSED", "ENOTFOUND", "ETIMEDOUT", "EPROTO", "CERT_HAS_EXPIRED"].map((c) =>
        mispTransportMessage(coded(c), url),
      ),
      mispPingStatusMessage(404, url),
      mispPingStatusMessage(503, url),
      mispPingBodyMessage(url, new Error("Unexpected token '<'")),
    ];
    for (const m of messages) {
      expect(m).toContain(`https://${PATH}`);
      expect(m).not.toContain("fake");
      expect(m).not.toContain("svc");
    }
  });

  it("redacts the sign-in in an original error it quotes", () => {
    const url = `https://svc:fake-pass-example@${PATH}`;
    const err = new Error(`Request cannot be constructed from a URL that includes credentials: ${url}`);
    expect(mispTransportMessage(err, url)).not.toContain("fake-pass-example");
  });

  it("leaves an address with no sign-in as it is", () => {
    expect(mispPingStatusMessage(503, `https://${PATH}`)).toBe(
      `MISP connectivity check failed: HTTP 503 from https://${PATH}`,
    );
  });
});
