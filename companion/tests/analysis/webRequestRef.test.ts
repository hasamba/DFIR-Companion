import { describe, expect, it } from "vitest";
import {
  agwRequestRef,
  iisRequestRef,
  normalizeRequestId,
  serverKey,
} from "../../src/analysis/webRequestRef.js";
import { agwFields } from "../../src/analysis/appGatewayRecord.js";
import { readIisLog } from "../../src/analysis/iisLogRead.js";
import {
  BACKEND,
  dashed,
  gatewayRecords,
  idOf,
  iisLog,
  type IisOptions,
} from "../helpers/webTransferFixtures.js";

const iisRef = (opts: IisOptions, req = {}) =>
  iisRequestRef(readIisLog(iisLog([{ n: 1, at: 0, ...req }], opts)).requests[0]);
const agwRef = (over: Record<string, unknown>) =>
  agwRequestRef(agwFields({ ...gatewayRecords([{ n: 1, at: 0 }])[0], ...over }));

// protects=one ID reads the same from both logs; fails_when=dashes or case keep a pair apart, or a value
// that is no 32-digit ID is used; no_claim=that the ID is unique in the log.
describe("the request ID (#4172)", () => {
  it("drops dashes and case, and takes only 32 hex digits", () => {
    expect(normalizeRequestId(dashed(idOf(7)).toUpperCase())).toBe(idOf(7));
    for (const bad of ["", "-", idOf(7).slice(1), `${idOf(7)}0`, "z".repeat(32), "-".repeat(32)])
      expect(normalizeRequestId(bad)).toBeUndefined();
  });

  it("writes a server address one way", () => {
    expect(serverKey("10.0.1.4", "0080")).toBeUndefined();
    expect(serverKey("10.0.1.4", "80")).toBe("10.0.1.4:80");
    expect(serverKey("[2001:DB8:0:0::4]", "443")).toBe("2001:db8::4:443");
    expect(serverKey("2001:db8::4", "443")).toBe("2001:db8::4:443");
    for (const [a, p] of [
      ["web01", "80"],
      ["", "80"],
      ["10.0.1.4", ""],
      ["10.0.1.4", "0"],
      ["10.0.1.4", "70000"],
    ])
      expect(serverKey(a, p)).toBeUndefined();
  });
});

// protects=the gateway's own ID and the server that answered; fails_when=an earlier try's server is used;
// no_claim=how Azure orders the list beyond "the last one answered".
describe("a gateway record's reference (#4172)", () => {
  it("is the transaction ID and the last server routed to", () => {
    expect(agwRef({})).toEqual({ id: idOf(1), server: `${BACKEND}:80` });
    expect(agwRef({ ServerRouted: "10.0.1.9:80, 10.0.1.4:80" })?.server).toBe("10.0.1.4:80");
    expect(agwRef({ TransactionId: dashed(idOf(1)) })?.id).toBe(idOf(1));
    expect(agwRef({ ServerRouted: "" })).toEqual({ id: idOf(1) });
    expect(agwRef({ TransactionId: "" })).toBeUndefined();
  });
});

// protects=which IIS column is read as the ID; fails_when=a standard column, a cookie or one of two
// candidates is used, or a present standard-name column is overruled; no_claim=that the site set it up.
describe("an IIS request's reference (#4172)", () => {
  it("reads the header's own column, in both spellings", () => {
    for (const column of ["x-appgw-trace-id", "cs(X-AppGW-Trace-Id)"])
      expect(iisRef({ column })).toEqual({ id: idOf(1), server: `${BACKEND}:80` });
  });

  it("else the only custom column that holds an ID", () => {
    expect(iisRef({ column: "X-Trace-Id" })?.id).toBe(idOf(1));
    expect(iisRef({ column: "X-Trace-Id", extra: { "X-Other": () => "abc" } })?.id).toBe(idOf(1));
  });

  it("gives none for two candidates, a missing column or a value that is no ID", () => {
    expect(iisRef({ column: "X-Trace-Id", extra: { "X-Request-Id": () => idOf(9) } })).toBeUndefined();
    expect(iisRef({ column: null })).toBeUndefined();
    expect(iisRef({}, { idText: "not-an-id" })).toBeUndefined();
  });

  it("does not look further when the header's column is there without an ID", () => {
    expect(iisRef({ extra: { "X-Request-Id": () => idOf(9) } }, { idText: "-" })).toBeUndefined();
  });

  it("never reads a standard column or a cookie", () => {
    expect(iisRef({ column: null, extra: { "cs(Cookie)": () => idOf(9) } })).toBeUndefined();
    expect(iisRef({ column: null, extra: { "cs(Referer)": () => idOf(9) } })).toBeUndefined();
    expect(iisRef({ column: null, extra: { "cs-host": () => idOf(9) } })).toBeUndefined();
  });
});
