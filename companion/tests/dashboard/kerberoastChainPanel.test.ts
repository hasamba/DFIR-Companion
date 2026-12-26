// #4174: the Kerberoast Chain panel says when a share refused the account; an allowed use stays as it was.
import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

interface Api {
  loadKerberoastChain(caseId: string): void;
}

const use = (eventId: string, extra: object = {}) => ({
  eventId,
  at: "2099-01-02T03:04:05Z",
  host: "HOST-A",
  kind: "share-access",
  account: "EXAMPLE\\svc_app",
  realmState: "matched",
  placement: "after",
  firstSeenHost: false,
  hostBaseline: "available",
  ...extra,
});

const account = (uses: object[]) => ({
  service: "svc_app",
  realm: "example.com",
  requests: [],
  requestsTotal: 0,
  rc4Count: 1,
  aesCount: 0,
  refusedCount: 0,
  rc4Words: "",
  acquisition: "",
  t0Anchors: true,
  baseline: { hostsBefore: [], hostsBeforeTotal: 0, note: "" },
  uses,
  usesTotal: uses.length,
  candidates: [],
  candidatesTotal: 0,
  failedLogonsAfter: 0,
  hostsWithoutBaseline: [],
  sids: [],
  toolEvidence: [],
  toolEvidenceTotal: 0,
  stage: "account-used-after",
  stageReason: "",
  read: { ticketRowsUnread: 0, useRowsUnread: 0, undated: 0 },
});

async function render(uses: object[]): Promise<string> {
  const el = { innerHTML: "" };
  const chain = { accounts: [account(uses)], toolLeads: [], gaps: [], excluded: {} };
  const api = loadDashboardModule<Api>("dashboard-kerberoast-chain.js", ["dashboard-escape.js"], {
    document: { getElementById: () => el },
    fetch: () => Promise.resolve({ ok: true, json: () => Promise.resolve(chain) }),
  });
  api.loadKerberoastChain("c1");
  await new Promise((r) => setTimeout(r, 0));
  await new Promise((r) => setTimeout(r, 0));
  return el.innerHTML;
}

describe("Kerberoast Chain panel, a refused share access (#4174)", () => {
  it("says refused in the Kind cell of the refused use only", async () => {
    const html = await render([use("u1", { refused: true }), use("u2")]);
    const [refused, allowed] = ["u1", "u2"].map(
      (id) => html.split(`<code>${id}</code>`)[1].split("</tr>")[0],
    );
    expect(refused).toContain("<td>share-access (refused)</td>");
    expect(allowed).toContain("<td>share-access</td>");
  });
});
