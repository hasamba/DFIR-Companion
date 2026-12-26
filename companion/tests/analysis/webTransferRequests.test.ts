// The request IDs a file-transfer row lists (#4172): EVERY request of the row, also the repeats its file
// list leaves out. Read through the real importers.
import { describe, expect, it } from "vitest";
import { parseAppGateway } from "../../src/analysis/appGatewayImport.js";
import { parseCombinedLog } from "../../src/analysis/combinedLogImport.js";
import { createWebFileTransfers } from "../../src/analysis/webFileTransfers.js";
import {
  WEB_JOIN_IDS_MAX,
  WEB_JOIN_SERVERS_MAX,
  type WebTransferJoinBlock,
} from "../../src/analysis/canonicalWebTransferJoin.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";
import { jsonl } from "../helpers/appGatewayFixtures.js";
import {
  BACKEND,
  burst,
  fileOf,
  gatewayRecords,
  GATEWAY_B,
  idOf,
  iisLog,
  T0,
  type IisOptions,
  type Req,
} from "../helpers/webTransferFixtures.js";

const SERVER = `${BACKEND}:80`;
const isTransfer = (e: SiemEvent): boolean =>
  /^(?:Web file transfer: |Request for a server file)/.test(e.description);
const blockOf = (e: SiemEvent): WebTransferJoinBlock | undefined => e.canonical?.webTransferJoin;
const iisRows = (reqs: readonly Req[], opts?: IisOptions): SiemEvent[] =>
  parseCombinedLog(iisLog(reqs, opts)).events.filter(isTransfer);
const agwRows = (reqs: readonly Req[]): SiemEvent[] =>
  parseAppGateway(jsonl(gatewayRecords(reqs))).events.filter(isTransfer);
const ids = (from: number, n: number): string[] => Array.from({ length: n }, (_, i) => idOf(from + i));

// protects=both importers stamp the row with its side, method, server and IDs; fails_when=a side is
// missing or an ordinary row gets a block; no_claim=what the merge does with it.
describe("the block of a file-transfer row (#4172)", () => {
  it("lists the requests on both sides", () => {
    const want = { method: "GET", keys: { [SERVER]: ids(1, 12) }, total: 12, complete: true };
    expect(agwRows(burst(12)).map(blockOf)).toEqual([{ side: "gateway", ...want }]);
    expect(iisRows(burst(12)).map(blockOf)).toEqual([{ side: "server", ...want }]);
    const others = parseCombinedLog(iisLog(burst(12))).events.filter((e) => !isTransfer(e));
    expect(others.some((e) => blockOf(e))).toBe(false);
  });

  it("has no block when the log has no ID, and none for an Apache log", () => {
    expect(iisRows(burst(12), { column: null }).map(blockOf)).toEqual([undefined]);
    const apache = burst(12)
      .map(
        (r) =>
          `203.0.113.5 - - [01/Dec/2026:10:00:${String(r.at).padStart(2, "0")} +0000] "GET /g.aspx?p=${encodeURIComponent(fileOf(r.n!))} HTTP/1.1" 200 5 "-" "curl/8.0"`,
      )
      .join("\n");
    expect(parseCombinedLog(apache).events.filter(isTransfer).map(blockOf)).toEqual([undefined]);
  });
});

// protects=`total` and `complete` tell the truth about requests the row cannot list; fails_when=a row with
// an unlisted request reads as complete; no_claim=how such a row looks to the analyst.
describe("completeness (#4172)", () => {
  it("counts a request without an ID and is not complete", () => {
    const [row] = iisRows([...burst(11), { n: null, at: 11, file: fileOf("last") }]);
    expect(blockOf(row)).toMatchObject({ total: 12, complete: false, keys: { [SERVER]: ids(1, 11) } });
  });

  it("uses an ID that two requests carry for neither of them", () => {
    const [row] = iisRows([...burst(11), { n: 1, at: 11, file: fileOf("again") }]);
    expect(blockOf(row)).toMatchObject({ total: 12, complete: false, keys: { [SERVER]: ids(2, 10) } });
    // Also when the other request names no server file.
    const [other] = iisRows([...burst(12), { n: 1, at: 40, page: "/index.html", file: "home" }]);
    expect(blockOf(other)).toMatchObject({ total: 12, complete: false, keys: { [SERVER]: ids(2, 11) } });
  });

  it("keeps the first IDs past the limits, and is not complete", () => {
    const many = Array.from({ length: WEB_JOIN_IDS_MAX + 5 }, (_, i) => ({
      n: i + 1,
      at: Math.floor(i / 10),
      file: fileOf(i % 20),
    }));
    const [row] = iisRows(many);
    expect(blockOf(row)).toMatchObject({ total: WEB_JOIN_IDS_MAX + 5, complete: false });
    expect(blockOf(row)?.keys[SERVER]).toHaveLength(WEB_JOIN_IDS_MAX);
    const servers = agwRows(burst(20).map((r, i) => ({ ...r, server: `10.0.1.${i + 1}` })));
    expect(Object.keys(blockOf(servers[0])!.keys)).toHaveLength(WEB_JOIN_SERVERS_MAX);
    expect(blockOf(servers[0])).toMatchObject({ total: 20, complete: false });
  });

  it("past the number of requests one import holds, still counts them and is not complete", () => {
    const transfers = createWebFileTransfers({ importer: "t", joinSide: "server", heldMax: 12 });
    const note = (i: number, file: number): void => {
      const ref = { id: idOf(i + 1), server: SERVER };
      transfers.seeId(ref);
      transfers.note(
        {
          timestamp: new Date(T0 + i * 1000).toISOString(),
          description: "",
          severity: "Info",
          mitre: [],
          aggKey: "k",
          canonical: {
            web: { method: "GET", target: `/g.aspx?p=${encodeURIComponent(fileOf(file))}`, statusCode: 200 },
            evidence: { rawRecords: [{ source: "t", locator: `line:${i}` }] },
          },
        } as never,
        undefined,
        ref,
      );
    };
    for (let i = 0; i < 30; i += 1) note(i, i % 10);
    const [row] = transfers.rows();
    expect(row.canonical?.webTransferJoin).toMatchObject({ total: 30, complete: false });
  });
});

// protects=every request is on the right row once; fails_when=a repeat the file list drops is missing, or a
// request counts twice or on two rows; no_claim=the row's visible text.
describe("requests the file list leaves out (#4172)", () => {
  it("are on the row: a file asked for many times within minutes", () => {
    const again = Array.from({ length: 8 }, (_, i) => ({ n: 100 + i, at: 20 + i, file: fileOf(3) }));
    const [row] = iisRows([...burst(12), ...again]);
    expect(blockOf(row)).toMatchObject({ total: 20, complete: true });
    expect(new Set(blockOf(row)?.keys[SERVER])).toEqual(new Set([...ids(1, 12), ...ids(100, 8)]));
  });

  it("are on the row when the log is not in time order", () => {
    const again = [30, 25, 20, 35].map((at, i) => ({ n: 100 + i, at, file: fileOf(3) }));
    const [row] = iisRows([...again, ...burst(12)]);
    expect(blockOf(row)).toMatchObject({ total: 16, complete: true });
  });

  it("a request that names several files is one request", () => {
    const reqs = burst(12).map((r) => ({ ...r, file: [fileOf(r.n!), fileOf(3)] }));
    const [row] = iisRows(reqs);
    expect(blockOf(row)).toMatchObject({ total: 12, complete: true, keys: { [SERVER]: ids(1, 12) } });
  });

  it("follow-up rows list their own requests, and another client's page is another row", () => {
    const later = [0, 1, 2].map((i) => ({ n: 50 + i, at: 7200 + i, file: fileOf("late"), via: GATEWAY_B }));
    const rows = iisRows([...burst(12), ...later]);
    expect(rows.map((r) => blockOf(r)?.total)).toEqual([12, 3]);
    expect(blockOf(rows[1])).toMatchObject({ complete: true, keys: { [SERVER]: ids(50, 3) } });
  });
});
