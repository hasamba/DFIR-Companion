import { describe, expect, it, vi } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #2336 — a file over the in-browser limit, or any .gz, is sent to POST /cases/:id/import-upload as
// the raw request body (the File itself, never read into a string). The analyst is no longer asked
// for a path on the server, which a case analyst on a remote or Docker deployment does not have.

interface UnifiedImportApi {
  initUnifiedImport: () => void;
}

interface FakeFile {
  name: string;
  type: string;
  size: number;
}

interface FakeInput {
  files: FakeFile[];
  value: string;
  onchange: ((e: { target: FakeInput }) => Promise<void>) | null;
  click: () => void;
}

const MB = 1024 * 1024;
const reply = (status: number, body: unknown) => ({
  status,
  ok: status >= 200 && status < 300,
  json: async () => body,
});

function harness(fetch: ReturnType<typeof vi.fn>, extra: Record<string, unknown> = {}) {
  const status = { textContent: "" };
  const els: Record<string, unknown> = {
    status,
    caseId: { value: "c 1" },
    importFile: { files: [], value: "", onchange: null, click: () => {} },
    importBtn: { onclick: null },
  };
  const readFileTextWithProgress = vi.fn(async () => "a,b\n1,2\n");
  const prompt = vi.fn(() => "/srv/x");
  const api = loadDashboardModule<UnifiedImportApi>("dashboard-unified-import.js", [], {
    document: { getElementById: (id: string) => els[id] ?? null },
    importPermissionMessage: () => "",
    cancelImportProgress: () => {},
    hideImportProgress: () => {},
    showImportProgress: () => {},
    showImportProgressIndeterminate: () => {},
    fetchRawToolExts: async () => new Set<string>(),
    uploadExtOf: (n: string) => n.replace(/^.*\./, "").toLowerCase(),
    askRunToolsOnImport: () => {},
    undecodedBinaryImportHint: () => "",
    looksLikeBinaryImportName: () => false,
    readFileTextWithProgress,
    fileToBase64: async () => "AAAA",
    askMinSeverity: async () => "medium",
    prompt,
    fetch,
    ...extra,
  });
  api.initUnifiedImport();
  const input = els.importFile as FakeInput;
  const pick = (files: FakeFile[]) => {
    input.files = files;
    input.value = "C:\\fakepath\\" + files[0].name;
    return input.onchange!({ target: input });
  };
  return { status, pick, readFileTextWithProgress, prompt };
}

describe("dashboard uploads large and .gz files as the raw body (#2336)", () => {
  it("sends a file over the in-browser limit to /import-upload as the File itself", async () => {
    const fetch = vi.fn(async () => reply(202, { kind: "m365" }));
    const h = harness(fetch);
    const big = { name: "UAL export (1).csv", type: "text/csv", size: 300 * MB };
    await h.pick([big]);
    expect(fetch).toHaveBeenCalledTimes(1);
    const [url, init] = fetch.mock.calls[0] as unknown as [
      string,
      RequestInit & { headers: Record<string, string> },
    ];
    expect(url.startsWith("/cases/c%201/import-upload?")).toBe(true);
    const q = new URLSearchParams(url.slice(url.indexOf("?") + 1));
    expect(q.get("filename")).toBe("UAL export (1).csv");
    expect(q.get("minSeverity")).toBe("medium");
    expect(init.method).toBe("POST");
    expect(init.headers["content-type"]).toBe("application/octet-stream");
    expect(init.body).toBe(big); // the File, streamed by the browser — never a string
    expect(h.readFileTextWithProgress).not.toHaveBeenCalled();
    expect(h.prompt).not.toHaveBeenCalled();
    expect(h.status.textContent).toMatch(/imported m365/);
  });

  it("sends a small .gz file to /import-upload too", async () => {
    const fetch = vi.fn(async () => reply(202, { kind: "aws" }));
    const h = harness(fetch);
    const gz = { name: "ct.json.gz", type: "application/gzip", size: 2048 };
    await h.pick([gz]);
    const [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toContain("/import-upload?");
    expect(init.body).toBe(gz);
    expect(h.prompt).not.toHaveBeenCalled();
  });

  // #3223 — a small file goes as its bytes too, so the custody receipt hashes the analyst's
  // original (a BOM or UTF-16 file included), not the text the browser decoded from it.
  it("sends a small plain file to /import-upload as the File itself", async () => {
    const fetch = vi.fn(async () => reply(202, { kind: "csv" }));
    const h = harness(fetch);
    const small = { name: "a.csv", type: "text/csv", size: 10 };
    await h.pick([small]);
    expect(fetch).toHaveBeenCalledTimes(1);
    const [url, init] = fetch.mock.calls[0] as unknown as [
      string,
      RequestInit & { headers: Record<string, string> },
    ];
    expect(url.startsWith("/cases/c%201/import-upload?")).toBe(true);
    const q = new URLSearchParams(url.slice(url.indexOf("?") + 1));
    expect(q.get("filename")).toBe("a.csv");
    expect(q.get("minSeverity")).toBe("medium");
    expect(q.has("assetHost")).toBe(false);
    expect(init.headers["content-type"]).toBe("application/octet-stream");
    expect(init.body).toBe(small);
  });

  it("sends the analyst's host answer for a small bare Windows export in the query (#3223)", async () => {
    const fetch = vi.fn(async () => reply(202, { kind: "evtx" }));
    const h = harness(fetch, {
      probeBareWindowsExport: () => ({ bare: true, computers: [] }),
      askImportAssetHost: async () => "WS-A",
    });
    const small = { name: "Security.csv", type: "text/csv", size: 10 };
    await h.pick([small]);
    expect(fetch).toHaveBeenCalledTimes(1);
    const [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toContain("/import-upload?");
    const q = new URLSearchParams(url.slice(url.indexOf("?") + 1));
    expect(q.get("assetHost")).toBe("WS-A");
    expect(init.body).toBe(small);
  });

  it("posts nothing when the analyst skips the host prompt (#3223)", async () => {
    const fetch = vi.fn(async () => reply(202, { kind: "evtx" }));
    const h = harness(fetch, {
      probeBareWindowsExport: () => ({ bare: true, computers: [] }),
      askImportAssetHost: async () => null,
    });
    await h.pick([{ name: "Security.csv", type: "text/csv", size: 10 }]);
    expect(fetch).not.toHaveBeenCalled();
    expect(h.status.textContent).toContain("skipped by you");
  });

  // #3610: KAPE CSVs name no host — one question for the whole import, its answer on every KAPE file.
  describe("KAPE CSVs with no host (#3610)", () => {
    const USN_HEAD = "Name,Extension,EntryNumber,ParentPath,UpdateReasons,UpdateTimestamp\n";
    const kapeFile = (name: string, size: number) => ({
      name,
      type: "text/csv",
      size,
      slice: () => ({ text: async () => USN_HEAD }),
    });
    const kapeHarness = (fetch: ReturnType<typeof vi.fn>, answer: string | null) => {
      const ask = vi.fn(async () => answer);
      const h = harness(fetch, {
        TextDecoder,
        probeHostlessKapeCsv: (head: string) => head.includes("UpdateReasons"),
        probeBareWindowsExport: () => ({ bare: false, computers: [] }),
        askImportAssetHost: ask,
      });
      return { ...h, ask };
    };
    const hostOf = (fetch: ReturnType<typeof vi.fn>, i: number) => {
      const url = (fetch.mock.calls[i] as unknown as [string])[0];
      return new URLSearchParams(url.slice(url.indexOf("?") + 1)).get("assetHost");
    };

    it("asks once and sends the answer with every KAPE file, a large one included", async () => {
      const fetch = vi.fn(async () => reply(202, { kind: "kape" }));
      const h = kapeHarness(fetch, "SP-01");
      await h.pick([kapeFile("a_$J_Output.csv", 10), kapeFile("b_$J_Output.csv", 300 * MB)]);
      expect(h.ask).toHaveBeenCalledOnce();
      expect(fetch).toHaveBeenCalledTimes(2);
      expect([hostOf(fetch, 0), hostOf(fetch, 1)]).toEqual(["SP-01", "SP-01"]);
    });

    it("reads a UTF-16 KAPE export's header as the server does, so it is asked about too", async () => {
      const fetch = vi.fn(async () => reply(202, { kind: "kape" }));
      const h = kapeHarness(fetch, "SP-01");
      const utf16 = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(USN_HEAD, "utf16le")]);
      const wide = {
        name: "c_$J_Output.csv",
        type: "text/csv",
        size: 10,
        slice: () => ({
          text: async () => utf16.toString("latin1"), // what Blob.text() would wrongly give
          arrayBuffer: async () => utf16.buffer.slice(utf16.byteOffset, utf16.byteOffset + utf16.length),
        }),
      };
      await h.pick([kapeFile("a_$J_Output.csv", 10), wide]);
      expect(h.ask).toHaveBeenCalledOnce();
      expect([hostOf(fetch, 0), hostOf(fetch, 1)]).toEqual(["SP-01", "SP-01"]);
    });

    it("a blank answer imports them with no host; cancel skips them", async () => {
      const blank = vi.fn(async () => reply(202, { kind: "kape" }));
      await kapeHarness(blank, "").pick([kapeFile("a_$J_Output.csv", 10)]);
      expect(hostOf(blank, 0)).toBeNull();
      const cancel = vi.fn(async () => reply(202, { kind: "kape" }));
      const h = kapeHarness(cancel, null);
      await h.pick([kapeFile("a_$J_Output.csv", 10), kapeFile("b_$J_Output.csv", 10)]);
      expect(h.ask).toHaveBeenCalledOnce();
      expect(cancel).not.toHaveBeenCalled();
      expect(h.status.textContent).toContain("skipped by you");
    });
  });

  it("shows the server's over-cap sentence for the file", async () => {
    const error = "upload exceeds the 2048 MB limit — raise DFIR_MAX_UPLOAD_MB and restart the companion";
    const fetch = vi.fn(async () => reply(413, { error }));
    const h = harness(fetch);
    await h.pick([{ name: "huge.json", type: "application/json", size: 400 * MB }]);
    expect(h.status.textContent).toContain(`huge.json: ${error}`);
  });
});
