// #3381: the catalog read must stay under gRPC's default 4 MB receive limit. The full
// artifact_definitions() rows (every parameter default and source VQL body) were 7.5 MB on a stock
// 0.77.3 server; projecting only the fields the Companion parses brought it to about 0.85 MB. The row
// shapes below are the ones that projection returns on a real server (one-row subqueries collapse to
// a dict; a source-less artifact reports source_names: []).
import { describe, it, expect } from "vitest";
import {
  ARTIFACT_CATALOG_VQL,
  normalizeCatalogRow,
} from "../../src/integrations/velociraptor/artifactCatalog.js";
import { VelociraptorClient, type VqlRunner } from "../../src/integrations/velociraptor/velociraptorApi.js";

const cfg = {
  apiConfigPath: "/x/api.yaml",
  binary: "velociraptor",
  timeoutMs: 1000,
  maxRows: 3,
  maxOutputBytes: 1_000_000,
} as ConstructorParameters<typeof VelociraptorClient>[0];

describe("the artifact catalog query (#3381)", () => {
  it("asks only for the fields the Companion parses, never whole parameter or source objects", () => {
    expect(ARTIFACT_CATALOG_VQL).toContain("FROM artifact_definitions()");
    expect(ARTIFACT_CATALOG_VQL).toMatch(/SELECT name, type FROM foreach\(row=parameters\)/);
    expect(ARTIFACT_CATALOG_VQL).toMatch(/SELECT name, url, hash FROM foreach\(row=tools\)/);
    expect(ARTIFACT_CATALOG_VQL).toContain("sources.name");
    expect(ARTIFACT_CATALOG_VQL).toContain("typeof(a=sources)");
    expect(ARTIFACT_CATALOG_VQL).toContain("len(list=sources)");
    expect(ARTIFACT_CATALOG_VQL).not.toMatch(/,\s*parameters,|,\s*sources\s+FROM/);
  });

  it("turns a one-row subquery (a dict) back into a one-element list", () => {
    const r = normalizeCatalogRow({
      name: "Windows.Sys.Upgrade",
      parameters: { name: "SleepDuration", type: "int" },
      tools: { name: "WindowsMSI", url: "", hash: "" },
      source_type: "[]*ordereddict.Dict",
      source_count: 1,
      source_names: [""],
    });
    expect(r.parameters).toEqual([{ name: "SleepDuration", type: "int" }]);
    expect(r.tools).toEqual([{ name: "WindowsMSI", url: "", hash: "" }]);
    expect(r.sources).toEqual([{ name: "" }]);
  });

  it("keeps a full-shape row (older fakes, older servers) as it was", () => {
    const row = { name: "A", sources: [{ name: "S1" }], parameters: [{ name: "P", type: "int" }] };
    expect(normalizeCatalogRow(row)).toEqual(row);
  });

  it("a projected row parses to exactly what the full row parses to", async () => {
    const full = [
      {
        name: "Windows.KapeFiles.Targets",
        description: "Kape targets",
        type: "CLIENT",
        parameters: [
          { name: "Device", type: "", default: "C:" },
          { name: "HugeRules", type: "hidden", default: "x".repeat(5000) },
        ],
        tools: [{ name: "Kape", url: "https://example.invalid/k.zip", hash: "ab", serve_locally: true }],
        sources: [
          { name: "All_Matches_Metadata", query: "SELECT * FROM glob(globs='C:/**')" },
          { name: "Uploads", query: "SELECT 2" },
        ],
      },
      {
        name: "Windows.Sys.Upgrade",
        description: "one param",
        type: "CLIENT",
        parameters: [{ name: "SleepDuration", type: "int", default: "10" }],
        tools: [{ name: "WindowsMSI", url: "" }],
        sources: [{ query: "SELECT 1" }],
      },
      { name: "Server.Audit.Logs", description: "server", type: "CLIENT", sources: [] },
    ];
    const projected = [
      {
        name: "Windows.KapeFiles.Targets",
        description: "Kape targets",
        type: "CLIENT",
        parameters: [
          { name: "Device", type: "" },
          { name: "HugeRules", type: "hidden" },
        ],
        tools: { name: "Kape", url: "https://example.invalid/k.zip", hash: "ab" },
        source_type: "[]*ordereddict.Dict",
        source_count: 2,
        source_names: ["All_Matches_Metadata", "Uploads"],
      },
      {
        name: "Windows.Sys.Upgrade",
        description: "one param",
        type: "CLIENT",
        parameters: { name: "SleepDuration", type: "int" },
        tools: { name: "WindowsMSI", url: "", hash: null },
        source_type: "[]*ordereddict.Dict",
        source_count: 1,
        source_names: [""],
      },
      {
        name: "Server.Audit.Logs",
        description: "server",
        type: "CLIENT",
        parameters: [],
        tools: [],
        source_type: "[]*ordereddict.Dict",
        source_count: 0,
        source_names: null, // what the server really sends for an empty list
      },
    ];
    const read = (rows: unknown[]) => {
      let program = "";
      const runner: VqlRunner = async (s) => {
        program = s[0];
        return { rows, raw: "" };
      };
      return { client: new VelociraptorClient(cfg, runner), program: () => program };
    };
    const a = read(full);
    const b = read(projected);
    const fromFull = await a.client.listClientArtifacts();
    const fromProjected = await b.client.listClientArtifacts();
    expect(b.program()).toBe(ARTIFACT_CATALOG_VQL);
    expect(fromProjected).toEqual(fromFull);
  });
});

describe("the receive-limit hint survives a long log (#3381 review)", () => {
  it("adds the max_grpc_recv_size hint when the size error is outside the shortened diagnosis", async () => {
    const { translateVelociraptorError } =
      await import("../../src/integrations/velociraptor/vqlDiagnostics.js");
    const shortened = "artifact X: some earlier failure ".repeat(20).slice(0, 600);
    const full = `${shortened}\nvelociraptor: error: query: rpc error: code = ResourceExhausted desc = grpc: received message larger than max (7588874 vs. 4194304)`;
    const out = translateVelociraptorError(shortened, full);
    expect(out).toContain("received message larger than max");
    expect(out).toContain("max_grpc_recv_size: 67108864");
  });
});

describe("projected sources never claim a complete list they cannot prove (#3381 review)", () => {
  const base = { name: "Custom.Named", description: "", type: "CLIENT", parameters: [], tools: [] };
  const sourcesOf = async (cols: Record<string, unknown>) => {
    const runner: VqlRunner = async () => ({ rows: [{ ...base, ...cols }], raw: "" });
    const [a] = await new VelociraptorClient(cfg, runner).listClientArtifacts();
    return { sources: a.sources, sourcesUnknown: a.sourcesUnknown };
  };
  const LIST = "[]*ordereddict.Dict";

  it("a missing sources column is unknown, not an empty list", async () => {
    expect(await sourcesOf({ source_type: "types.Null", source_count: 0, source_names: null })).toEqual({
      sources: undefined,
      sourcesUnknown: true,
    });
  });
  it("a null name beside a valid named source is unknown", async () => {
    expect(await sourcesOf({ source_type: LIST, source_count: 2, source_names: ["Results", null] })).toEqual({
      sources: ["Results"],
      sourcesUnknown: true,
    });
  });
  it("fewer names than sources is unknown", async () => {
    expect(await sourcesOf({ source_type: LIST, source_count: 2, source_names: ["Results"] })).toEqual({
      sources: ["Results"],
      sourcesUnknown: true,
    });
  });
  it("a genuine unnamed source is complete with no named sources", async () => {
    expect(await sourcesOf({ source_type: LIST, source_count: 1, source_names: [""] })).toEqual({
      sources: undefined,
      sourcesUnknown: undefined,
    });
  });
  it("named sources are complete", async () => {
    expect(
      await sourcesOf({ source_type: LIST, source_count: 2, source_names: ["Upload", "Results"] }),
    ).toEqual({ sources: ["Upload", "Results"], sourcesUnknown: undefined });
  });
});
