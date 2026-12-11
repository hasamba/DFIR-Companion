import { describe, expect, it } from "vitest";
import { bundleHuntParts, bundleHuntProgram } from "../../src/integrations/velociraptor/huntProgram.js";
import { manualCollectorProgram, manualHuntProgram } from "../../src/integrations/velociraptor/manualVql.js";
import { buildCollectorEnv } from "../../src/integrations/velociraptor/collectorSpec.js";

// Copy as VQL: the pasted program must start the SAME hunt a connected Run would, and must survive
// the two silent failures seen on a 0.77.3 lab server (see manualVql.ts).

const input = {
  artifacts: ["Windows.System.Pslist", "Windows.EventLogs.Hayabusa"],
  description: "Win triage",
  target: { os: "windows" },
  timeoutSeconds: 900,
  cpuLimit: 20,
  expirySeconds: 86_400,
  params: { "Windows.EventLogs.Hayabusa": { RuleLevel: "High" } },
};

/** Every line has an even number of single quotes: no stray apostrophe ends a VQL string early. */
const quotesBalanced = (vql: string) =>
  vql
    .split("\n")
    .filter((l) => !l.startsWith("//"))
    .every((l) => (l.match(/'/g) ?? []).length % 2 === 0);

describe("bundleHuntProgram (the connected Run)", () => {
  it("keeps the launch program byte for byte", () => {
    expect(bundleHuntProgram(bundleHuntParts(input))).toBe(
      "SELECT hunt(description='DFIR Companion: Win triage', " +
        "artifacts=['Windows.System.Pslist', 'Windows.EventLogs.Hayabusa'], expires=now() + 86400, " +
        "os='windows', timeout=900, cpu_limit=20, " +
        "spec=dict(`Windows.EventLogs.Hayabusa`=dict(RuleLevel='High'))) AS Hunt FROM scope()",
    );
  });

  it("refuses an artifact name that could break out of the VQL", () => {
    expect(() => bundleHuntParts({ ...input, artifacts: ["X'), evil(("] })).toThrow(/invalid artifact name/);
  });
});

describe("manualHuntProgram", () => {
  const vql = manualHuntProgram(bundleHuntParts(input));

  it("sends every clause Run sends, with the artifacts and spec the server has", () => {
    expect(vql).toContain(
      "hunt(description='DFIR Companion: Win triage', artifacts=known.name, expires=now() + 86400, " +
        "os='windows', timeout=900, cpu_limit=20, spec=kept_spec)",
    );
    expect(vql).toContain("LET full_spec <= dict(`Windows.EventLogs.Hayabusa`=dict(RuleLevel='High'))");
    expect(vql).toContain("WHERE _key IN known.name");
  });

  it("lists the wanted artifacts as a tuple, never a [...] literal (that yields nothing in a LET)", () => {
    expect(vql).toContain("LET wanted <= ('Windows.System.Pslist', 'Windows.EventLogs.Hayabusa', )");
    expect(vql).not.toMatch(/LET wanted <= \[/);
    const one = manualHuntProgram(
      bundleHuntParts({ ...input, artifacts: ["Generic.Client.Info"], params: undefined }),
    );
    expect(one).toContain("LET wanted <= ('Generic.Client.Info', )");
  });

  it("has no spec at all when the bundle sets no parameters", () => {
    const plain = manualHuntProgram(bundleHuntParts({ ...input, params: undefined }));
    expect(plain).not.toContain("spec=");
    expect(plain).not.toContain("full_spec");
  });

  it("says what it left out and whether the hunt started, with balanced quotes", () => {
    expect(vql).toMatch(/AS Problem, missing\.Name AS Artifacts FROM scope\(\) WHERE missing/);
    expect(vql).toMatch(/WHERE NOT known/);
    expect(vql).toMatch(/Hunt\.HuntId AS HuntId/);
    expect(quotesBalanced(vql)).toBe(true);
  });
});

describe("manualCollectorProgram", () => {
  const env = buildCollectorEnv({
    collectorOs: "Windows",
    artifacts: ["Windows.System.Pslist"],
    parameters: { "Windows.System.Pslist": { ProcessRegex: "x'y" } },
    settings: {
      encryption: "auto",
      format: "jsonl",
      compression: 5,
      fileNameTemplate: "Collection-%FQDN%-%TIMESTAMP%",
      outputDirectory: "",
      cpuLimit: 0,
    },
    outputFileTemplate: "Collection-%FQDN%-%TIMESTAMP%-cabcdef12",
    password: "pw'with\"quotes",
  });
  const vql = manualCollectorProgram(env);

  it("carries exactly the env Create collector sends, as base64 only", () => {
    const b64 = /base64decode\(string='([A-Za-z0-9+/=]+)'\)/.exec(vql)?.[1] ?? "";
    expect(JSON.parse(Buffer.from(b64, "base64").toString("utf8"))).toEqual(env);
    expect(vql).not.toContain("pw'with");
  });

  it("launches only the artifacts and parameters the server has, as a server collection", () => {
    expect(vql).toContain("LET wanted <= parse_json_array(data=spec.artifacts)");
    expect(vql).toContain("serialize(item=known.name, format='json')");
    expect(vql).toContain(
      "collect_client(client_id='server', artifacts='Server.Utils.CreateCollector', env=env)",
    );
    expect(vql).toMatch(/Uploaded Files/);
    expect(quotesBalanced(vql)).toBe(true);
  });
});
