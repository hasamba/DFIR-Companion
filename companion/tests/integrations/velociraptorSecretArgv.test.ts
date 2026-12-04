// #3336 review finding A: the offline-collector launch carries the collector password. Any process
// on the machine can read another's argv (ps, /proc/<pid>/cmdline, EDR process telemetry), so a
// secret-bearing program must reach the velociraptor binary through a private file, never as an
// argument. Tested at the real spawn boundary with a fake binary that reports what it was given.
import { describe, expect, it } from "vitest";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  spawnVqlRunner,
  type VelociraptorApiConfig,
} from "../../src/integrations/velociraptor/velociraptorApi.js";
import { collectorLaunchProgram } from "../../src/integrations/velociraptor/collectorSpec.js";
import { writeNodeShim } from "../helpers/splitUtf8.js";

const cfg: VelociraptorApiConfig = {
  apiConfigPath: "/tmp/api.config.yaml",
  binary: "velociraptor",
  timeoutMs: 10_000,
  maxRows: 100,
  maxOutputBytes: 1024 * 1024,
};
const runOpts = { timeoutMs: 10_000, maxOutputBytes: 1024 * 1024 };

// Writes one row with its argv and, for every query file it was handed, the file's text and mode.
// The report goes to a side file too, so the test can check the query file is gone afterwards.
const REPORT_SHIM =
  'const fs=require("fs");const a=process.argv.slice(2);' +
  'const i=a.indexOf("--from_files");const files=i<0?[]:a.slice(a.indexOf("jsonl")+1).filter(x=>x!=="--from_files");' +
  "const got=files.map(f=>({path:f,text:fs.readFileSync(f,'utf8'),mode:fs.statSync(f).mode&0o777}));" +
  'process.stdout.write(JSON.stringify({argv:a,got})+"\\n");';

describe.skipIf(process.platform === "win32")("a secret-bearing VQL program never reaches argv", () => {
  const shimDir = mkdtempSync(join(tmpdir(), "velo-secret-shim-"));
  const password = "pw-x";
  const env = { opt_level: "5", Password: password, OS: "Windows" };
  const program = collectorLaunchProgram(env);
  const payloadB64 = Buffer.from(JSON.stringify(env), "utf8").toString("base64");

  it("hands the program over in a private query file that is removed after the run", async () => {
    const shim = writeNodeShim(join(shimDir, "velo-report"), REPORT_SHIM);
    const { rows } = await spawnVqlRunner({ ...cfg, binary: shim })([program], { ...runOpts, quiet: true });
    const row = rows[0] as { argv: string[]; got: { path: string; text: string; mode: number }[] };
    const argv = row.argv.join("\u0000");
    expect(argv).not.toContain(password);
    expect(argv).not.toContain(Buffer.from(password, "utf8").toString("base64"));
    expect(argv).not.toContain(payloadB64);
    expect(argv).not.toContain("collect_client");
    expect(row.argv).toContain("--from_files");
    expect(row.argv).not.toContain("-v");
    expect(row.got).toHaveLength(1);
    expect(row.got[0].text).toBe(program);
    expect(row.got[0].mode).toBe(0o600);
    expect(() => readFileSync(row.got[0].path)).toThrow(/ENOENT/);
  });

  it("removes the query file when the binary fails", async () => {
    const report = join(shimDir, "fail-report.json");
    const shim = writeNodeShim(
      join(shimDir, "velo-fail"),
      REPORT_SHIM.replace(
        /process\.stdout\.write\(JSON\.stringify\(\{argv:a,got\}\)\+"\\n"\);/,
        `fs.writeFileSync(${JSON.stringify(report)},JSON.stringify({argv:a,got}));process.exit(3);`,
      ),
    );
    await expect(
      spawnVqlRunner({ ...cfg, binary: shim })([program], { ...runOpts, quiet: true }),
    ).rejects.toThrow();
    const got = (JSON.parse(readFileSync(report, "utf8")) as { got: { path: string }[] }).got;
    expect(got).toHaveLength(1);
    expect(() => readFileSync(got[0].path)).toThrow(/ENOENT/);
  });

  it("keeps ordinary queries as arguments", async () => {
    const shim = writeNodeShim(join(shimDir, "velo-plain"), REPORT_SHIM);
    const { rows } = await spawnVqlRunner({ ...cfg, binary: shim })(["SELECT * FROM info()"], runOpts);
    const row = rows[0] as { argv: string[] };
    expect(row.argv).toContain("SELECT * FROM info()");
    expect(row.argv).not.toContain("--from_files");
  });
});
