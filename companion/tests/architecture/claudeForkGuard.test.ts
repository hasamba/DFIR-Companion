import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { parse as parseYaml } from "yaml";
import { describe, expect, it } from "vitest";

// The @claude workflow holds a writable token. Text in an outside contributor's pull request could
// steer it, so its FIRST step must refuse a pull request whose branch is in another repository.
interface Step {
  name?: string;
  run?: string;
  env?: Record<string, string>;
  if?: string;
  "continue-on-error"?: boolean;
}

const workflow = parseYaml(
  readFileSync(new URL("../../../.github/workflows/claude.yml", import.meta.url), "utf8"),
) as { jobs: { claude: { steps: Step[] } } };
const guard = workflow.jobs.claude.steps[0];

// Runs the real script with a stand-in `gh` that prints the given head repository.
function runGuard(headRepo: string, ghExit = 0) {
  const fakeGh = `gh() { printf '%s\\n' "$FAKE_HEAD"; return ${ghExit}; }\n`;
  return spawnSync("bash", ["-e", "-c", fakeGh + (guard?.run ?? "")], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, FAKE_HEAD: headRepo, REPO: "owner/repo", PR_NUMBER: "7" },
  });
}

describe("claude.yml outside pull request guard", () => {
  it("is the first step, covers every pull request event and cannot be skipped over", () => {
    expect(guard?.name).toBe("Refuse pull requests from outside this repository");
    expect(guard?.if).toContain("github.event.issue.pull_request");
    expect(guard?.if).toContain("github.event.pull_request");
    expect(guard?.["continue-on-error"]).toBeUndefined();
    // Event values reach the script through env, never spliced into the shell text.
    expect(guard?.run).not.toContain("${{");
  });

  it.skipIf(process.platform === "win32")("lets a branch of this repository through", () => {
    expect(runGuard("owner/repo").status).toBe(0);
  });

  it.skipIf(process.platform === "win32")("stops a fork, a deleted fork and a failed lookup", () => {
    expect(runGuard("someone/repo").status).toBe(1);
    expect(runGuard("").status).toBe(1);
    expect(runGuard("owner/repo", 1).status).not.toBe(0);
  });
});
