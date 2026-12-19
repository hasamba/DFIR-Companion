import { existsSync } from "node:fs";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { createTeamAuthRuntime } from "../../src/auth/authFactory.js";

// #3886: the one-server-per-cases-folder guard used to be taken in team mode only. Two single-user
// servers on one cases folder then shared the job ledger and the drop folder: the second marked the
// first one's running imports "interrupted" and both imported the same dropped file.

const SINGLE_USER: NodeJS.ProcessEnv = {};

function teamEnv(root: string): NodeJS.ProcessEnv {
  return {
    DFIR_AUTH_MODE: "team",
    DFIR_AUTH_COOKIE_SECURE: "false",
    DFIR_AUTH_DATA_DIR: join(root, "auth"),
    DFIR_AUTH_BOOTSTRAP_TOKEN: "bootstrap-token-with-enough-entropy-1",
  };
}

async function casesRoot(): Promise<{ root: string; cases: string }> {
  const root = await mkdtemp(join(tmpdir(), "dfir-single-user-guard-"));
  return { root, cases: join(root, "cases") };
}

describe("one server per cases folder in single-user mode (#3886)", () => {
  it("takes the cases-folder guard without team mode", async () => {
    const { cases } = await casesRoot();
    const runtime = createTeamAuthRuntime(cases, "127.0.0.1", 4773, SINGLE_USER);
    try {
      expect(runtime.teamAuth).toBeUndefined();
      expect(runtime.writerGuard).toBeDefined();
      const record = JSON.parse(await readFile(join(cases, ".dfir-team-writer.lock"), "utf8"));
      expect(record).toMatchObject({ pid: process.pid });
    } finally {
      runtime.writerGuard?.release();
    }
  });

  it("refuses a second single-user server on the same cases folder and names the folder", async () => {
    const { cases } = await casesRoot();
    const first = createTeamAuthRuntime(cases, "127.0.0.1", 4773, SINGLE_USER);
    try {
      expect(() => createTeamAuthRuntime(cases, "127.0.0.1", 4774, SINGLE_USER)).toThrow(
        /one DFIR Companion server per cases folder.*process \d+ already owns it/,
      );
      expect(() => createTeamAuthRuntime(cases, "127.0.0.1", 4774, SINGLE_USER)).toThrow(cases);
    } finally {
      first.writerGuard?.release();
    }
    const third = createTeamAuthRuntime(cases, "127.0.0.1", 4774, SINGLE_USER);
    expect(third.writerGuard).toBeDefined();
    third.writerGuard?.release();
    expect(existsSync(join(cases, ".dfir-team-writer.lock"))).toBe(false);
  });

  it("a single-user server blocks a team-mode server on the same folder", async () => {
    const { root, cases } = await casesRoot();
    const single = createTeamAuthRuntime(cases, "127.0.0.1", 4773, SINGLE_USER);
    try {
      expect(() => createTeamAuthRuntime(cases, "127.0.0.1", 4774, teamEnv(root))).toThrow(
        /one DFIR Companion server per cases folder/,
      );
    } finally {
      single.writerGuard?.release();
    }
  });

  it("a team-mode server blocks a single-user server on the same folder", async () => {
    const { root, cases } = await casesRoot();
    const team = createTeamAuthRuntime(cases, "127.0.0.1", 4773, teamEnv(root));
    try {
      expect(() => createTeamAuthRuntime(cases, "127.0.0.1", 4774, SINGLE_USER)).toThrow(
        /one DFIR Companion server per cases folder/,
      );
    } finally {
      team.teamAuth?.store.close();
      team.writerGuard?.release();
    }
  });

  it("does not lock out a restart after a crash: a guard naming a dead process is reclaimed", async () => {
    const { cases } = await casesRoot();
    // Leave behind the lock a crashed server would: a real record, but naming a process that is gone.
    const lockPath = join(cases, ".dfir-team-writer.lock");
    const seed = createTeamAuthRuntime(cases, "127.0.0.1", 4773, SINGLE_USER);
    const crashed = { ...JSON.parse(await readFile(lockPath, "utf8")), pid: 2_147_483_647 };
    seed.writerGuard?.release();
    expect(crashed.host).toBe(hostname());
    await writeFile(lockPath, JSON.stringify(crashed), "utf8");
    const restarted = createTeamAuthRuntime(cases, "127.0.0.1", 4773, SINGLE_USER);
    try {
      expect(restarted.writerGuard).toBeDefined();
      const record = JSON.parse(await readFile(join(cases, ".dfir-team-writer.lock"), "utf8"));
      expect(record).toMatchObject({ pid: process.pid });
    } finally {
      restarted.writerGuard?.release();
    }
  });
});
