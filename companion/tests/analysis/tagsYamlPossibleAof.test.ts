import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { compileText } from "../../src/analysis/taggerStore.js";
import { runTagger } from "../../src/analysis/tagger.js";
import { awsSweeps } from "../../src/analysis/awsSweeps.js";
import { SWEEPS, SWEEP_KINDS } from "../../src/analysis/awsSweepKinds.js";
import { createServerCommandBurst } from "../../src/analysis/serverCommandBurst.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// The `possible-aof` label: an event that may come from an agentic offensive framework. It is read
// from the rows the real detectors build, so a changed row text cannot silently lose the label.

const RULES = compileText(
  readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8"),
);
const LABEL = "possible-aof";

function proposal(row: Partial<ForensicEvent>) {
  const event = {
    ...row,
    id: "e1",
    mitreTechniques: row.mitreTechniques ?? [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  } as unknown as ForensicEvent;
  return runTagger([event], RULES).perEvent[0];
}
const labels = (row: Partial<ForensicEvent>): string[] => proposal(row)?.tags ?? [];
const mapped = (r: { mitre: string[]; description: string }) =>
  ({ ...r, mitreTechniques: r.mitre }) as unknown as Partial<ForensicEvent>;

const at = (s: number): string => new Date(Date.parse("2026-03-01T08:00:00Z") + s * 1000).toISOString();
const ACCT = "123456789012";
const aws = (i: number, source: string, name: string, over: object = {}, who = "svc-a") => ({
  eventTime: at(i),
  eventSource: `${source}.amazonaws.com`,
  eventName: name,
  awsRegion: "us-east-1",
  sourceIPAddress: "198.51.100.7",
  userAgent: "aws-cli/2.20.0",
  recipientAccountId: ACCT,
  userIdentity: { type: "IAMUser", arn: `arn:aws:iam::${ACCT}:user/${who}`, accountId: ACCT, userName: who },
  ...over,
});
const many = (f: (i: number) => object) => Array.from({ length: 20 }, (_, i) => f(i)) as never[];
const SWEEP_RECORDS: Record<string, never[]> = {
  "refused-actions": many((i) => aws(i, "ec2", `DescribeThing${i}`, { errorCode: "AccessDenied" })),
  "identity-checks": many((i) => aws(i, "sts", "GetCallerIdentity", {}, `u${i}`)),
  "role-guessing": many((i) =>
    aws(i, "sts", "AssumeRole", {
      errorCode: "AccessDenied",
      requestParameters: { roleArn: `arn:aws:iam::${ACCT}:role/app-${i}` },
    }),
  ),
  "startup-data": many((i) =>
    aws(i, "ec2", "DescribeInstanceAttribute", {
      requestParameters: { instanceId: `i-${i}`, attribute: "userData" },
    }),
  ),
  "secret-reads": many((i) =>
    aws(i, "secretsmanager", "GetSecretValue", { requestParameters: { secretId: `k${i}` } }),
  ),
};

describe("the possible-aof label", () => {
  it.each(SWEEP_KINDS)("is on the AWS sweep row: %s", (kind) => {
    const rows = awsSweeps(SWEEP_RECORDS[kind]);
    expect(rows.map((r) => r.description.startsWith(`${SWEEPS[kind].title}: `))).toEqual([true]);
    expect(labels(mapped(rows[0]))).toContain(LABEL);
  });

  it("is on a command burst, and changes neither its grade nor its techniques", () => {
    const burst = createServerCommandBurst({ importer: "windows-event" });
    const run = (i: number, c: string) =>
      burst.note(
        {
          timestamp: at(i),
          asset: "db01",
          parentName: "postgres",
          processName: "sh",
          commandLine: `sh -c '${c} ${i}'`,
        } as never,
        i,
      );
    for (let i = 0; i < 24; i += 1) run(i, ["whoami", "ls", "cat"][i % 3]);
    const [row] = burst.rows();
    const p = proposal(mapped(row));
    expect(p?.tags).toContain(LABEL);
    expect(p?.severity).toBeUndefined();
  });

  it("is on a burst of commands inside containers", () => {
    const burst = createServerCommandBurst({ importer: "windows-event" });
    for (let i = 0; i < 12; i += 1)
      burst.note(
        {
          timestamp: at(i),
          asset: "node-01",
          parentName: "runc",
          processName: ["id", "cat", "ls"][i % 3],
          commandLine: `${["id", "cat", "ls"][i % 3]} ${i}`,
        } as never,
        i,
      );
    expect(labels(mapped(burst.rows()[0]))).toContain(LABEL);
  });

  it("is on a database server that opens a shell", () => {
    const row = { description: "x", parentName: "postgres", processName: "sh", commandLine: "sh -c 'id'" };
    expect(labels(row)).toContain(LABEL);
  });

  it("is not on a single AWS call, the not-checked note, or a log line that copies a row's first words", () => {
    for (const row of [
      { description: "AWS AssumeRole (sts) by user/a - FAILED (AccessDenied)", sources: ["AWS CloudTrail"] },
      {
        description:
          "AWS secret-read sweep: 2 further sweeps in this upload beyond the 64 reported, not shown",
        sources: ["AWS CloudTrail"],
      },
      { description: "Command burst check: 9 commands were not checked for bursts, because" },
      { description: "AWS role-guessing sweep: user/a was refused 9 different roles", sources: ["Syslog"] },
      {
        description: "Command burst: 12 different commands started under web server nginx",
        sources: ["Syslog"],
      },
    ])
      expect(labels(row)).not.toContain(LABEL);
  });

  it("is given by exactly the rules this list names", () => {
    const giving = RULES.rules.filter((r) => r.tags.includes(LABEL)).map((r) => r.id);
    expect(giving.sort()).toEqual([
      "database_server_shell_burst_repeat",
      "database_server_shell_child",
      "possible_aof_aws_sweep",
      "possible_aof_command_burst",
      "possible_aof_user_agent",
    ]);
  });
});
