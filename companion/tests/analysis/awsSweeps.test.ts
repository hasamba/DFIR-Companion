import { describe, it, expect } from "vitest";
import {
  awsSweeps,
  CHECKED_IDENTITIES_MIN,
  REFUSED_ACTIONS_MIN,
  SWEEP_ROWS_MAX,
} from "../../src/analysis/awsSweeps.js";
import { parseCloudTrail } from "../../src/analysis/awsImport.js";

type Rec = Record<string, unknown>;
const ACCT = "123456789012";
const T0 = Date.parse("2026-11-01T10:00:00Z");
const at = (seconds: number): string => new Date(T0 + seconds * 1000).toISOString().replace(".000", "");
const CLI = "aws-cli/2.20.0 md/awscrt#0.23 ua/2.0 os/linux";

const BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)";

const user = (name: string, account = ACCT): Rec => ({
  type: "IAMUser",
  principalId: `AIDA${name.toUpperCase()}`,
  arn: `arn:aws:iam::${account}:user/${name}`,
  accountId: account,
  userName: name,
});
const session = (role: string, name: string, account = ACCT): Rec => ({
  type: "AssumedRole",
  principalId: `AROA${role.toUpperCase()}:${name}`,
  arn: `arn:aws:sts::${account}:assumed-role/${role}/${name}`,
  accountId: account,
  sessionContext: {
    sessionIssuer: { type: "Role", arn: `arn:aws:iam::${account}:role/${role}`, userName: role },
  },
});
const refused = (seconds: number, action: string, who: Rec, over: Rec = {}): Rec => ({
  eventTime: at(seconds),
  eventSource: "ec2.amazonaws.com",
  eventName: action,
  awsRegion: "us-east-1",
  sourceIPAddress: "198.51.100.7",
  userAgent: CLI,
  errorCode: "Client.UnauthorizedOperation",
  readOnly: true,
  recipientAccountId: ACCT,
  userIdentity: who,
  ...over,
});
const check = (seconds: number, who: Rec, over: Rec = {}): Rec => ({
  eventTime: at(seconds),
  eventSource: "sts.amazonaws.com",
  eventName: "GetCallerIdentity",
  awsRegion: "us-east-1",
  sourceIPAddress: "198.51.100.7",
  userAgent: CLI,
  readOnly: true,
  recipientAccountId: ACCT,
  userIdentity: who,
  ...over,
});
const times = <T>(n: number, f: (i: number) => T): T[] => Array.from({ length: n }, (_, i) => f(i));
const N = REFUSED_ACTIONS_MIN;
const M = CHECKED_IDENTITIES_MIN;

describe("awsSweeps — one identity refused on many different actions", () => {
  const sweep = (n: number, who: Rec = user("svc-a"), over: Rec = {}, step = 10): Rec[] =>
    times(n, (i) => refused(i * step, `DescribeThing${i}`, who, over));

  it("reports the sweep once, Medium, with the counts, the address and the client", () => {
    const rows = awsSweeps(sweep(N + 3));
    expect(rows).toHaveLength(1);
    expect(rows[0].severity).toBe("Medium");
    expect(rows[0].timestamp).toBe("2026-11-01T10:00:00.000Z");
    expect(rows[0].description).toContain("AWS refused-action sweep");
    expect(rows[0].description).toContain("user/svc-a");
    expect(rows[0].description).toContain(`refused ${N + 3} different actions`);
    expect(rows[0].description).toContain("198.51.100.7");
    expect(rows[0].description).toContain("aws-cli/2.20.0");
    expect(rows[0].canonical?.evidence.rawRecords).toHaveLength(N + 3);
  });

  it("stays silent one action below the threshold", () => {
    expect(awsSweeps(sweep(N - 1))).toEqual([]);
    expect(awsSweeps(sweep(N))).toHaveLength(1);
  });

  it("counts different actions, not refusals", () => {
    expect(awsSweeps(times(500, (i) => refused(i, "DescribeInstances", user("svc-a"))))).toEqual([]);
  });

  it("tells the same action name in two services apart", () => {
    const half = Math.ceil(N / 2);
    const two = ["ec2", "rds"].flatMap((s) =>
      times(half, (i) => refused(i, `ListTags${i}`, user("svc-a"), { eventSource: `${s}.amazonaws.com` })),
    );
    expect(awsSweeps(two)).toHaveLength(1);
  });

  it("needs them inside ten minutes, whatever order the export lists them in", () => {
    expect(awsSweeps(sweep(N, user("svc-a"), {}, 120))).toEqual([]);
    expect(awsSweeps([...sweep(N)].reverse())).toHaveLength(1);
  });

  it("never adds two identities together", () => {
    const mixed = times(N + 5, (i) => refused(i, `DescribeThing${i}`, user(i % 2 ? "svc-a" : "svc-b")));
    expect(awsSweeps(mixed)).toEqual([]);
  });

  it("follows a role across its sessions, but keeps the people of one SSO role apart", () => {
    const by = (role: string) =>
      times(N, (i) => refused(i, `DescribeThing${i}`, session(role, `person${i % 3}`)));
    expect(awsSweeps(by("app-role"))).toHaveLength(1);
    expect(awsSweeps(by("AWSReservedSSO_Developer_0123456789abcdef"))).toEqual([]);
  });

  it("reads the role from the session's own ARN when the record has no issuer ARN", () => {
    const bare = (i: number): Rec => ({
      type: "AssumedRole",
      arn: `arn:aws:sts::${ACCT}:assumed-role/scanner/s${i}`,
      accountId: ACCT,
    });
    const rows = awsSweeps(times(N, (i) => refused(i, `DescribeThing${i}`, bare(i))));
    expect(rows).toHaveLength(1);
    expect(rows[0].description).toContain("role/scanner");
  });

  it("says that an approved scanner looks the same", () => {
    expect(awsSweeps(sweep(N))[0].description).toContain("approved security scanner");
  });

  it("ignores not-found answers, dry-run answers and successful calls", () => {
    for (const errorCode of ["NoSuchEntityException", "Client.DryRunOperation", ""])
      expect(awsSweeps(sweep(N + 5, user("svc-a"), { errorCode }))).toEqual([]);
  });

  it("ignores calls an AWS service made, for itself or for a caller", () => {
    expect(awsSweeps(sweep(N + 5, { type: "AWSService", invokedBy: "config.amazonaws.com" }))).toEqual([]);
    expect(
      awsSweeps(sweep(N + 5, { ...session("svc", "x"), invokedBy: "cloudformation.amazonaws.com" })),
    ).toEqual([]);
  });

  it("never pools callers the record does not identify", () => {
    expect(awsSweeps(sweep(N + 5, { type: "AWSAccount", accountId: "ANONYMOUS_PRINCIPAL" }))).toEqual([]);
    expect(awsSweeps(sweep(N + 5, {}))).toEqual([]);
  });

  it("is Low when it takes AWS console calls to reach the threshold", () => {
    const [row] = awsSweeps(
      sweep(N + 5, user("svc-a"), { sessionCredentialFromConsole: "true", userAgent: BROWSER }),
    );
    expect(row.severity).toBe("Low");
    expect(row.description).toContain("AWS web console");
    const mixed = [
      ...sweep(N),
      ...times(5, (i) => refused(i, `Console${i}`, user("svc-a"), { sessionCredentialFromConsole: "true" })),
    ];
    expect(awsSweeps(mixed)[0].severity).toBe("Medium");
  });

  it("is Medium when a console-issued credential is used from a command line or a script", () => {
    const from = { sessionCredentialFromConsole: "true" };
    const grade = (over: Rec) => awsSweeps(sweep(N, user("svc-a"), { ...from, ...over }))[0].severity;
    expect(grade({ userAgent: BROWSER })).toBe("Low");
    expect(grade({ userAgent: BROWSER, tlsDetails: { tlsVersion: "TLSv1.3" } })).toBe("Medium");
    expect(grade({ userAgent: CLI })).toBe("Medium");
    expect(grade({ userAgent: "Boto3/1.40.0 md/Botocore#1.40.0" })).toBe("Medium");
  });

  it("counts an Identity Center user who has no ARN, each person apart", () => {
    const person = (id: string): Rec => ({
      type: "IdentityCenterUser",
      accountId: ACCT,
      onBehalfOf: {
        userId: id,
        identityStoreArn: `arn:aws:identitystore::${ACCT}:identitystore/d-1234567890`,
      },
    });
    expect(awsSweeps(sweep(N, person("user-a")))).toHaveLength(1);
    expect(awsSweeps(times(N, (i) => refused(i, `DescribeThing${i}`, person(`user-${i % 2}`))))).toEqual([]);
  });

  it("cites a record for every action it counted before it cites repeats", () => {
    const repeats = times(200, (i) => refused(i, "DescribeThing0", user("svc-a")));
    const others = times(N - 1, (i) => refused(300 + i, `Late${i}`, user("svc-a")));
    const cited = awsSweeps([...repeats, ...others])[0].canonical?.evidence.rawRecords.map((r) => r.locator);
    for (const i of times(N - 1, (n) => 200 + n)) expect(cited).toContain(`record:${i}`);
    expect(cited).toHaveLength(50);
  });

  it("names the identity by its ARN in the structured fields", () => {
    const [byRole] = awsSweeps(
      times(N, (i) => refused(i, `DescribeThing${i}`, session("app-role", `s${i % 2}`))),
    );
    expect(byRole.canonical?.actor?.id).toBe(`arn:aws:iam::${ACCT}:role/app-role`);
    expect(awsSweeps(sweep(N))[0].canonical?.actor?.id).toBe(`arn:aws:iam::${ACCT}:user/svc-a`);
  });

  it("reports two sweeps far apart as two rows with different keys", () => {
    const later = sweep(N).map((r, i) => ({ ...r, eventTime: at(7200 + i) }));
    const rows = awsSweeps([...sweep(N), ...later]);
    expect(rows).toHaveLength(2);
    expect(rows[0].aggKey).not.toBe(rows[1].aggKey);
  });
});

describe("awsSweeps — one address checking many identities", () => {
  const keys = (n: number, over: Rec = {}, step = 20): Rec[] =>
    times(n, (i) => check(i * step, user(`user${i}`), over));

  it("reports the address once, Medium, and names the identities", () => {
    const rows = awsSweeps(keys(M + 1));
    expect(rows).toHaveLength(1);
    expect(rows[0].severity).toBe("Medium");
    expect(rows[0].description).toContain("AWS identity-check sweep");
    expect(rows[0].description).toContain("198.51.100.7");
    expect(rows[0].description).toContain(`${M + 1} different identities`);
    expect(rows[0].description).toContain("user/user0");
    expect(rows[0].canonical?.network?.source?.address).toBe("198.51.100.7");
  });

  it("stays silent below the threshold, outside the window, and for one identity asking often", () => {
    expect(awsSweeps(keys(M - 1))).toEqual([]);
    expect(awsSweeps(keys(M, {}, 400))).toEqual([]);
    expect(awsSweeps(times(50, (i) => check(i, user("user0"))))).toEqual([]);
  });

  it("counts a role once, over its sessions and over the accounts that share its name", () => {
    expect(awsSweeps(times(20, (i) => check(i, session("app-role", `i-${i}`))))).toEqual([]);
    expect(
      awsSweeps(times(20, (i) => check(i, session("OrgAdmin", "me", String(100000000000 + i))))),
    ).toEqual([]);
  });

  it("does not count a record without a real address", () => {
    expect(awsSweeps(keys(M + 5, { sourceIPAddress: "eks.amazonaws.com" }))).toEqual([]);
    expect(awsSweeps(keys(M + 5, { sourceIPAddress: undefined }))).toEqual([]);
  });

  it("is Low when the calls look like EKS / Vault login checks or Terraform", () => {
    for (const userAgent of [
      "Go-http-client/1.1",
      "APN/1.0 HashiCorp/1.0 Terraform/1.9.0 aws-sdk-go-v2/1.30",
    ]) {
      const [row] = awsSweeps(keys(M + 5, { userAgent }));
      expect(row.severity).toBe("Low");
      expect(row.description).toContain("can be forged");
    }
    expect(
      awsSweeps([...keys(M), check(5, user("other"), { userAgent: "Go-http-client/1.1" })])[0].severity,
    ).toBe("Medium");
  });

  it("does not let a caller's text break the row", () => {
    const [row] = awsSweeps(keys(M, { userAgent: "x] [forged\nline" }));
    expect(row.description).not.toContain("\n");
    expect(row.description).not.toContain("[forged");
  });
});

describe("awsSweeps — bounds and wiring", () => {
  const many = times(SWEEP_ROWS_MAX + 2, (u) =>
    times(N, (i) =>
      refused(u * 60 + i, `DescribeThing${i}`, user(`u${u}`), { sourceIPAddress: "198.51.100.9" }),
    ),
  ).flat();

  it("caps the rows and says how many are not shown", () => {
    const rows = awsSweeps(many);
    expect(rows).toHaveLength(SWEEP_ROWS_MAX + 1);
    expect(rows.at(-1)?.description).toContain("2 further");
    expect(rows.at(-1)?.aggKey).toContain("|omitted");
  });

  it("skips blanked records but keeps the others' positions", () => {
    const records = [{}, {}, ...times(N, (i) => refused(i, `DescribeThing${i}`, user("svc-a")))];
    expect(awsSweeps(records)[0].canonical?.evidence.rawRecords[0].locator).toBe("record:2");
  });

  it("reaches the importer's events, after the row limit and beside the source rows", () => {
    const records = times(N + 5, (i) => refused(i, `DescribeThing${i}`, user("svc-a")));
    const r = parseCloudTrail("", { records, maxEvents: 3 });
    expect(r.kept).toBe(3);
    const row = r.events.find((e) => e.description.startsWith("AWS refused-action sweep"));
    expect(row?.severity).toBe("Medium");
    expect(row?.description).toContain(`refused ${N + 5} different actions`);
  });

  it("says when it was built over a live collection", () => {
    const records = times(N, (i) => refused(i, `DescribeThing${i}`, user("svc-a")));
    expect(awsSweeps(records)[0].description).toContain("this upload");
    expect(
      awsSweeps(records, { kind: "collection", pages: 2, uploadId: "collection:c1" })[0].description,
    ).toContain("this collection");
  });
});
