import { describe, it, expect } from "vitest";
import type { Finding } from "../../src/analysis/stateTypes.js";
import {
  pushFindingToJira,
  pushFindingsToJira,
  type JiraExportStoreLike,
} from "../../src/integrations/jira/jiraPush.js";
import { JiraApiError, type JiraClientLike } from "../../src/integrations/jira/jiraClient.js";

function makeFinding(partial: Partial<Finding> = {}): Finding {
  return {
    id: "finding-1",
    title: "Suspicious PowerShell download cradle",
    description: "Encoded PowerShell payload downloaded from 192.0.2.5.",
    severity: "high",
    confidence: 82,
    relatedIocs: ["ioc-1"],
    relatedEventIds: ["evt-1"],
    sourceScreenshots: [],
    mitreTechniques: ["T1059.001"],
    firstSeen: "2026-07-24T10:00:00Z",
    ...partial,
  } as Finding;
}

function inMemoryStore(
  initial: {
    issueRefs: Record<string, { id: string; key: string; url?: string; projectKey?: string }>;
    lastExportedAt: string;
  } = { issueRefs: {}, lastExportedAt: "" },
): JiraExportStoreLike {
  let state = { ...initial, issueRefs: { ...initial.issueRefs } };
  return {
    load: async () => ({ ...state, issueRefs: { ...state.issueRefs } }),
    save: async (_caseId, refs) => {
      state = { ...state, issueRefs: { ...state.issueRefs, ...refs } };
    },
  };
}

function mockClient(): { client: JiraClientLike; calls: unknown[]; created: number; updated: string[] } {
  const calls: unknown[] = [];
  const tally = { created: 0, updated: [] as string[] };
  const client: JiraClientLike = {
    me: async () => {
      calls.push("me");
      return { id: "user-1", displayName: "Analyst" };
    },
    createIssue: async (body) => {
      calls.push(body);
      tally.created += 1;
      return { id: "issue-100", key: "IR-42", url: "https://jira.example.com/browse/IR-42" };
    },
    // Jira answers a real edit with 204, so the mock mirrors that: key echoed back, no id/url.
    updateIssue: async (idOrKey, body) => {
      calls.push(body);
      tally.updated.push(idOrKey);
      return { id: "", key: idOrKey, url: undefined };
    },
  };
  return {
    client,
    calls,
    get created() {
      return tally.created;
    },
    get updated() {
      return tally.updated;
    },
  };
}

describe("pushFindingToJira", () => {
  it("creates a Jira issue from a high-severity finding", async () => {
    const { client, calls } = mockClient();
    const store = inMemoryStore();
    const result = await pushFindingToJira(client, store, {
      caseId: "case-a",
      projectKey: "IR",
      finding: makeFinding(),
    });

    expect(calls[0]).toBe("me");
    expect(result.created).toBe(true);
    expect(result.issue.key).toBe("IR-42");
    const body = calls[1] as { priority?: string; summary: string; labels: string[]; description?: string };
    expect(body.priority).toBe("High");
    expect(body.summary).toContain("case-a");
    expect(body.labels).toContain("dfir-companion");
    expect(body.description).toContain("Encoded PowerShell");
  });

  it("UPDATES the remembered issue on re-push instead of creating a duplicate", async () => {
    const mock = mockClient();
    const store = inMemoryStore({
      issueRefs: { "finding-1": { id: "x", key: "IR-1", url: "https://jira.example.com/browse/IR-1" } },
      lastExportedAt: "",
    });
    const result = await pushFindingToJira(mock.client, store, {
      caseId: "case-a",
      projectKey: "IR",
      finding: makeFinding(),
    });

    expect(result.created).toBe(false);
    expect(result.updated).toBe(true);
    expect(mock.created).toBe(0); // no duplicate issue
    expect(mock.updated).toEqual(["IR-1"]); // edited the one we already opened
    // The 204 edit response must not blank out the id/url the create response gave us.
    expect(result.issue).toEqual({
      id: "x",
      key: "IR-1",
      url: "https://jira.example.com/browse/IR-1",
      projectKey: "IR",
    });
  });

  it("pushing the same finding twice creates once, then updates", async () => {
    const mock = mockClient();
    const store = inMemoryStore();
    const input = { caseId: "case-a", projectKey: "IR", finding: makeFinding() };

    const first = await pushFindingToJira(mock.client, store, input);
    const second = await pushFindingToJira(mock.client, store, input);

    expect(first.created).toBe(true);
    expect(second.created).toBe(false);
    expect(second.updated).toBe(true);
    expect(mock.created).toBe(1);
    expect(mock.updated).toEqual(["IR-42"]);
  });

  it("remembers the created issue in the store", async () => {
    const { client } = mockClient();
    const store = inMemoryStore();
    await pushFindingToJira(client, store, { caseId: "case-a", projectKey: "IR", finding: makeFinding() });
    const saved = await store.load("case-a");
    expect(saved.issueRefs["finding-1"]).toEqual({
      id: "issue-100",
      key: "IR-42",
      url: "https://jira.example.com/browse/IR-42",
      projectKey: "IR",
    });
  });
});

// A client that files one issue per finding and can be told to reject specific ones, so a batch
// can be checked for "the failure is reported, the rest still go".
function bulkClient(failTitles: string[] = []): JiraClientLike {
  let n = 0;
  return {
    me: async () => ({ id: "user-1", displayName: "Analyst" }),
    createIssue: async (body) => {
      if (failTitles.some((t) => body.summary.includes(t)))
        throw new Error("Jira rejected the request: summary too long");
      n += 1;
      return { id: `issue-${n}`, key: `IR-${n}`, url: `https://jira.example.com/browse/IR-${n}` };
    },
    updateIssue: async (idOrKey) => ({
      id: "",
      key: idOrKey,
      url: `https://jira.example.com/browse/${idOrKey}`,
    }),
  };
}

describe("pushFindingsToJira", () => {
  it("files one issue per finding and counts them", async () => {
    const store = inMemoryStore();
    const findings = [makeFinding(), makeFinding({ id: "finding-2", title: "Persistence via Run key" })];
    const result = await pushFindingsToJira(bulkClient(), store, {
      caseId: "case-a",
      projectKey: "IR",
      findings,
    });

    expect(result).toMatchObject({ created: 2, updated: 0, skipped: 0 });
    expect(result.issues.map((i) => i.findingId)).toEqual(["finding-1", "finding-2"]);
    expect(result.issues.map((i) => i.key)).toEqual(["IR-1", "IR-2"]);
    expect(result.warnings).toEqual([]);
  });

  it("keeps going when one finding fails, and reports which one", async () => {
    const store = inMemoryStore();
    const findings = [
      makeFinding(),
      makeFinding({ id: "finding-2", title: "Persistence via Run key" }),
      makeFinding({ id: "finding-3", title: "Exfil over DNS" }),
    ];
    const result = await pushFindingsToJira(bulkClient(["Persistence via Run key"]), store, {
      caseId: "case-a",
      projectKey: "IR",
      findings,
    });

    expect(result).toMatchObject({ created: 2, updated: 0, skipped: 1 });
    expect(result.issues.map((i) => i.findingId)).toEqual(["finding-1", "finding-3"]);
    expect(result.warnings).toHaveLength(1);
    expect(result.warnings[0]).toContain("Persistence via Run key");
    expect(result.warnings[0]).toContain("summary too long");
  });

  it("UPDATES the findings already pushed and creates only the new ones", async () => {
    const store = inMemoryStore({
      issueRefs: { "finding-1": { id: "issue-9", key: "IR-9", url: "https://jira.example.com/browse/IR-9" } },
      lastExportedAt: "",
    });
    const findings = [makeFinding(), makeFinding({ id: "finding-2", title: "Persistence via Run key" })];
    const result = await pushFindingsToJira(bulkClient(), store, {
      caseId: "case-a",
      projectKey: "IR",
      findings,
    });

    expect(result).toMatchObject({ created: 1, updated: 1, skipped: 0 });
    const saved = await store.load("case-a");
    expect(Object.keys(saved.issueRefs).sort()).toEqual(["finding-1", "finding-2"]);
  });

  it("offers the first issue url so the dashboard can link the batch", async () => {
    const store = inMemoryStore();
    const result = await pushFindingsToJira(bulkClient(), store, {
      caseId: "case-a",
      projectKey: "IR",
      findings: [makeFinding()],
    });
    expect(result.issueUrl).toBe("https://jira.example.com/browse/IR-1");
  });

  it("does nothing on an empty batch", async () => {
    const store = inMemoryStore();
    const result = await pushFindingsToJira(bulkClient(), store, {
      caseId: "case-a",
      projectKey: "IR",
      findings: [],
    });
    expect(result).toMatchObject({ created: 0, updated: 0, skipped: 0, warnings: [] });
    expect(result.issues).toEqual([]);
  });
});

describe("#3199 -- Jira push files a dismissed finding at its effective severity", () => {
  it("files a dismissed Critical at Lowest and says it was dismissed", async () => {
    const { client, calls } = mockClient();
    await pushFindingToJira(client, inMemoryStore(), {
      caseId: "case-a",
      projectKey: "IR",
      finding: makeFinding({ severity: "Critical", status: "dismissed" }),
    });
    const body = calls[1] as { priority?: string; description: string };
    expect(body.priority).toBe("Lowest");
    expect(body.description).toContain("Severity: Info (dismissed — originally graded Critical)");
    expect(body.description).toContain("Status: dismissed");
  });

  it("lowers an already-open ticket on re-push (the update body carries Lowest, not nothing)", async () => {
    const { client, calls, updated } = mockClient();
    const store = inMemoryStore({ issueRefs: { "finding-1": { id: "1", key: "IR-7" } }, lastExportedAt: "" });
    await pushFindingToJira(client, store, {
      caseId: "case-a",
      projectKey: "IR",
      finding: makeFinding({ severity: "Critical", status: "dismissed" }),
    });
    expect(updated).toEqual(["IR-7"]);
    expect((calls[1] as { priority?: string }).priority).toBe("Lowest");
  });

  it("keeps an open Critical at Highest and maps an open Info finding to Lowest", async () => {
    const a = mockClient();
    await pushFindingToJira(a.client, inMemoryStore(), {
      caseId: "case-a",
      projectKey: "IR",
      finding: makeFinding({ severity: "Critical", status: "open" }),
    });
    const crit = a.calls[1] as { priority?: string; description: string };
    expect(crit.priority).toBe("Highest");
    expect(crit.description).toContain("Severity: Critical");
    expect(crit.description).toContain("Status: open");

    const b = mockClient();
    await pushFindingToJira(b.client, inMemoryStore(), {
      caseId: "case-a",
      projectKey: "IR",
      finding: makeFinding({ severity: "Info", status: "open" }),
    });
    expect((b.calls[1] as { priority?: string }).priority).toBe("Lowest");
  });
});

describe("#3196 -- Jira re-push to a different project files a new issue there", () => {
  // Records `create:<PROJECT>` / `update:<KEY>` and numbers keys per project, like Jira does.
  function projectClient(siteUrl?: string): { client: JiraClientLike; log: string[] } {
    const log: string[] = [];
    const seq: Record<string, number> = {};
    const site = siteUrl ?? "https://jira.example.test";
    const client: JiraClientLike = {
      siteUrl,
      me: async () => ({ id: "user-1" }),
      createIssue: async (body) => {
        log.push(`create:${body.projectKey}`);
        seq[body.projectKey] = (seq[body.projectKey] ?? 0) + 1;
        const key = `${body.projectKey}-${seq[body.projectKey]}`;
        return { id: `id-${key}`, key, url: `${site}/browse/${key}` };
      },
      updateIssue: async (idOrKey) => {
        log.push(`update:${idOrKey}`);
        return { id: "", key: idOrKey, url: undefined };
      },
    };
    return { client, log };
  }

  const push = (client: JiraClientLike, store: JiraExportStoreLike, projectKey: string) =>
    pushFindingToJira(client, store, { caseId: "case-a", projectKey, finding: makeFinding() });

  it("files a new issue in the chosen project and warns that the old one was not changed", async () => {
    const { client, log } = projectClient();
    const store = inMemoryStore();
    await push(client, store, "FIRST");
    const result = await push(client, store, "SECOND");
    expect(log).toEqual(["create:FIRST", "create:SECOND"]);
    expect(result).toMatchObject({ created: true, updated: false });
    expect(result.issue.key).toBe("SECOND-1");
    expect(result.warnings).toHaveLength(1);
    expect(result.warnings[0]).toContain("FIRST-1");
    expect(result.warnings[0]).toContain("SECOND-1");
    expect((await store.load("case-a")).issueRefs["finding-1"]).toMatchObject({
      key: "SECOND-1",
      projectKey: "SECOND",
    });
  });

  it("still updates the same issue when the project is unchanged", async () => {
    const { client, log } = projectClient();
    const store = inMemoryStore();
    await push(client, store, "FIRST");
    const result = await push(client, store, "first");
    expect(log).toEqual(["create:FIRST", "update:FIRST-1"]);
    expect(result).toMatchObject({ created: false, updated: true, warnings: [] });
    expect(result.issue.projectKey).toBe("FIRST");
  });

  it("reads the project of a legacy ref (no projectKey) from its issue key", async () => {
    const legacy = { issueRefs: { "finding-1": { id: "1", key: "FIRST-1" } }, lastExportedAt: "" };
    const same = projectClient();
    await push(same.client, inMemoryStore(legacy), "FIRST");
    expect(same.log).toEqual(["update:FIRST-1"]);

    const other = projectClient();
    await push(other.client, inMemoryStore(legacy), "SECOND");
    expect(other.log).toEqual(["create:SECOND"]);
  });

  it("files a new issue when the Jira site changed since the first push", async () => {
    const { client, log } = projectClient("https://new.example.test");
    const store = inMemoryStore({
      issueRefs: {
        "finding-1": {
          id: "1",
          key: "FIRST-1",
          url: "https://old.example.test/browse/FIRST-1",
          projectKey: "FIRST",
        },
      },
      lastExportedAt: "",
    });
    const result = await push(client, store, "FIRST");
    expect(log).toEqual(["create:FIRST"]);
    expect(result.warnings[0]).toContain("FIRST-1");
  });
});

// #3792: a remembered issue that was deleted (or is no longer visible) answers 404 on update.
// That must file a new issue instead of failing the finding forever.
describe("pushFindingToJira — stale remembered issue (#3792)", () => {
  function staleClient(updateError: Error): {
    client: JiraClientLike;
    log: string[];
  } {
    const log: string[] = [];
    let next = 50;
    const client: JiraClientLike = {
      me: async () => ({ id: "user-1", displayName: "Analyst" }),
      createIssue: async (body) => {
        next += 1;
        log.push(`create:${body.projectKey}`);
        return { id: `id-${next}`, key: `IR-${next}`, url: `https://jira.example.com/browse/IR-${next}` };
      },
      updateIssue: async (idOrKey) => {
        log.push(`update:${idOrKey}`);
        if (idOrKey === "IR-7") throw updateError;
        return { id: "", key: idOrKey, url: undefined };
      },
    };
    return { client, log };
  }

  const staleStore = () =>
    inMemoryStore({
      issueRefs: { "finding-1": { id: "7", key: "IR-7", projectKey: "IR" } },
      lastExportedAt: "",
    });

  const push = (client: JiraClientLike, store: JiraExportStoreLike) =>
    pushFindingToJira(client, store, { caseId: "case-a", projectKey: "IR", finding: makeFinding() });

  it("files a new issue and replaces the stale ref when the update answers 404", async () => {
    const { client, log } = staleClient(new JiraApiError("Jira resource not found", 404, "notfound"));
    const store = staleStore();
    const result = await push(client, store);
    expect(result.created).toBe(true);
    expect(result.updated).toBe(false);
    expect(result.issue.key).toBe("IR-51");
    expect(log).toEqual(["update:IR-7", "create:IR"]);
    expect(result.warnings).toHaveLength(1);
    expect(result.warnings[0]).toContain("IR-7");
    expect(result.warnings[0]).toContain("IR-51");
    expect(result.warnings[0]).toContain("no longer exists");
    const saved = await store.load("case-a");
    expect(saved.issueRefs["finding-1"]?.key).toBe("IR-51");
  });

  it("updates the new issue on the next push, so the failure does not repeat", async () => {
    const { client, log } = staleClient(new JiraApiError("Jira resource not found", 404, "notfound"));
    const store = staleStore();
    await push(client, store);
    const second = await push(client, store);
    expect(second.updated).toBe(true);
    expect(second.created).toBe(false);
    expect(second.warnings).toEqual([]);
    expect(log).toEqual(["update:IR-7", "create:IR", "update:IR-51"]);
  });

  it.each([
    ["auth", 401],
    ["permission", 403],
    ["http", 500],
  ] as const)("still fails on a %s error and files nothing", async (kind, status) => {
    const { client, log } = staleClient(new JiraApiError(`Jira ${kind}`, status, kind));
    const store = staleStore();
    await expect(push(client, store)).rejects.toThrow(`Jira ${kind}`);
    expect(log).toEqual(["update:IR-7"]);
    const saved = await store.load("case-a");
    expect(saved.issueRefs["finding-1"]?.key).toBe("IR-7");
  });

  it("counts a 404 finding as created in a bulk push, not skipped", async () => {
    const { client } = staleClient(new JiraApiError("Jira resource not found", 404, "notfound"));
    const result = await pushFindingsToJira(client, staleStore(), {
      caseId: "case-a",
      projectKey: "IR",
      findings: [makeFinding()],
    });
    expect(result).toMatchObject({ created: 1, updated: 0, skipped: 0 });
    expect(result.warnings[0]).toContain("IR-7");
  });
});
