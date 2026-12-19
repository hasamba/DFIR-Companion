import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { ClickUpApiError, ClickUpClient } from "../../src/integrations/clickup/clickupClient.js";
import { RESPONSE_SIZE_LIMITS, ResponseTooLargeError } from "../../src/providers/boundedResponse.js";
import { ClickUpExportStore } from "../../src/integrations/clickup/clickupExportStore.js";
import { pushPlaybookToClickUp, type ClickUpClientLike } from "../../src/integrations/clickup/clickupPush.js";
import {
  clickupPriority,
  clickupStatusCandidates,
  resolveClickUpStatus,
  mapPlaybookTaskToClickUp,
} from "../../src/integrations/clickup/clickupMap.js";
import type { PlaybookTask } from "../../src/integrations/clickup/../../analysis/playbook.js";

const NOW = "2026-06-10T00:00:00.000Z";
function task(over: Partial<PlaybookTask> = {}): PlaybookTask {
  return {
    id: "next_step:s1",
    title: "Isolate DC01",
    description: "Active C2",
    status: "todo",
    priority: "high",
    source: "next_step",
    sourceKey: "next_step:s1",
    order: 0,
    createdAt: NOW,
    updatedAt: NOW,
    ...over,
  };
}

describe("clickupMap", () => {
  it("maps playbook priority → ClickUp priority int", () => {
    expect(clickupPriority("critical")).toBe(1);
    expect(clickupPriority("high")).toBe(2);
    expect(clickupPriority("medium")).toBe(3);
    expect(clickupPriority("low")).toBe(4);
  });

  it("resolves a playbook status to an existing list status (case-insensitive), else undefined", () => {
    expect(resolveClickUpStatus(["to do", "in progress", "complete"], "done")).toBe("complete");
    expect(resolveClickUpStatus(["To Do", "In Progress", "Complete"], "in_progress")).toBe("in progress");
    expect(resolveClickUpStatus(["backlog"], "todo")).toBe("backlog");
    expect(resolveClickUpStatus(["weird-only"], "todo")).toBeUndefined();
    expect(clickupStatusCandidates("skipped")[0]).toBe("closed");
  });

  it("builds a task body with name/description/priority/status and a parsed due date", () => {
    const body = mapPlaybookTaskToClickUp(task({ assignee: "ana", dueDate: "2026-06-15" }), "to do");
    expect(body.name).toBe("Isolate DC01");
    expect(body.priority).toBe(2);
    expect(body.status).toBe("to do");
    expect(body.description).toContain("Assignee: ana");
    expect(body.description).toContain("DFIR Companion");
    expect(body.due_date).toBe(Date.parse("2026-06-15"));
  });

  it("omits status when unresolved and due_date when unparseable", () => {
    const body = mapPlaybookTaskToClickUp(task({ dueDate: "not-a-date" }));
    expect(body.status).toBeUndefined();
    expect(body.due_date).toBeUndefined();
  });
});

describe("ClickUpClient (HTTP via injected fetch)", () => {
  it("sends the token in the Authorization header and reads list statuses", async () => {
    let seenAuth = "";
    const fetchFn = (async (_url: string, init: RequestInit) => {
      seenAuth = (init.headers as Record<string, string>).Authorization;
      return new Response(JSON.stringify({ statuses: [{ status: "To Do" }, { status: "Complete" }] }), {
        status: 200,
      });
    }) as unknown as typeof fetch;
    const client = new ClickUpClient({ token: "pk_123", fetchFn });
    expect(await client.listStatuses("L1")).toEqual(["to do", "complete"]);
    expect(seenAuth).toBe("pk_123");
  });

  it("maps a 401 to an actionable auth error", async () => {
    const fetchFn = (async () =>
      new Response(JSON.stringify({ err: "Token invalid" }), { status: 401 })) as unknown as typeof fetch;
    const client = new ClickUpClient({ token: "bad", fetchFn });
    await expect(client.me()).rejects.toThrow(/auth failed/i);
  });
});

class MockClickUp implements ClickUpClientLike {
  statuses = ["to do", "in progress", "complete"];
  created: { listId: string; body: unknown }[] = [];
  updated: { taskId: string; body: unknown }[] = [];
  failTitles = new Set<string>();
  updateErrors = new Map<string, Error>(); // task id → error its update throws
  private seq = 1;
  async me() {
    return { id: "u1", username: "tester" };
  }
  async listStatuses() {
    return this.statuses;
  }
  async createTask(listId: string, body: { name: string }) {
    if (this.failTitles.has(body.name)) throw new Error("boom");
    this.created.push({ listId, body });
    return { id: `ct${this.seq++}`, url: `https://app.clickup.com/t/ct${this.seq}` };
  }
  async updateTask(taskId: string, body: unknown) {
    const err = this.updateErrors.get(taskId);
    if (err) throw err;
    this.updated.push({ taskId, body });
    return { id: taskId };
  }
}

describe("pushPlaybookToClickUp", () => {
  let store: ClickUpExportStore;
  beforeEach(async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-clickup-"));
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    store = new ClickUpExportStore(cases);
  });

  it("creates tasks for new playbook tasks, mapping status, and remembers the ClickUp ids", async () => {
    const m = new MockClickUp();
    const res = await pushPlaybookToClickUp(
      m,
      {
        caseId: "c1",
        listId: "L1",
        tasks: [
          task({ id: "next_step:s1", status: "in_progress" }),
          task({ id: "custom:1", title: "Notify", status: "done" }),
        ],
      },
      store,
      NOW,
    );
    expect(res.created).toBe(2);
    expect(res.updated).toBe(0);
    expect((m.created[0].body as { status: string }).status).toBe("in progress");
    expect((m.created[1].body as { status: string }).status).toBe("complete");
    const saved = await store.load("c1");
    expect(saved.listId).toBe("L1");
    expect(Object.keys(saved.taskIds)).toEqual(["next_step:s1", "custom:1"]);
  });

  it("UPDATES an already-exported task on re-push instead of creating a duplicate", async () => {
    const m = new MockClickUp();
    await pushPlaybookToClickUp(m, { caseId: "c1", listId: "L1", tasks: [task()] }, store, NOW);
    const res2 = await pushPlaybookToClickUp(
      m,
      { caseId: "c1", listId: "L1", tasks: [task({ status: "done" })] },
      store,
      NOW,
    );
    expect(res2.created).toBe(0);
    expect(res2.updated).toBe(1);
    expect(m.updated[0].taskId).toBe("ct1");
  });

  it("records a warning and counts a skip when a task fails to create", async () => {
    const m = new MockClickUp();
    m.failTitles.add("Isolate DC01");
    const res = await pushPlaybookToClickUp(m, { caseId: "c1", listId: "L1", tasks: [task()] }, store, NOW);
    expect(res.skipped).toBe(1);
    expect(res.created).toBe(0);
    expect(res.warnings[0]).toContain("Isolate DC01");
  });

  it("re-push after the task was deleted in ClickUp creates a new task, replaces the stored id and warns (#3815)", async () => {
    await store.record("c1", { listId: "L1", taskIds: { "next_step:s1": "old-1" } });
    const m = new MockClickUp();
    m.updateErrors.set(
      "old-1",
      new ClickUpApiError("ClickUp not found — check the list id", 404, "notfound"),
    );
    const res = await pushPlaybookToClickUp(m, { caseId: "c1", listId: "L1", tasks: [task()] }, store, NOW);
    expect(res.created).toBe(1);
    expect(res.updated).toBe(0);
    expect(res.skipped).toBe(0);
    expect(res.warnings.some((w) => w.includes("old-1") && w.includes("ct1"))).toBe(true);
    const saved = await store.load("c1");
    expect(saved.taskIds["next_step:s1"]).toBe("ct1");

    const res2 = await pushPlaybookToClickUp(m, { caseId: "c1", listId: "L1", tasks: [task()] }, store, NOW);
    expect(res2.updated).toBe(1);
    expect(res2.created).toBe(0);
    expect(m.updated.at(-1)?.taskId).toBe("ct1");
  });

  it("a non-404 update failure still skips and keeps the stored id (#3815)", async () => {
    await store.record("c1", { listId: "L1", taskIds: { "next_step:s1": "old-1" } });
    const m = new MockClickUp();
    m.updateErrors.set("old-1", new ClickUpApiError("ClickUp auth failed", 401, "auth"));
    const res = await pushPlaybookToClickUp(m, { caseId: "c1", listId: "L1", tasks: [task()] }, store, NOW);
    expect(res.skipped).toBe(1);
    expect(res.created).toBe(0);
    expect(m.created).toHaveLength(0);
    const saved = await store.load("c1");
    expect(saved.taskIds["next_step:s1"]).toBe("old-1");
  });
});

// #3900 — a 200 login/proxy/maintenance page is never an empty success.
describe("ClickUpClient on a 200 HTML page (#3900)", () => {
  const html = () =>
    new Response("<html>Sign in</html>", { status: 200, headers: { "content-type": "text/html" } });
  const htmlClient = () => new ClickUpClient({ token: "pk_1", fetchFn: async () => html() });

  it("me() rejects instead of passing the auth check", async () => {
    await expect(htmlClient().me()).rejects.toThrow(
      /invalid JSON from ClickUp.*retry once ClickUp is healthy/,
    );
  });

  it("createTask rejects with a ClickUpApiError of kind http", async () => {
    const err = await htmlClient()
      .createTask("L1", { name: "t" })
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ClickUpApiError);
    expect((err as ClickUpApiError).kind).toBe("http");
  });

  it("createTask rejects a 200 JSON reply that carries no task id", async () => {
    const fetchFn = (async () => new Response("{}", { status: 200 })) as unknown as typeof fetch;
    await expect(
      new ClickUpClient({ token: "pk_1", fetchFn }).createTask("L1", { name: "t" }),
    ).rejects.toThrow(/no task id/);
  });

  it("an empty 200 body still resolves", async () => {
    const fetchFn = (async () => new Response("", { status: 200 })) as unknown as typeof fetch;
    expect(await new ClickUpClient({ token: "pk_1", fetchFn }).listStatuses("L1")).toEqual([]);
  });

  it("a too-large 200 body still throws ResponseTooLargeError", async () => {
    const big = "x".repeat(RESPONSE_SIZE_LIMITS.json + 1);
    const fetchFn = (async () => new Response(big, { status: 200 })) as unknown as typeof fetch;
    await expect(new ClickUpClient({ token: "pk_1", fetchFn }).me()).rejects.toBeInstanceOf(
      ResponseTooLargeError,
    );
  });

  it("the push counts the task as skipped, not created, and records no task id", async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-clickup-html-"));
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const store = new ClickUpExportStore(cases);
    const fetchFn = (async (url: string) => {
      const u = String(url);
      if (u.endsWith("/user"))
        return new Response(JSON.stringify({ user: { id: 1, username: "u" } }), { status: 200 });
      if (u.endsWith("/list/L1")) return new Response(JSON.stringify({ statuses: [] }), { status: 200 });
      return html();
    }) as unknown as typeof fetch;
    const res = await pushPlaybookToClickUp(
      new ClickUpClient({ token: "pk_1", fetchFn }),
      { caseId: "c1", listId: "L1", tasks: [task()] },
      store,
      NOW,
    );
    expect(res.created).toBe(0);
    expect(res.skipped).toBe(1);
    expect(res.warnings[0]).toContain("invalid JSON from ClickUp");
    expect((await store.load("c1")).taskIds).toEqual({});
  });
});
