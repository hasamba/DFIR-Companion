import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3212: the last second look's collection leads, each trackable as a Playbook task in one press,
// driven the way the browser drives it. Synthetic data only.

interface Api {
  loadSecondLookLeads(caseId: string): Promise<void>;
  trackSecondLookLead(leadId: string): Promise<void> | undefined;
  initSecondLookLeads(): void;
}

interface Deferred {
  url: string;
  method: string;
  body: string;
  resolve(body: unknown, init?: { ok?: boolean; status?: number }): void;
}

function harness() {
  const pending: Deferred[] = [];
  const box = {
    innerHTML: "",
    handlers: [] as ((e: unknown) => void)[],
    addEventListener(_t: string, fn: (e: unknown) => void) {
      this.handlers.push(fn);
    },
  };
  const playbookLoads: string[] = [];
  const globals = {
    document: {
      getElementById: (id: string) => (id === "secondLookLeads" ? box : null),
      addEventListener: () => {},
    },
    fetch: (url: string, init?: { method?: string; body?: string }) =>
      new Promise((res) => {
        pending.push({
          url,
          method: init?.method || "GET",
          body: init?.body || "",
          resolve: (body, i = {}) =>
            res({ ok: i.ok ?? true, status: i.status ?? 200, json: () => Promise.resolve(body) }),
        });
      }),
    loadPlaybook: (caseId: string) => playbookLoads.push(caseId),
  };
  const api = loadDashboardModule<Api>("dashboard-second-look-leads.js", ["dashboard-escape.js"], globals);
  api.initSecondLookLeads();
  return { api, pending, box, playbookLoads };
}

const settle = () => new Promise((r) => setTimeout(r, 0));

const LIST = {
  sweptAt: "2026-03-02T10:00:00.000Z",
  synthesizedAt: "2026-03-02T09:00:00.000Z",
  leads: [
    {
      id: "aaaaaaaaaaaaaaaa",
      request: "SRUM database for wkstn-a",
      scope: "host wkstn-a · terms srudb",
      trackable: true,
      task: null,
    },
    { id: "bbbbbbbbbbbbbbbb", request: '<img src=x onerror="alert(1)">', trackable: true, task: null },
  ],
};

async function loaded(list: unknown = LIST) {
  const h = harness();
  const p = h.api.loadSecondLookLeads("case-1");
  const req = h.pending.shift()!;
  expect(req.url).toBe("/cases/case-1/second-look/leads");
  req.resolve(list);
  await p;
  await settle();
  return h;
}

describe("the collection lead list", () => {
  it("shows each lead with a Track as collection task button, escaped", async () => {
    const h = await loaded();
    expect(h.box.innerHTML).toContain("Collection leads from the last second look");
    expect(h.box.innerHTML).toContain("SRUM database for wkstn-a");
    expect(h.box.innerHTML.match(/Track as collection task/g)).toHaveLength(2);
    expect(h.box.innerHTML).toContain('data-sl-track="aaaaaaaaaaaaaaaa"');
    expect(h.box.innerHTML).not.toContain("<img src=x");
    expect(h.box.innerHTML).toContain("&lt;img");
  });

  it("shows a tracked lead as its task, with no button", async () => {
    const h = await loaded({
      ...LIST,
      leads: [{ ...LIST.leads[0], task: { id: "custom:1", shortId: "T004", status: "todo" } }],
    });
    expect(h.box.innerHTML).toContain("Tracked as T004 · todo");
    expect(h.box.innerHTML).not.toContain("Track as collection task");
  });

  it("lists a lead recorded before leads had ids, without a button", async () => {
    const h = await loaded({
      ...LIST,
      leads: [{ id: "", request: "old lead", trackable: false, task: null }],
    });
    expect(h.box.innerHTML).toContain("old lead");
    expect(h.box.innerHTML).toContain("run the second look again");
    expect(h.box.innerHTML).not.toContain("data-sl-track");
  });

  it("shows what each lead searched, so same-worded leads differ before a press", async () => {
    const h = await loaded();
    expect(h.box.innerHTML).toContain("(host wkstn-a · terms srudb)");
  });

  it("keeps the words but offers no button when the Playbook could not be read", async () => {
    const h = await loaded({
      ...LIST,
      trackingError: "The Playbook could not be read (x), so tracking is off for now.",
      leads: LIST.leads.map((l) => ({ ...l, trackable: false })),
    });
    expect(h.box.innerHTML).toContain("SRUM database for wkstn-a");
    expect(h.box.innerHTML).toContain("tracking is off for now");
    expect(h.box.innerHTML).not.toContain("data-sl-track");
  });

  it("clears the previous case's leads the moment another case opens", async () => {
    const h = await loaded();
    void h.api.loadSecondLookLeads("case-2");
    expect(h.box.innerHTML).toBe("");
  });

  it("refreshes the tracked state when told the Playbook changed", async () => {
    const h = await loaded();
    (h.api as unknown as { refreshSecondLookLeads(c: string): void }).refreshSecondLookLeads("case-1");
    expect(h.pending.at(-1)!.url).toBe("/cases/case-1/second-look/leads");
    (h.api as unknown as { refreshSecondLookLeads(c: string): void }).refreshSecondLookLeads("case-9");
    expect(h.pending).toHaveLength(1);
  });

  it("shows nothing when the last sweep left no leads", async () => {
    const h = await loaded({ sweptAt: "", synthesizedAt: "", leads: [] });
    expect(h.box.innerHTML).toBe("");
  });
});

describe("pressing Track as collection task", () => {
  it("posts the sweep and the lead id only, then shows the lead as tracked", async () => {
    const h = await loaded();
    const p = h.api.trackSecondLookLead("aaaaaaaaaaaaaaaa");
    expect(h.box.innerHTML).toContain("Tracking…");
    const post = h.pending.shift()!;
    expect(post.method).toBe("POST");
    expect(post.url).toBe("/cases/case-1/second-look/leads/track");
    expect(JSON.parse(post.body)).toEqual({ sweptAt: LIST.sweptAt, leadId: "aaaaaaaaaaaaaaaa" });
    post.resolve(
      { created: true, task: { id: "custom:1", shortId: "T004", status: "todo" } },
      { status: 201 },
    );
    await p;
    await settle();
    expect(h.playbookLoads).toEqual(["case-1"]);
    const reload = h.pending.shift()!;
    expect(reload.url).toBe("/cases/case-1/second-look/leads");
    reload.resolve({
      ...LIST,
      leads: [{ ...LIST.leads[0], task: { id: "custom:1", shortId: "T004", status: "todo" } }],
    });
    await settle();
    expect(h.box.innerHTML).toContain("Tracked as T004");
    expect(h.box.innerHTML).toContain("Added to the Playbook as T004.");
  });

  it("sends one request when pressed twice", async () => {
    const h = await loaded();
    void h.api.trackSecondLookLead("aaaaaaaaaaaaaaaa");
    void h.api.trackSecondLookLead("aaaaaaaaaaaaaaaa");
    expect(h.pending.filter((r) => r.method === "POST")).toHaveLength(1);
  });

  it("is wired to the button's click", async () => {
    const h = await loaded();
    const target = { closest: () => ({ disabled: false, getAttribute: () => "aaaaaaaaaaaaaaaa" }) };
    h.box.handlers.forEach((fn) => fn({ target, stopPropagation: () => {} }));
    expect(h.pending.filter((r) => r.method === "POST")).toHaveLength(1);
  });

  it("says when the lead was already on the Playbook", async () => {
    const h = await loaded();
    const p = h.api.trackSecondLookLead("aaaaaaaaaaaaaaaa");
    h.pending.shift()!.resolve({ created: false, task: { id: "custom:1", shortId: "T004", status: "done" } });
    await p;
    await settle();
    h.pending.shift()!.resolve(LIST);
    await settle();
    expect(h.box.innerHTML).toContain("Already on the Playbook as T004.");
  });

  it("shows the server's refusal and keeps the lead pressable", async () => {
    const h = await loaded();
    const p = h.api.trackSecondLookLead("aaaaaaaaaaaaaaaa");
    h.pending
      .shift()!
      .resolve({ error: "The second look ran again — refresh and try again." }, { ok: false, status: 409 });
    await p;
    await settle();
    h.pending.shift()!.resolve(LIST);
    await settle();
    expect(h.box.innerHTML).toContain("Could not track this lead: The second look ran again");
    expect(h.box.innerHTML.match(/Track as collection task/g)).toHaveLength(2);
    expect(h.playbookLoads).toEqual([]);
  });

  it("drops a press that resolves after the analyst left the case and came back", async () => {
    const h = await loaded();
    void h.api.trackSecondLookLead("aaaaaaaaaaaaaaaa");
    const post = h.pending.shift()!;
    void h.api.loadSecondLookLeads("case-2");
    h.pending.shift()!.resolve({ sweptAt: "", synthesizedAt: "", leads: [] });
    const back = h.api.loadSecondLookLeads("case-1");
    h.pending.shift()!.resolve(LIST);
    await back;
    await settle();
    post.resolve(
      { created: true, task: { id: "custom:1", shortId: "T009", status: "todo" } },
      { status: 201 },
    );
    await settle();
    expect(h.box.innerHTML).not.toContain("T009");
    expect(h.playbookLoads).toEqual([]);
    expect(h.pending).toHaveLength(0); // no refresh fired for the old visit
  });

  it("drops a late answer for a case the analyst has left", async () => {
    const h = harness();
    const a = h.api.loadSecondLookLeads("case-1");
    const first = h.pending.shift()!;
    const b = h.api.loadSecondLookLeads("case-2");
    const second = h.pending.shift()!;
    second.resolve({ sweptAt: "x", synthesizedAt: "", leads: [] });
    first.resolve(LIST);
    await Promise.all([a, b]);
    await settle();
    expect(h.box.innerHTML).toBe("");
  });
});
