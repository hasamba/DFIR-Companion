// #3229 — the tag list reload and the tag ✕ did not check r.ok. A failed reload replaced the tag
// index before walking an error body (pills vanished until the next good load), and a refused
// delete was silent and reloaded as if it had worked.
import { describe, it, expect } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

interface TagsApi {
  loadTags(caseId: string): void;
  openTagModal(type: string, id: string): void;
  tagsForTarget(key: string): { id: string; label: string }[];
}

interface Reply {
  ok: boolean;
  status: number;
  body: unknown;
}

function fakeEl(id: string) {
  const delBtns: { onclick: (() => void) | null; getAttribute: () => string }[] = [];
  return {
    id,
    value: id === "caseId" ? "c1" : "",
    textContent: "",
    innerHTML: "",
    classList: { add: () => {}, remove: () => {} },
    focus: () => {},
    delBtns,
    querySelectorAll: (sel: string) => {
      if (sel !== ".tag-del" || id !== "tagCurrent") return [];
      delBtns.length = 0;
      delBtns.push({ onclick: null, getAttribute: () => "t1" });
      return delBtns;
    },
  };
}

function harness() {
  const urls: string[] = [];
  const replies: Reply[] = [];
  const els = new Map<string, ReturnType<typeof fakeEl>>();
  const el = (id: string) => {
    if (!els.has(id)) els.set(id, fakeEl(id));
    return els.get(id)!;
  };
  const api = loadDashboardModule<TagsApi>("dashboard-tags.js", ["dashboard-state.js"], {
    document: { getElementById: el },
    targetKey: (type: string, id: string) => `${type}:${id}`,
    deriveStarred: () => {},
    migrateLocalStars: () => {},
    render: () => {},
    tagColor: () => "#fff",
    esc: (s: string) => String(s),
    escAttr: (s: string) => String(s),
    fetch: (url: string, init?: { method?: string }) => {
      urls.push(`${init?.method || "GET"} ${url}`);
      const r = replies.shift() || { ok: true, status: 200, body: [] };
      return Promise.resolve({
        ok: r.ok,
        status: r.status,
        headers: { get: () => null },
        json: async () => r.body,
      });
    },
  });
  return { api, urls, replies, el };
}

const settle = () => new Promise((r) => setTimeout(r, 0));
const tag = { id: "t1", targetType: "event", targetId: "e1", label: "malicious", author: "alice" };

describe("tag reload and delete failures (#3229)", () => {
  it("a failed reload keeps the tags already held", async () => {
    const h = harness();
    h.replies.push({ ok: true, status: 200, body: [tag] });
    h.api.loadTags("c1");
    await settle();
    expect(h.api.tagsForTarget("event:e1").map((t) => t.id)).toEqual(["t1"]);
    h.replies.push({ ok: false, status: 500, body: { error: "disk" } });
    h.api.loadTags("c1");
    await settle();
    expect(h.api.tagsForTarget("event:e1").map((t) => t.id)).toEqual(["t1"]);
  });

  it("a 200 reload whose body is not a list keeps the tags already held", async () => {
    const h = harness();
    h.replies.push({ ok: true, status: 200, body: [tag] });
    h.api.loadTags("c1");
    await settle();
    h.replies.push({ ok: true, status: 200, body: { error: "odd" } });
    h.api.loadTags("c1");
    await settle();
    expect(h.api.tagsForTarget("event:e1").map((t) => t.id)).toEqual(["t1"]);
  });

  it("a refused delete says why in the tag modal and does not reload", async () => {
    const h = harness();
    h.replies.push({ ok: true, status: 200, body: [tag] });
    h.api.loadTags("c1");
    await settle();
    h.api.openTagModal("event", "e1");
    const btn = h.el("tagCurrent").delBtns[0];
    h.replies.push({ ok: false, status: 403, body: { error: "forbidden" } });
    const before = h.urls.length;
    btn.onclick!();
    await settle();
    expect(h.urls.slice(before)).toEqual(["DELETE /cases/c1/tags/t1"]);
    expect(h.el("tagMsg").textContent).toContain("403");
  });

  it("a successful delete reloads the tag list", async () => {
    const h = harness();
    h.replies.push({ ok: true, status: 200, body: [tag] });
    h.api.loadTags("c1");
    await settle();
    h.api.openTagModal("event", "e1");
    const btn = h.el("tagCurrent").delBtns[0];
    const before = h.urls.length;
    btn.onclick!();
    await settle();
    expect(h.urls.slice(before)).toEqual(["DELETE /cases/c1/tags/t1", "GET /cases/c1/tags"]);
  });
});
