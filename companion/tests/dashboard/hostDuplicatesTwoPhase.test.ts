import { describe, it, expect } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3531: during a long import the full duplicate-host list waits on a whole-case load (~46s seen).
// The panel now paints the pairs that hold analysis first, from the cheap read the "Analysis on
// hold" notification uses, says the network-identity matches are still being checked, and fills
// them in when the full list answers.

interface Api {
  loadHostDuplicates(caseId: string): Promise<void>;
  renderHostDuplicates(
    list: unknown[],
    dismissed?: unknown[],
    opts?: { networkLoading?: boolean; networkFailed?: boolean },
  ): string;
}

type Reply = { ok: boolean; body: unknown } | "reject";

function deferred() {
  let resolve!: (r: Reply) => void;
  const promise = new Promise<Reply>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

const BLOCK_A = { canonical: "win11.corp.test", other: "win11", reason: "shortname-fqdn" };
const BLOCK_B = { canonical: "ws7.corp.test", other: "ws7", reason: "shortname-fqdn" };
const NET = {
  canonical: "ws-042",
  other: "10.0.0.5",
  reason: "network-identity",
  sampleTime: "2026-06-10T12:00:00Z",
};

function harness() {
  let onClick: ((evt: unknown) => void) | null = null;
  const body = {
    innerHTML: "",
    dataset: {} as Record<string, string>,
    addEventListener: (_type: string, fn: (evt: unknown) => void) => {
      onClick = fn;
    },
  };
  const section = { dataset: {} as Record<string, string> };
  const badge = { style: { display: "none" }, textContent: "" };
  const elements: Record<string, unknown> = {
    hostDuplicatesBody: body,
    "sec-host-duplicates": section,
    hostDuplicatesBadge: badge,
    caseId: { value: "case-1" },
  };
  const order: string[] = [];
  const replies = new Map<string, ReturnType<typeof deferred>>();
  const reply = (path: string) => {
    let d = replies.get(path);
    if (!d) {
      d = deferred();
      replies.set(path, d);
    }
    return d;
  };
  const posts: Array<{ url: string; resolve: (r: Reply) => void }> = [];
  const globals: Record<string, unknown> = {
    document: { getElementById: (id: string) => elements[id] ?? null },
    applySectionsVis: () => {},
    SECTIONS_VIS_KEY: "sections-vis",
    localStorage: { getItem: () => null, setItem: () => {} },
    confirm: () => true,
    fetch: (url: string, init?: { method?: string }) => {
      const path = url.replace("/cases/case-1/host-duplicates", "") || "/";
      let p: Promise<Reply>;
      if (init?.method && init.method !== "GET") {
        const d = deferred();
        posts.push({ url, resolve: d.resolve });
        p = d.promise;
      } else {
        order.push(path);
        p = reply(path).promise;
      }
      return p.then((r) =>
        r === "reject"
          ? Promise.reject(new Error("network"))
          : { ok: r.ok, status: r.ok ? 200 : 500, json: () => Promise.resolve(r.body) },
      );
    },
  };
  const api = loadDashboardModule<Api>(
    "dashboard-host-duplicates.js",
    ["dashboard-escape.js", "dashboard-time.js"],
    globals,
  );
  return {
    api,
    body,
    section,
    badge,
    order,
    posts,
    answer: (path: string, r: Reply) => reply(path).resolve(r),
    clickDismiss: (pair: { canonical: string; other: string }) => {
      const button = {
        hasAttribute: (n: string) => n === "data-hd-dismiss",
        getAttribute: (n: string) => (n === "data-hd-canonical" ? pair.canonical : pair.other),
      };
      onClick?.({ target: { closest: () => button } });
    },
  };
}

const settle = () => new Promise((r) => setTimeout(r, 5));

describe("Duplicate hosts panel — blocking pairs first (#3531)", () => {
  // During an import every "on hold" status and every "pairs changed" push asked for a load, and each
  // new load discarded the one in flight: on a busy server nothing ever painted. Requests that land
  // while a load runs now fold into one more load after it, and the first answer paints.
  it("folds repeated loads during a slow answer into one follow-up load, and paints", async () => {
    const h = harness();
    const first = h.api.loadHostDuplicates("case-1");
    for (let i = 0; i < 5; i++) void h.api.loadHostDuplicates("case-1");
    await settle();
    expect(h.order).toEqual(["/blocking", "/dismissed", "/"]);
    h.answer("/blocking", { ok: true, body: { pending: [BLOCK_A] } });
    h.answer("/dismissed", { ok: true, body: { dismissed: [] } });
    h.answer("/", { ok: true, body: { pending: [BLOCK_A] } });
    await first;
    expect(h.badge.style.display).toBe("");
    expect(h.body.innerHTML).toContain("win11");
    expect(h.order).toHaveLength(6); // the one follow-up load, not five
  });

  it("asks for the cheap lists before the full one", async () => {
    const h = harness();
    void h.api.loadHostDuplicates("case-1");
    await settle();
    expect(h.order).toEqual(["/blocking", "/dismissed", "/"]);
  });

  it("shows the chip and the on-hold pairs before the full list answers, and says it is still checking", async () => {
    const h = harness();
    const done = h.api.loadHostDuplicates("case-1");
    h.answer("/blocking", { ok: true, body: { pending: [BLOCK_A, BLOCK_B] } });
    h.answer("/dismissed", { ok: true, body: { dismissed: [] } });
    await settle();
    expect(h.badge.style.display).toBe("");
    expect(h.badge.textContent).toContain("2");
    expect(h.section.dataset.gateOpen).toBe("1");
    expect(h.body.innerHTML).toContain("Analysis is on hold");
    expect(h.body.innerHTML).toContain("Still checking for network-identity matches");
    // Bulk actions wait for the full list: an unseen network pair can change which pairs merge-all may take.
    expect(h.body.innerHTML).not.toContain("data-hd-all");

    h.answer("/", { ok: true, body: { pending: [BLOCK_A, BLOCK_B, NET] } });
    await done;
    expect(h.badge.textContent).toContain("3");
    expect(h.body.innerHTML).toContain("10.0.0.5");
    expect(h.body.innerHTML).not.toContain("Still checking");
    expect(h.body.innerHTML).toContain("data-hd-all");
  });

  it("keeps the on-hold pairs and names the network check when only the full list fails", async () => {
    const h = harness();
    const done = h.api.loadHostDuplicates("case-1");
    h.answer("/blocking", { ok: true, body: { pending: [BLOCK_A] } });
    h.answer("/dismissed", { ok: true, body: { dismissed: [] } });
    h.answer("/", { ok: false, body: { error: "boom" } });
    await done;
    expect(h.body.innerHTML).toContain("win11");
    expect(h.body.innerHTML).toContain("Couldn't check for network-identity matches");
    expect(h.body.innerHTML).not.toContain("Couldn't refresh the duplicate-host lists");
    expect(h.body.innerHTML).not.toContain("Still checking");
  });

  it("opens the section for a failed network check even when nothing else is listed", async () => {
    const h = harness();
    const done = h.api.loadHostDuplicates("case-1");
    h.answer("/blocking", { ok: true, body: { pending: [] } });
    h.answer("/dismissed", { ok: true, body: { dismissed: [] } });
    await settle();
    // Nothing to show yet: a data-gated section does not open just to say "checking".
    expect(h.section.dataset.gateOpen).toBe("");
    h.answer("/", "reject");
    await done;
    expect(h.section.dataset.gateOpen).toBe("1");
    expect(h.body.innerHTML).toContain("Couldn't check for network-identity matches");
  });

  it("uses the full list when it answers first, and ignores the later blocking answer", async () => {
    const h = harness();
    const done = h.api.loadHostDuplicates("case-1");
    h.answer("/", { ok: true, body: { pending: [BLOCK_A, NET] } });
    await settle();
    h.answer("/dismissed", { ok: true, body: { dismissed: [] } });
    h.answer("/blocking", { ok: true, body: { pending: [BLOCK_A] } });
    await done;
    await settle();
    expect(h.badge.textContent).toContain("2");
    expect(h.body.innerHTML).toContain("10.0.0.5");
    expect(h.body.innerHTML).not.toContain("Still checking");
  });

  it("the full list stands in when the blocking read fails", async () => {
    const h = harness();
    const done = h.api.loadHostDuplicates("case-1");
    h.answer("/blocking", { ok: false, body: {} });
    h.answer("/dismissed", { ok: true, body: { dismissed: [] } });
    h.answer("/", { ok: true, body: { pending: [BLOCK_A] } });
    await done;
    expect(h.body.innerHTML).toContain("win11");
    expect(h.body.innerHTML).not.toContain("Couldn't");
  });

  it("says the lists could not load when both pending reads fail", async () => {
    const h = harness();
    const done = h.api.loadHostDuplicates("case-1");
    h.answer("/blocking", "reject");
    h.answer("/dismissed", { ok: true, body: { dismissed: [] } });
    h.answer("/", { ok: false, body: {} });
    await done;
    expect(h.section.dataset.gateOpen).toBe("1");
    expect(h.body.innerHTML).toContain("Couldn't refresh the duplicate-host lists");
  });

  it("a full list that answers after a resolve never brings back the resolved pair", async () => {
    const h = harness();
    const done = h.api.loadHostDuplicates("case-1");
    h.answer("/blocking", { ok: true, body: { pending: [BLOCK_A] } });
    h.answer("/dismissed", { ok: true, body: { dismissed: [] } });
    await settle();
    // The analyst dismisses the pair while the full list is still loading.
    expect(h.posts).toHaveLength(0);
    h.clickDismiss(BLOCK_A);
    await settle();
    expect(h.posts).toHaveLength(1);
    h.posts[0].resolve({ ok: true, body: { pending: [] } });
    await settle();
    expect(h.badge.style.display).toBe("none");
    // The stale full list, read before the dismissal, answers last.
    h.answer("/", { ok: true, body: { pending: [BLOCK_A] } });
    await done;
    await settle();
    expect(h.badge.style.display).toBe("none");
    expect(h.body.innerHTML).not.toContain("win11");
    expect(h.body.innerHTML).not.toContain("Still checking");
  });
});

describe("Duplicate hosts panel — review findings (#3531)", () => {
  it("shows the full list as soon as it and the dismissals are in, even while the blocking read stalls", async () => {
    const h = harness();
    void h.api.loadHostDuplicates("case-1");
    h.answer("/dismissed", { ok: true, body: { dismissed: [] } });
    h.answer("/", { ok: true, body: { pending: [BLOCK_A, NET] } });
    await settle();
    expect(h.badge.style.display).toBe("");
    expect(h.badge.textContent).toContain("2");
    expect(h.body.innerHTML).toContain("10.0.0.5");
    expect(h.body.innerHTML).not.toContain("Still checking");
  });

  it("never lists a pair as pending that the dismissal list already holds", async () => {
    const h = harness();
    const done = h.api.loadHostDuplicates("case-1");
    // Another analyst dismissed BLOCK_A after the slow full read took its snapshot.
    h.answer("/blocking", { ok: true, body: { pending: [] } });
    h.answer("/dismissed", {
      ok: true,
      body: {
        dismissed: [{ canonical: "WIN11.corp.test", other: "Win11", dismissedAt: "2026-06-10T12:00:00Z" }],
      },
    });
    h.answer("/", { ok: true, body: { pending: [BLOCK_A, NET] } });
    await done;
    expect(h.badge.textContent).toContain("1");
    expect(h.body.innerHTML).not.toContain('data-hd-merge="1" data-hd-canonical="win11.corp.test"');
    expect(h.body.innerHTML).toContain("10.0.0.5");
    expect(h.body.innerHTML).toContain("Previously dismissed (1)");
  });
});

describe("renderHostDuplicates — partial-list options (#3531)", () => {
  const { api } = harness();
  it("is unchanged without options", () => {
    expect(api.renderHostDuplicates([BLOCK_A, BLOCK_B])).toContain("data-hd-all");
    expect(api.renderHostDuplicates([BLOCK_A, BLOCK_B])).not.toContain("Still checking");
  });
  it("hides bulk actions while network pairs are loading or failed", () => {
    expect(api.renderHostDuplicates([BLOCK_A, BLOCK_B], [], { networkLoading: true })).not.toContain(
      "data-hd-all",
    );
    expect(api.renderHostDuplicates([BLOCK_A, BLOCK_B], [], { networkFailed: true })).not.toContain(
      "data-hd-all",
    );
  });
});
