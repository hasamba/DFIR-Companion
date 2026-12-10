import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// The Threat Hunt items table reads as a table: a caption saying what a row is, plain-English kind
// names, a coloured severity, and the host count apart from the host names. Fake DOM, textContent only.

interface FakeNode {
  tag: string;
  textContent: string;
  className: string;
  children: FakeNode[];
  type?: string;
  value?: string;
  hidden?: boolean;
  placeholder?: string;
  listeners: Record<string, () => void>;
  appendChild(n: FakeNode): FakeNode;
  replaceChildren(): void;
  addEventListener(ev: string, fn: () => void): void;
}

function node(tag: string): FakeNode {
  return {
    tag,
    textContent: "",
    className: "",
    children: [],
    listeners: {},
    appendChild(n) {
      this.children.push(n);
      return n;
    },
    replaceChildren() {
      this.children = [];
    },
    addEventListener(ev, fn) {
      this.listeners[ev] = fn;
    },
  };
}

function find(n: FakeNode, pred: (x: FakeNode) => boolean): FakeNode | undefined {
  if (pred(n)) return n;
  for (const c of n.children) {
    const hit = find(c, pred);
    if (hit) return hit;
  }
  return undefined;
}

const textOf = (n: FakeNode): string => n.textContent + n.children.map(textOf).join("");

async function render(items: unknown[], extra: Record<string, unknown> = {}): Promise<FakeNode> {
  const box = node("div");
  const status = { hunt: true, coverage: { known: false, reason: "coverage unknown" }, items, ...extra };
  const api = loadDashboardModule<{ loadHuntCase: (id: string) => Promise<void> }>(
    "dashboard-hunt-case.js",
    [],
    {
      document: { getElementById: () => box, createElement: node },
      fetch: async () => ({ ok: true, status: 200, json: async () => status }),
    },
  );
  await api.loadHuntCase("c1");
  return box;
}

const item = {
  kind: "download",
  label: "setup.exe in C:\\Users\\u1\\Downloads",
  severity: "Medium",
  hostCount: 2,
  hosts: ["WS-01", "WS-02"],
  moreHosts: 3,
  reason: "Runnable file downloaded from example.test, outside the client's approved sources.",
};

describe("the Threat Hunt items table", () => {
  it("explains what one row is above the table", async () => {
    const box = await render([item]);
    const caption = find(box, (n) => n.className.includes("hunt-items-caption"));
    expect(caption?.textContent).toMatch(/one row per program/i);
  });

  it("names the kind in plain English and colours the severity", async () => {
    const box = await render([item]);
    const table = find(box, (n) => n.tag === "table");
    expect(table?.className).toBe("hunt-items-table");
    const row = table!.children.find((r) => r.tag === "tbody")!.children[0];
    expect(row.children[0].textContent).toBe("Flagged download");
    const sev = find(row.children[2], (n) => n.className.startsWith("hunt-sev "));
    expect(sev?.className).toContain("sev-Medium");
    expect(sev?.textContent).toBe("Medium");
  });

  it("shows the host count apart from the host names", async () => {
    const box = await render([item]);
    const row = find(box, (n) => n.tag === "tbody")!.children[0];
    const hosts = row.children[3];
    expect(find(hosts, (n) => n.className === "hunt-host-count")?.textContent).toBe("2 hosts");
    expect(textOf(hosts)).toContain("WS-01, WS-02 (+3 more)");
  });

  it("keeps an unknown kind as sent", async () => {
    const box = await render([{ ...item, kind: "odd", hostCount: 1, hosts: ["WS-01"], moreHosts: 0 }]);
    const row = find(box, (n) => n.tag === "tbody")!.children[0];
    expect(row.children[0].textContent).toBe("odd");
    expect(find(row.children[3], (n) => n.className === "hunt-host-count")?.textContent).toBe("1 host");
  });

  describe("filters", () => {
    const items = [
      item,
      {
        ...item,
        kind: "rare",
        label: "tool.exe",
        severity: "High",
        hosts: ["WS-09"],
        hostCount: 1,
        moreHosts: 0,
        reason: "Seen on 1 of 40 hosts.",
      },
      {
        ...item,
        kind: "policy",
        label: "anydesk.exe",
        severity: "Critical",
        hosts: ["WS-03"],
        hostCount: 1,
        moreHosts: 0,
        reason: "Remote access tool.",
      },
    ];
    const visible = (box: FakeNode): string[] =>
      find(box, (n) => n.tag === "tbody")!
        .children.filter((r) => !r.hidden)
        .map((r) => r.children[1].textContent);
    const control = (box: FakeNode, cls: string): FakeNode => find(box, (n) => n.className.includes(cls))!;

    it("offers only the kinds and severities present, most severe first", async () => {
      const box = await render(items);
      const kinds = control(box, "hunt-filter-kind").children.map((o) => o.textContent);
      expect(kinds).toEqual(["All", "Policy violation", "Rare program", "Flagged download"]);
      const sevs = control(box, "hunt-filter-sev").children.map((o) => o.textContent);
      expect(sevs).toEqual(["All", "Critical", "High", "Medium"]);
    });

    it("filters by kind and by severity, and says how many rows show", async () => {
      const box = await render(items);
      const kind = control(box, "hunt-filter-kind");
      kind.value = "rare";
      kind.listeners.change();
      expect(visible(box)).toEqual(["tool.exe"]);
      expect(control(box, "hunt-filter-count").textContent).toBe("Showing 1 of 3");
      kind.value = "";
      const sev = control(box, "hunt-filter-sev");
      sev.value = "Critical";
      sev.listeners.change();
      expect(visible(box)).toEqual(["anydesk.exe"]);
    });

    it("searches program, host and reason text, ignoring case", async () => {
      const box = await render(items);
      const q = control(box, "hunt-filter-q");
      q.value = "ws-09";
      q.listeners.input();
      expect(visible(box)).toEqual(["tool.exe"]);
      q.value = "REMOTE ACCESS";
      q.listeners.input();
      expect(visible(box)).toEqual(["anydesk.exe"]);
      q.value = "nothing-matches";
      q.listeners.input();
      expect(visible(box)).toEqual([]);
      expect(control(box, "hunt-filter-count").textContent).toBe("Showing 0 of 3");
    });
  });

  describe("a list cut short at the kept limit", () => {
    const note = (box: FakeNode) => find(box, (n) => n.className.includes("hunt-items-cut"))?.textContent;
    const count = (box: FakeNode) => find(box, (n) => n.className.includes("hunt-filter-count"))?.textContent;

    it("tells the analyst how many were flagged and that filters cover only the listed ones", async () => {
      const box = await render([item], { itemsTotal: 1873, itemsTotalKnown: true });
      expect(note(box)).toBe(
        "The hunt flagged 1873 items. Only the 1 most severe are kept and listed here, so the filters and search cover only these.",
      );
      expect(count(box)).toBe("Showing 1 of 1 listed (1873 flagged)");
    });

    it("says 'at least' and offers a re-grade when the total was not recorded", async () => {
      const box = await render([item], { itemsTotal: 1, itemsTotalKnown: false });
      expect(note(box)).toMatch(/^The hunt flagged at least 1 items\..*Re-grade/);
      expect(count(box)).toBe("Showing 1 of 1 listed (at least 1 flagged)");
    });

    it("adds nothing when every flagged item is listed", async () => {
      const box = await render([item], { itemsTotal: 1, itemsTotalKnown: true });
      expect(note(box)).toBeUndefined();
      expect(count(box)).toBe("Showing 1 of 1");
    });
  });
});
