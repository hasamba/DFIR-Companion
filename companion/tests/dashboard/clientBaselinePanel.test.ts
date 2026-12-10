import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";
import { FakeDocument, type FakeEl, flush, type Route, routedFetch } from "./serverSetsFakeDom.js";

// The Client Baseline panel's layout (#2736): standard small buttons, labels above their boxes, and
// a titled Download policy block whose blocked categories are tick boxes built from the bundled
// download-categories list. Saving must send exactly the body the server stored before.

interface PanelApi {
  loadClientBaseline(caseId: string): Promise<void>;
}

const BUNDLED = JSON.parse(
  readFileSync(new URL("../../data/hunt/download-categories.json", import.meta.url), "utf8"),
) as { categories: Record<string, string[]> };

const CASE = "HUNT-1";
const PID = "client-a-1";
const BASELINE = {
  blockedCategories: ["torrent", "legacy-category"],
  blockedDomains: ["files.example"],
  approvedDomains: ["downloads.example", "updates.example"],
};

function harness(
  profile: Route = { body: { id: PID, name: "Client A", baseline: BASELINE } },
  extra: Record<string, Route | (() => Promise<Route>)> = {},
) {
  const doc = new FakeDocument();
  doc.add("div", "clientBaselinePanel");
  const net = routedFetch({
    [`GET /cases/${CASE}/hunt/status`]: { body: { hunt: { id: CASE } } },
    [`GET /cases/${CASE}/hunt/client?lite=1`]: {
      body: { client: { id: PID, name: "Client A" }, currentVersion: 3, pinnedVersion: null, pending: 1 },
    },
    "GET /client-profiles": { body: [{ id: PID, name: "Client A" }] },
    [`GET /cases/${CASE}/hunt/candidates`]: {
      body: {
        total: 2,
        rows: [
          {
            key: "program|tool.exe|",
            program: "tool.exe",
            pathPattern: "",
            hostCount: 1,
            hosts: ["H1"],
            evidence: ["prefetch"],
            publishers: [],
            reason: "rare",
            family: "program",
          },
          {
            key: "program|updater.exe|\\program files\\vendor",
            program: "updater.exe",
            pathPattern: "\\program files\\vendor",
            hostCount: 2,
            hosts: ["H1", "H2"],
            evidence: ["presence"],
            publishers: [],
            sha256: [],
            sha1: ["a".repeat(40)],
            signers: ["Vendor Inc"],
            approvableSigner: "Vendor Inc",
            reason: "not in the reviewed baseline",
            family: "program",
          },
        ],
      },
    },
    [`GET /client-profiles/${PID}`]: profile,
    [`PUT /client-profiles/${PID}/domains`]: { body: { version: 4 } },
    [`POST /client-profiles/${PID}/marks`]: { body: { version: 5 } },
    ...extra,
  });
  const api = loadDashboardModule<PanelApi>(
    "dashboard-client-baseline.js",
    ["dashboard-client-admin.js", "dashboard-client-baseline-table.js"],
    {
      document: doc,
      fetch: net.fetch,
      prompt: () => "client email 2026-11-20",
    },
  );
  const panel = () => doc.getElementById("clientBaselinePanel") as FakeEl;
  const render = async () => {
    await api.loadClientBaseline(CASE);
    await flush();
  };
  return { doc, net, panel, render };
}

const buttons = (root: FakeEl) => root.querySelectorAll("button");
const byText = (root: FakeEl, tag: string, text: string) =>
  root.querySelectorAll(tag).find((n) => n.textContent === text) as FakeEl;
const categoryBoxes = (root: FakeEl) => (root.querySelector(".cb-cats") as FakeEl).querySelectorAll("input");

describe("Client Baseline panel layout (#2736)", () => {
  it("uses the dashboard's standard small button class for every button", async () => {
    const h = harness();
    await h.render();
    const all = buttons(h.panel());
    expect(all.map((b) => b.textContent)).toEqual(
      expect.arrayContaining([
        "Link case to client",
        "New client…",
        "Mark Approved",
        "Mark Not allowed",
        "Reset to Unknown",
        "Import the client's filled CSV…",
        "Save download policy",
      ]),
    );
    for (const b of all) expect(b.className).toBe("ev-bulk-btn");
  });

  it("styles the client select and puts its label above it", async () => {
    const h = harness();
    await h.render();
    const select = h.panel().querySelector("select") as FakeEl;
    expect(select.className).toBe("toolbar-select");
    const field = select.closest(".sfield") as FakeEl;
    const label = field.children[0];
    expect(label.tagName).toBe("LABEL");
    expect(label.textContent).toBe("Client");
  });

  it("builds a tick box for every bundled category, with a plain label, ticking the stored ones", async () => {
    const h = harness();
    await h.render();
    const boxes = categoryBoxes(h.panel());
    const bundled = Object.keys(BUNDLED.categories);
    expect(boxes.slice(0, bundled.length).map((b) => b.value)).toEqual(bundled);
    const labels = boxes.map((b) => (b.parent as FakeEl).textContent);
    expect(labels.slice(0, bundled.length)).toEqual([
      "Torrent",
      "File sharing",
      "Cloud storage",
      "Paste sites",
      "Remote access",
    ]);
    expect(boxes.filter((b) => b.checked).map((b) => b.value)).toEqual(["torrent", "legacy-category"]);
  });

  it("keeps a stored category the bundled list does not know as its own ticked box", async () => {
    const h = harness();
    await h.render();
    const extra = categoryBoxes(h.panel()).find((b) => b.value === "legacy-category") as FakeEl;
    expect(extra.checked).toBe(true);
    expect((extra.parent as FakeEl).textContent).toBe("legacy-category");
  });

  it("titles the block, explains it in plain words, and labels the domain boxes with the hint", async () => {
    const h = harness();
    await h.render();
    const policy = h.panel().querySelector(".cb-policy") as FakeEl;
    expect((policy.querySelector("h3") as FakeEl).textContent).toBe("Download policy (optional)");
    expect((policy.querySelector(".cb-manual-hint") as FakeEl).textContent).toMatch(
      /Typed in by you.*never filled automatically.*Leave it empty/,
    );
    expect((h.panel().querySelector(".cb-auto-hint") as FakeEl).textContent).toMatch(
      /Filled automatically from this case's hunt results.*nothing to type/,
    );
    const note = (policy.querySelector(".cb-policy-note") as FakeEl).textContent;
    expect(note).toMatch(/blocked category or a blocked site are graded as policy violations/);
    expect(note).toMatch(/runnable or archive files .* other than an approved source/);
    for (const [id, label] of [
      ["cbBlockedSites", "Blocked sites"],
      ["cbApprovedSources", "Approved download sources"],
    ]) {
      const area = h.doc.getElementById(id) as FakeEl & { placeholder: string };
      const field = area.parent as FakeEl;
      expect(field.className).toBe("sfield");
      expect(field.children[0].textContent).toBe(label);
      expect(field.children[0].tagName).toBe("LABEL");
      expect((field.querySelector(".sfield-hint") as FakeEl).textContent).toBe(
        "One domain per line; subdomains are included.",
      );
      expect(area.placeholder).toMatch(/\.example/);
    }
  });

  it("saves the same body as before: category ids, domain lists and the audit source", async () => {
    const h = harness();
    await h.render();
    const p = h.panel();
    const cloud = categoryBoxes(p).find((b) => b.value === "cloud-storage") as FakeEl;
    cloud.checked = true;
    (h.doc.getElementById("cbBlockedSites") as FakeEl).value = "files.example\n share.example \n";
    byText(p, "button", "Save download policy").click();
    await flush();
    const put = h.net.calls.find((c) => c.method === "PUT");
    expect(put?.url).toBe(`/client-profiles/${PID}/domains`);
    expect(put?.body).toEqual({
      blockedCategories: ["torrent", "cloud-storage", "legacy-category"],
      blockedDomains: ["files.example", "share.example"],
      approvedDomains: ["downloads.example", "updates.example"],
      source: "client email 2026-11-20",
    });
    expect(p.textContent).toContain("Saved as baseline version 4.");
  });

  it("keeps the administrator-only message for a viewer who cannot read the profile", async () => {
    const h = harness({ status: 403, body: { error: "forbidden" } });
    await h.render();
    expect(h.panel().querySelector(".cb-policy")).toBeNull();
    expect(h.panel().textContent).toContain(
      "Blocked download categories and sites: editable by the instance administrator.",
    );
  });

  it("Mark Approved saves the SHA1, the SHA-256 and the verified signer, so the approval can match (#2731)", async () => {
    const h = harness();
    await h.render();
    const p = h.panel();
    const table = p.querySelector(".cb-candidates") as FakeEl;
    const boxes = table.querySelectorAll("input");
    boxes[1].checked = true;
    boxes[1].fire("change");
    byText(p, "button", "Mark Approved").click();
    await flush();
    const post = h.net.calls.find((c) => c.method === "POST");
    expect(post?.url).toBe(`/client-profiles/${PID}/marks`);
    expect(post?.body).toEqual({
      marks: [
        {
          verdict: "approved",
          family: "program",
          program: "updater.exe",
          pathPattern: "\\program files\\vendor",
          sha256: [],
          sha1: ["a".repeat(40)],
          signer: "Vendor Inc",
        },
      ],
      source: "client email 2026-11-20",
    });
  });

  it("labels an item with no path as one that cannot be approved, never as (any) (#2747)", async () => {
    const h = harness();
    await h.render();
    const table = h.panel().querySelector(".cb-candidates") as FakeEl;
    const cells = table.querySelectorAll("td").map((c) => c.textContent);
    expect(cells).toContain("(no path — cannot be approved)");
    expect(cells).not.toContain("(any)");
    // The tick box stays usable: Not allowed must keep working for these items.
    expect(table.querySelectorAll("input")[0].disabled).not.toBe(true);
  });

  it("Mark Approved leaves out items with no path and says why; the rest are saved (#2747)", async () => {
    const h = harness();
    await h.render();
    const p = h.panel();
    const boxes = (p.querySelector(".cb-candidates") as FakeEl).querySelectorAll("input");
    for (const b of [boxes[0], boxes[1]]) {
      b.checked = true;
      b.fire("change");
    }
    byText(p, "button", "Mark Approved").click();
    await flush();
    const post = h.net.calls.find((c) => c.method === "POST");
    expect((post?.body as { marks: { program: string }[] }).marks.map((m) => m.program)).toEqual([
      "updater.exe",
    ]);
    expect(p.textContent).toContain(
      "1 item(s) have no file path or hash and cannot be approved; mark them Not allowed or approve their files instead.",
    );
  });

  it("a partial Mark Approved still says it saved, after the panel reloads (#2747)", async () => {
    const h = harness();
    await h.render();
    const p = h.panel();
    const boxes = (p.querySelector(".cb-candidates") as FakeEl).querySelectorAll("input");
    for (const b of [boxes[0], boxes[1]]) {
      b.checked = true;
      b.fire("change");
    }
    byText(p, "button", "Mark Approved").click();
    await flush();
    await flush();
    expect(h.net.calls.filter((c) => c.url === `/cases/${CASE}/hunt/status`).length).toBeGreaterThan(1);
    expect(h.panel().textContent).toContain("Saved as baseline version 5.");
    expect(h.panel().textContent).toContain("1 item(s) have no file path or hash and cannot be approved");
  });

  it("a CSV import names why rows were skipped, also when nothing could be imported (#2747)", async () => {
    const reason = `"7-zip 23.01": no file path or hash; approve the program's files instead, or mark it Not allowed`;
    const h = harness(undefined, {
      [`POST /client-profiles/${PID}/marks/import`]: {
        status: 400,
        body: { error: "no row carried a verdict", skipped: [{ line: 2, reason }] },
      },
    });
    await h.render();
    const p = h.panel();
    const file = p.querySelectorAll("input").find((i) => i.type === "file") as FakeEl & { files: unknown };
    file.files = [{ text: async () => "family,program,path_pattern,verdict\n" }];
    file.fire("change");
    await flush();
    expect(p.textContent).toContain(`Import failed: no row carried a verdict. Skipped: line 2: ${reason}`);
  });

  it("Mark Approved with only no-path items ticked saves nothing and says why (#2747)", async () => {
    const h = harness();
    await h.render();
    const p = h.panel();
    const box = (p.querySelector(".cb-candidates") as FakeEl).querySelectorAll("input")[0];
    box.checked = true;
    box.fire("change");
    byText(p, "button", "Mark Approved").click();
    await flush();
    expect(h.net.calls.find((c) => c.method === "POST")).toBeUndefined();
    expect(p.textContent).toContain("1 item(s) have no file path or hash and cannot be approved");
  });

  it("Mark Not allowed still saves an item with no path (#2747)", async () => {
    const h = harness();
    await h.render();
    const p = h.panel();
    const box = (p.querySelector(".cb-candidates") as FakeEl).querySelectorAll("input")[0];
    box.checked = true;
    box.fire("change");
    byText(p, "button", "Mark Not allowed").click();
    await flush();
    const post = h.net.calls.find((c) => c.method === "POST");
    expect(post?.body).toMatchObject({
      marks: [{ verdict: "not-allowed", program: "tool.exe", pathPattern: "" }],
    });
  });

  it("clears the file picker after an import, so a retry with the same file is read again (#3430)", async () => {
    const h = harness(undefined, {
      [`POST /client-profiles/${PID}/marks/import`]: {
        status: 409,
        body: {
          error: "Nothing was saved: these 30 answer(s) would give the client 20020 answers",
          skipped: [],
        },
      },
    });
    await h.render();
    const p = h.panel();
    const file = p.querySelectorAll("input").find((i) => i.type === "file") as FakeEl & { files: unknown };
    file.files = [{ text: async () => "family,program,path_pattern,verdict\n" }];
    file.value = "C:\\fakepath\\answers.csv";
    file.fire("change");
    await flush();
    expect(file.value).toBe("");
    expect(p.textContent).toContain(
      "Import failed: Nothing was saved: these 30 answer(s) would give the client 20020 answers.",
    );
  });

  it("always names answered rows past the CSV read limit, even behind a full skipped preview (#3430)", async () => {
    const skipped = Array.from({ length: 6 }, (_, k) => ({ line: k + 2, reason: "invalid row" }));
    const h = harness(undefined, {
      [`POST /client-profiles/${PID}/marks/import`]: { body: { imported: 3, skipped, notRead: 40 } },
    });
    await h.render();
    const p = h.panel();
    const file = p.querySelectorAll("input").find((i) => i.type === "file") as FakeEl & { files: unknown };
    file.files = [{ text: async () => "family,program,path_pattern,verdict\n" }];
    file.fire("change");
    await flush();
    expect(p.textContent).toContain(
      "Imported 3 answer(s); 6 row(s) skipped. 40 answered row(s) past the CSV read limit were not imported — split the file.",
    );
  });

  it("writes nothing through innerHTML", async () => {
    const h = harness();
    await h.render();
    expect(h.doc.htmlWrites()).toEqual([]);
  });
});

// #3450: the panel waits its turn in the case-open queue; it must say so instead of sitting blank.
describe("Client Baseline loading line (#3450)", () => {
  /** A route held back until the test releases it. */
  function held(answer: Route) {
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => (release = r));
    return { route: async () => (await gate, answer), release };
  }
  const text = (h: { panel: () => FakeEl }) => h.panel().textContent;

  it("shows a loading line until the first read answers, then the panel replaces it", async () => {
    const status = held({ body: { hunt: { id: CASE } } });
    const h = harness(undefined, { [`GET /cases/${CASE}/hunt/status`]: status.route });
    const done = h.render();
    await flush();
    expect(text(h)).toContain("Loading client baseline…");
    status.release();
    await done;
    expect(text(h)).not.toContain("Loading client baseline…");
    expect(text(h)).toContain("Mark Approved");
  });

  it("keeps the loading line while the client read is still out", async () => {
    const client = held({ body: { client: null } });
    const h = harness(undefined, { [`GET /cases/${CASE}/hunt/client?lite=1`]: client.route });
    const done = h.render();
    await flush();
    expect(text(h)).toContain("Loading client baseline…");
    client.release();
    await done;
    expect(text(h)).not.toContain("Loading client baseline…");
  });

  it("an error answer clears the loading line", async () => {
    const h = harness(undefined, {
      [`GET /cases/${CASE}/hunt/client?lite=1`]: { status: 500, body: { error: "boom" } },
    });
    await h.render();
    expect(text(h)).not.toContain("Loading client baseline…");
    expect(text(h)).toContain("Client baseline unavailable: boom");
  });

  it("a case that is not a hunt clears the loading line", async () => {
    const h = harness(undefined, { [`GET /cases/${CASE}/hunt/status`]: { body: { hunt: null } } });
    await h.render();
    expect(text(h)).not.toContain("Loading client baseline…");
    expect(text(h)).toContain("Client baselines apply to threat-hunt cases only.");
  });

  // Review finding on #3450: keeping the old drawing across a relink left client A's Mark / Import
  // controls live while the case already belonged to client B, and they still wrote into A.
  describe("relinked to another client", () => {
    const PID_B = "client-b-2";
    const CLIENT_A = {
      client: { id: PID, name: "Client A" },
      currentVersion: 3,
      pinnedVersion: null,
      pending: 1,
    };
    const CLIENT_B = {
      client: { id: PID_B, name: "Client B" },
      currentVersion: 1,
      pinnedVersion: null,
      pending: 0,
    };
    const PROFILES = [
      { id: PID, name: "Client A" },
      { id: PID_B, name: "Client B" },
    ];
    const profileB = { body: { id: PID_B, name: "Client B", baseline: {} } };
    const WRITE_BUTTONS = [
      "Mark Approved",
      "Mark Not allowed",
      "Reset to Unknown",
      "Import the client's filled CSV…",
      "Save download policy",
    ];
    /** No button that writes into client A is left on screen. */
    const noWritesToA = (h: { panel: () => FakeEl }) => {
      for (const label of WRITE_BUTTONS) expect(byText(h.panel(), "button", label)).toBeUndefined();
      expect(text(h)).not.toContain("Client A · baseline version");
    };

    it("the Link button drops client A's controls at once and shows the loading line until B is drawn", async () => {
      let linked = "A";
      const clientB = held({ body: CLIENT_B });
      const h = harness(undefined, {
        [`GET /cases/${CASE}/hunt/client?lite=1`]: async () =>
          linked === "A" ? { body: CLIENT_A } : clientB.route(),
        "GET /client-profiles": { body: PROFILES },
        [`POST /cases/${CASE}/hunt/client`]: async () => ((linked = "B"), { body: { ok: true } }),
        [`GET /client-profiles/${PID_B}`]: profileB,
      });
      await h.render();
      expect(byText(h.panel(), "button", "Mark Approved")).toBeDefined();
      (h.doc.getElementById("cbClientSelect") as FakeEl).value = PID_B;
      byText(h.panel(), "button", "Link case to client").click();
      await flush();
      expect(text(h)).toContain("Loading client baseline…");
      noWritesToA(h);
      clientB.release();
      await flush();
      expect(text(h)).not.toContain("Loading client baseline…");
      expect(text(h)).toContain("Client B · baseline version 1");
      expect(text(h)).toContain("Linked.");
      expect(byText(h.panel(), "button", "Mark Approved")).toBeDefined();
    });

    it("a reload whose answer names another client drops A's controls while the client list is still out", async () => {
      let linked = "A";
      const list = held({ body: PROFILES });
      const h = harness(undefined, {
        [`GET /cases/${CASE}/hunt/client?lite=1`]: async () => ({
          body: linked === "A" ? CLIENT_A : CLIENT_B,
        }),
        "GET /client-profiles": async () => (linked === "A" ? { body: PROFILES } : list.route()),
        [`GET /client-profiles/${PID_B}`]: profileB,
      });
      await h.render();
      expect(byText(h.panel(), "button", "Mark Approved")).toBeDefined();
      linked = "B"; // relinked elsewhere (another analyst); a live update reloads the panel
      const done = h.render();
      await flush();
      expect(text(h)).toContain("Loading client baseline…");
      noWritesToA(h);
      list.release();
      await done;
      expect(text(h)).toContain("Client B · baseline version 1");
    });

    it("a plain same-client reload keeps the old drawing until the new one is ready", async () => {
      const list = held({ body: PROFILES });
      let first = true;
      const h = harness(undefined, {
        "GET /client-profiles": async () => (first ? { body: PROFILES } : list.route()),
      });
      await h.render();
      first = false;
      const done = h.render();
      await flush();
      expect(text(h)).not.toContain("Loading client baseline…");
      expect(byText(h.panel(), "button", "Mark Approved")).toBeDefined();
      list.release();
      await done;
    });
  });
});
