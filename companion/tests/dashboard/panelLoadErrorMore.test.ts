import { describe, expect, it } from "vitest";
import { drainAll, fakePage, type Pending } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3512 — three more reads turned a failed answer into an empty result: the trusted-activity marks
// ("Hide trusted" silently stopped hiding), the mobile backup record form's candidate imports ("no
// recognized pair found") and the Velociraptor bundle list ("No bundles yet"). Same rule as #3502:
// a failure says so and keeps what was on screen; the empty state only follows a real empty answer.

type Fn = (...a: unknown[]) => unknown;
type Api = Record<string, Fn> & { activeCaseId?: string | null };
const ESC = ["dashboard-escape.js", "dashboard-values.js"];
const HELPER = "dashboard-load-error.js";

const req = (p: ReturnType<typeof fakePage>, part: string, nth = -1): Pending => {
  const all = p.requests.filter((r) => r.url.includes(part));
  return all[nth < 0 ? all.length + nth : nth];
};
const boom = (r: Pending, status = 500) => r.answer({ error: "<img src=x onerror=alert(1)>" }, false, status);

describe("trusted-activity marks (#3512)", () => {
  const ROWS = { rows: { ev1: { label: "ours", value: "198.51.100.7" } } };
  function setup(withHelper = true) {
    const p = fakePage("c1");
    let renders = 0;
    const api = loadDashboardModule<Api>(
      "dashboard-trusted-activity.js",
      [...ESC, ...(withHelper ? [HELPER] : [])],
      {
        ...p.globals,
        DfirState: { lastFt: () => [] },
        renderTimelineEvents: () => renders++,
      },
    );
    return { p, api, renders: () => renders };
  }
  async function loaded(withHelper = true) {
    const s = setup(withHelper);
    s.api.loadTrustedActivity("c1");
    req(s.p, "/trusted-activity").answer(ROWS);
    await drainAll();
    s.api.toggleTrustedHidden();
    return s;
  }

  it("a failed refresh keeps the marks, so Hide trusted keeps hiding, and says so", async () => {
    const { p, api } = await loaded();
    expect(api.isTrustedRow("ev1")).toBe(true);
    api.loadTrustedActivity("c1");
    boom(req(p, "/trusted-activity"));
    await drainAll();
    expect(api.isTrustedRow("ev1")).toBe(true);
    expect(api.trustedRowsHidden()).toBe(true);
    const line = p.el("trustedLoadErr").innerHTML;
    expect(line).toMatch(/Could not refresh the trusted-activity marks \(HTTP 500\)/);
    expect(line).not.toContain("<img");
  });

  it("a malformed 200 is a failure, not an empty set of marks", async () => {
    const { p, api } = await loaded();
    api.loadTrustedActivity("c1");
    req(p, "/trusted-activity").answer({ rows: null });
    await drainAll();
    expect(api.isTrustedRow("ev1")).toBe(true);
    expect(p.el("trustedLoadErr").innerHTML).toMatch(/unexpected answer/);
  });

  it("a failed first load says it could not load, and Retry reloads", async () => {
    const { p, api } = setup();
    api.loadTrustedActivity("c1");
    boom(req(p, "/trusted-activity"));
    await drainAll();
    expect(p.el("trustedLoadErr").innerHTML).toMatch(/Could not load the trusted-activity marks/);
    (p.el("trustedLoadErrRetry") as unknown as { onclick: () => void }).onclick();
    req(p, "/trusted-activity").answer(ROWS);
    await drainAll();
    expect(api.isTrustedRow("ev1")).toBe(true);
    expect(p.el("trustedLoadErr").style.display).toBe("none");
  });

  it("a real empty answer still clears the marks", async () => {
    const { p, api } = await loaded();
    api.loadTrustedActivity("c1");
    req(p, "/trusted-activity").answer({ rows: {} });
    await drainAll();
    expect(api.isTrustedRow("ev1")).toBe(false);
  });

  it("an older read never paints over a newer one", async () => {
    const { p, api } = await loaded();
    api.loadTrustedActivity("c1");
    api.loadTrustedActivity("c1");
    req(p, "/trusted-activity", -1).answer(ROWS);
    await drainAll();
    boom(req(p, "/trusted-activity", -2));
    await drainAll();
    expect(p.el("trustedLoadErr").innerHTML).toBe("");
    expect(api.isTrustedRow("ev1")).toBe(true);
  });

  it("a failed first load for a newly opened case never carries the old case's toggle or line", async () => {
    const { p, api } = await loaded();
    api.loadTrustedActivity("c1");
    boom(req(p, "/trusted-activity"));
    await drainAll();
    p.switchCase("c2", api);
    api.loadTrustedActivity("c2");
    expect(p.el("trustedLoadErr").innerHTML).toBe("");
    boom(req(p, "/trusted-activity"));
    await drainAll();
    expect(api.trustedRowsHidden()).toBe(false);
    expect(api.isTrustedRow("ev1")).toBe(false);
    expect(p.el("trustedLoadErr").innerHTML).toMatch(/Could not load the trusted-activity marks/);
  });

  it("without the helper a failure keeps the marks and still says so", async () => {
    const { p, api } = await loaded(false);
    api.loadTrustedActivity("c1");
    boom(req(p, "/trusted-activity"));
    await drainAll();
    expect(api.isTrustedRow("ev1")).toBe(true);
    expect(p.el("trustedLoadErr").textContent).toMatch(/Could not load the trusted-activity marks/);
  });
});

describe("mobile backup record form candidates (#3512)", () => {
  const BACKUP = {
    importSeq: 4,
    originalName: "backup-info.tsv",
    looksLike: "backup-info",
    preview: { deviceIdentity: { kind: "udid", value: "0000-SYNTH" }, capturedAt: "2026-01-02" },
  };
  const APPS = {
    importSeq: 5,
    originalName: "apps.tsv",
    looksLike: "installed-apps",
    preview: { appCount: 3 },
  };
  const NONE = /No recognized/;
  function setup(withHelper = true) {
    const p = fakePage("c1");
    const api = loadDashboardModule<Api>(
      "dashboard-collection-generation-diff.js",
      [...ESC, ...(withHelper ? [HELPER] : [])],
      p.globals,
    );
    return { p, api };
  }

  it("a failed read says so, with Retry, and never 'no recognized pair'", async () => {
    const { p, api } = setup();
    void api.openRecordForm("c1");
    boom(req(p, "candidate-imports"));
    await drainAll();
    const html = api.renderCollectionGenerationDiff() as string;
    expect(html).not.toMatch(NONE);
    expect(html).toMatch(/Could not load the candidate imports \(HTTP 500\)/);
    expect(html).toContain('data-cgd-action="open-record-form"');
    expect(html).not.toContain("<img");
  });

  it("no answer at all is a failure too", async () => {
    const { p, api } = setup();
    void api.openRecordForm("c1");
    req(p, "candidate-imports").fail();
    await drainAll();
    expect(api.renderCollectionGenerationDiff()).toMatch(/Could not load the candidate imports/);
  });

  it("a malformed 200 is a failure, not an empty candidate list", async () => {
    const { p, api } = setup();
    void api.openRecordForm("c1");
    req(p, "candidate-imports").answer({ candidates: [null] });
    await drainAll();
    const html = api.renderCollectionGenerationDiff() as string;
    expect(html).toMatch(/unexpected answer/);
    expect(html).not.toMatch(NONE);
  });

  it("a real empty answer still says no recognized pair", async () => {
    const { p, api } = setup();
    void api.openRecordForm("c1");
    req(p, "candidate-imports").answer({ candidates: [] });
    await drainAll();
    expect(api.renderCollectionGenerationDiff()).toMatch(NONE);
  });

  it("Retry after a failure loads the form", async () => {
    const { p, api } = setup();
    void api.openRecordForm("c1");
    boom(req(p, "candidate-imports"));
    await drainAll();
    void api.openRecordForm("c1");
    expect(api.renderCollectionGenerationDiff()).not.toMatch(/Could not load/);
    req(p, "candidate-imports").answer({ candidates: [BACKUP, APPS] });
    await drainAll();
    expect(api.renderCollectionGenerationDiff()).toContain("backup-info.tsv");
  });

  it("without the helper a failure still says it could not load", async () => {
    const { p, api } = setup(false);
    void api.openRecordForm("c1");
    boom(req(p, "candidate-imports"));
    await drainAll();
    const html = api.renderCollectionGenerationDiff() as string;
    expect(html).toMatch(/Could not load the candidate imports/);
    expect(html).not.toMatch(NONE);
  });
});

describe("Velociraptor bundle list (#3512)", () => {
  const BUNDLES = [{ id: "b1", name: "Triage One", artifacts: ["Windows.System.Pslist"] }];
  function setup(withHelper = true) {
    const p = fakePage("c1");
    const api = loadDashboardModule<Api>(
      "dashboard-velo-triage.js",
      [
        ...ESC,
        ...(withHelper ? [HELPER] : []),
        "dashboard-velo-os.js",
        "dashboard-velo-collect.js",
        "dashboard-velo-bundles-read.js",
      ],
      { ...p.globals, veloCaseId: () => p.el("caseId").value, veloEnabled: true },
    );
    return { p, api };
  }
  async function loaded() {
    const s = setup();
    const done = s.api.loadVeloBundles() as Promise<void>;
    req(s.p, "/bundles").answer(BUNDLES);
    await done;
    return s;
  }

  it("a failed first load says so on both surfaces, never 'No bundles yet'", async () => {
    const { p, api } = setup();
    const done = api.loadVeloBundles() as Promise<void>;
    boom(req(p, "/bundles"));
    await done;
    expect(p.el("veloBundleList").innerHTML).not.toMatch(/No bundles yet/);
    expect(p.el("veloRunList").innerHTML).not.toMatch(/No bundles yet/);
    expect(p.el("veloBundlesLoadErr").innerHTML).toMatch(
      /Could not load the Velociraptor bundles \(HTTP 500\)/,
    );
    expect(p.el("veloRunLoadErr").innerHTML).toMatch(/Could not load the Velociraptor bundles \(HTTP 500\)/);
    expect(p.el("veloBundlesLoadErr").innerHTML).not.toContain("<img");
  });

  it("a failed refresh keeps the bundles in the library, the run list and the shared list", async () => {
    const { p, api } = await loaded();
    const done = api.loadVeloBundles() as Promise<void>;
    boom(req(p, "/bundles"));
    await done;
    expect(p.el("veloBundleList").innerHTML).toContain("Triage One");
    expect(p.el("veloRunList").innerHTML).toContain("Triage One");
    expect((api.veloBundlesList() as unknown[]).length).toBe(1);
    expect(p.el("veloRunLoadErr").innerHTML).toMatch(/Could not refresh the Velociraptor bundles/);
  });

  it("a malformed 200 is a failure, and a later good answer clears the line", async () => {
    const { p, api } = await loaded();
    let done = api.loadVeloBundles() as Promise<void>;
    req(p, "/bundles").answer([{ id: "b2" }]);
    await done;
    expect(p.el("veloBundleList").innerHTML).toContain("Triage One");
    expect(p.el("veloBundlesLoadErr").innerHTML).toMatch(/unexpected answer/);
    done = api.loadVeloBundles() as Promise<void>;
    req(p, "/bundles").answer(BUNDLES);
    await done;
    expect(p.el("veloBundlesLoadErr").style.display).toBe("none");
    expect(p.el("veloRunLoadErr").style.display).toBe("none");
  });

  it("a save that retires a Retry in flight frees both Retry buttons", async () => {
    const { p, api } = setup();
    const done = api.loadVeloBundles() as Promise<void>;
    boom(req(p, "/bundles"));
    await done;
    (p.el("veloRunLoadErrRetry") as unknown as { onclick: () => void }).onclick();
    expect((p.el("veloBundlesLoadErrRetry") as unknown as { disabled: boolean }).disabled).toBe(true);
    api.veloBundlesInvalidate();
    req(p, "/bundles").answer(BUNDLES);
    await drainAll();
    for (const id of ["veloRunLoadErrRetry", "veloBundlesLoadErrRetry"])
      expect((p.el(id) as unknown as { disabled: boolean }).disabled).toBe(false);
    expect(p.el("veloRunLoadErr").innerHTML).toMatch(/Could not load/);
  });

  it("a real empty answer still says 'No bundles yet'", async () => {
    const { p, api } = await loaded();
    const done = api.loadVeloBundles() as Promise<void>;
    req(p, "/bundles").answer([]);
    await done;
    expect(p.el("veloBundleList").innerHTML).toMatch(/No bundles yet/);
  });

  it("an older read never paints over a newer one", async () => {
    const { p, api } = await loaded();
    const a = api.loadVeloBundles() as Promise<void>;
    const b = api.loadVeloBundles() as Promise<void>;
    req(p, "/bundles", -1).answer([]);
    await b;
    boom(req(p, "/bundles", -2));
    await a;
    expect(p.el("veloBundlesLoadErr").innerHTML).toBe("");
    expect(p.el("veloBundleList").innerHTML).toMatch(/No bundles yet/);
  });

  it("without the helper a failure keeps the list and still says so", async () => {
    const s = setup(false);
    let done = s.api.loadVeloBundles() as Promise<void>;
    req(s.p, "/bundles").answer(BUNDLES);
    await done;
    done = s.api.loadVeloBundles() as Promise<void>;
    boom(req(s.p, "/bundles"));
    await done;
    expect(s.p.el("veloBundleList").innerHTML).toContain("Triage One");
    expect(s.p.el("veloBundlesLoadErr").textContent).toMatch(/Could not load the Velociraptor bundles/);
  });
});
