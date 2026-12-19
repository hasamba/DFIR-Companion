import { describe, it, expect } from "vitest";
import {
  parseNotionPageId,
  NotionClient,
  NotionApiError,
  type NotionParent,
  type NotionPageRef,
  type NotionBlockRef,
  type NotionBotUser,
} from "../../src/integrations/notion/notionClient.js";
import {
  buildCompanionBlocks,
  batchBlocks,
  tables,
  paragraph,
  richText,
  type NotionBlock,
} from "../../src/integrations/notion/notionBlocks.js";
import {
  pushCaseToNotion,
  NotionExportIncompleteError,
  type NotionClientLike,
  type NotionExportStoreLike,
} from "../../src/integrations/notion/notionPush.js";
import { notionExportSchema, type NotionExport } from "../../src/integrations/notion/notionExportStore.js";
import { emptyState, type InvestigationState, type Finding } from "../../src/analysis/stateTypes.js";
import { emptyReportMeta } from "../../src/reports/reportMeta.js";
import { RESPONSE_SIZE_LIMITS, ResponseTooLargeError } from "../../src/providers/boundedResponse.js";

const AT = "2026-01-01T00:00:00.000Z";
const noop = async (): Promise<void> => {};

// Plain text of a built block (reads block[type].rich_text), for assertions / the mock.
function plainTextOf(b: NotionBlock): string | undefined {
  const body = (b as Record<string, unknown>)[b.type] as
    { rich_text?: Array<{ text?: { content?: string } }> } | undefined;
  const rt = body?.rich_text;
  if (!Array.isArray(rt)) return undefined;
  return rt.map((r) => r.text?.content ?? "").join("");
}

// ---- parseNotionPageId -----------------------------------------------------

describe("parseNotionPageId", () => {
  const ID32 = "1a2b3c4d5e6f78901a2b3c4d5e6f7890";
  const DASHED = "1a2b3c4d-5e6f-7890-1a2b-3c4d5e6f7890";
  it("reads a bare 32-hex id, a dashed UUID, and notion.so URLs; rejects junk", () => {
    expect(parseNotionPageId(ID32)).toBe(DASHED);
    expect(parseNotionPageId(DASHED)).toBe(DASHED);
    expect(parseNotionPageId(`https://www.notion.so/My-Investigation-${ID32}`)).toBe(DASHED);
    expect(parseNotionPageId(`https://www.notion.so/ws/My-Page-${ID32}?pvs=4`)).toBe(DASHED);
    expect(parseNotionPageId(`https://notion.so/ws/Page?p=${ID32}`)).toBe(DASHED);
    expect(parseNotionPageId("not a page")).toBeNull();
    expect(parseNotionPageId("")).toBeNull();
  });

  it("takes the PAGE id from the path, not the ?v= view id, on an app.notion.com copy link", () => {
    const url =
      "https://app.notion.com/p/acme/Monthly-Threat-Hunting-Report-0f1e2d3c4b5a69788796a5b4c3d2e1f0?v=9a8b7c6d5e4f30211f2e3d4c5b6a7089&source=copy_link";
    expect(parseNotionPageId(url)).toBe("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"); // NOT the 9a8b7c6d… view id
  });

  it("drops a #block fragment and trailing query params", () => {
    expect(
      parseNotionPageId(`https://www.notion.so/Title-${ID32}?pvs=4#abc123def456abc123def456abc12345`),
    ).toBe(DASHED);
  });
});

// ---- block rendering -------------------------------------------------------

describe("notionBlocks", () => {
  it("chunks rich text at 2000 chars per run", () => {
    const runs = richText("a".repeat(2500));
    expect(runs).toHaveLength(2);
    expect(runs[0].text.content).toHaveLength(2000);
    expect(runs[1].text.content).toHaveLength(500);
  });

  it("builds a table with a header row and caps rows per table block", () => {
    const one = tables(
      ["A", "B"],
      [
        ["1", "2"],
        ["3", "4"],
      ],
    );
    expect(one).toHaveLength(1);
    const t = one[0].table as { table_width: number; has_column_header: boolean; children: unknown[] };
    expect(t.table_width).toBe(2);
    expect(t.has_column_header).toBe(true);
    expect(t.children).toHaveLength(3); // header + 2 data rows

    const big = tables(
      ["A"],
      Array.from({ length: 200 }, (_, i) => [String(i)]),
    );
    expect(big).toHaveLength(3); // 200 rows split into 90/90/20
  });

  it("colors a Critical finding header red and includes the section headings", () => {
    const blocks = buildCompanionBlocks(sampleState(), emptyReportMeta(), { caseId: "c1", exportedAt: AT });
    expect(blocks[0].type).toBe("callout"); // managed banner first
    expect(blocks.some((b) => b.type === "heading_2" && plainTextOf(b) === "Findings")).toBe(true);
    expect(blocks.some((b) => b.type === "heading_2" && plainTextOf(b) === "Incident Timeline")).toBe(true);
    const crit = blocks.find((b) => b.type === "callout" && plainTextOf(b)?.startsWith("[Critical]"));
    expect((crit?.callout as { color: string }).color).toBe("red_background");
  });

  it("#3199: a dismissed Critical gets the Info badge but keeps its original grade in the text", () => {
    const state = {
      ...sampleState(),
      findings: [{ ...finding(1, "Critical"), status: "dismissed" as const }],
    };
    const blocks = buildCompanionBlocks(state, emptyReportMeta(), { caseId: "c1", exportedAt: AT });
    const crit = blocks.find((b) => b.type === "callout" && plainTextOf(b)?.startsWith("[Critical]"));
    const body = crit?.callout as { color: string; icon: { emoji: string } };
    expect(body.color).toBe("gray_background");
    expect(body.icon.emoji).toBe("⚪");
  });

  it("packs blocks into ≤100-weight batches; a 90-row table is one batch", () => {
    const batched = batchBlocks(Array.from({ length: 150 }, () => paragraph("x")));
    expect(batched).toHaveLength(2);
    expect(batched[0]).toHaveLength(100);
    const tableBlock = tables(
      ["A"],
      Array.from({ length: 90 }, () => ["x"]),
    )[0];
    expect(batchBlocks([tableBlock])).toHaveLength(1); // weight 91 ≤ 100
  });

  // #1326: the IOC table is a read surface an analyst consumes like the markdown report, so a
  // sender-controlled indicator (#1266) carries the same "(client-reported)" suffix there. The
  // plain sighting beside it stays bare — absence is the default, not a third label.
  it("suffixes a client-reported IOC value in the IOC table, and nothing else", () => {
    const state: InvestigationState = {
      ...sampleState(),
      iocs: [
        { id: "i1", type: "ip", value: "8.8.8.8", firstSeen: AT },
        { id: "i2", type: "ip", value: "203.0.113.9", firstSeen: AT, provenance: "client-reported" },
      ],
    };
    const blocks = buildCompanionBlocks(state, emptyReportMeta(), { caseId: "c1", exportedAt: AT });
    const heading = blocks.findIndex(
      (b) => b.type === "heading_2" && plainTextOf(b) === "Indicators of Compromise",
    );
    expect(heading).toBeGreaterThan(-1);
    const iocTable = blocks[heading + 1];
    expect(iocTable.type).toBe("table");
    const rows = (iocTable.table as { children: NotionBlock[] }).children;
    const cellText = (row: NotionBlock, col: number): string =>
      (row.table_row as { cells: Array<Array<{ text: { content: string } }>> }).cells[col]
        .map((r) => r.text.content)
        .join("");
    const values = rows.slice(1).map((row) => cellText(row, 1));
    expect(values).toEqual(["8.8.8.8", "203.0.113.9 (client-reported)"]);
  });

  // #1471 finding 6: the table carried only the client-reported suffix. A value read out of free
  // text — a network IOC (#1461) or a hash (#1459) — now carries its own note, through the same
  // helper the other surfaces use, so the Notion page cannot drift from the markdown report.
  it("suffixes a mentioned network IOC and a mentioned hash with their own notes (#1471)", () => {
    const state: InvestigationState = {
      ...sampleState(),
      iocs: [
        { id: "i1", type: "ip", value: "91.191.209.46", firstSeen: AT, provenance: "mentioned" },
        { id: "i2", type: "hash", value: "a".repeat(64), firstSeen: AT, provenance: "mentioned" },
        { id: "i3", type: "ip", value: "203.0.113.9", firstSeen: AT, provenance: "client-reported" },
      ],
    };
    const blocks = buildCompanionBlocks(state, emptyReportMeta(), { caseId: "c1", exportedAt: AT });
    const heading = blocks.findIndex(
      (b) => b.type === "heading_2" && plainTextOf(b) === "Indicators of Compromise",
    );
    const rows = (blocks[heading + 1].table as { children: NotionBlock[] }).children;
    const cellText = (row: NotionBlock, col: number): string =>
      (row.table_row as { cells: Array<Array<{ text: { content: string } }>> }).cells[col]
        .map((r) => r.text.content)
        .join("");
    expect(rows.slice(1).map((row) => cellText(row, 1))).toEqual([
      "91.191.209.46 (referenced in free text; no network record)",
      `${"a".repeat(64)} (mentioned in free text; no file with this hash was observed)`,
      "203.0.113.9 (client-reported)",
    ]);
  });
});

// ---- orchestrator with a recording in-memory mock --------------------------

interface MockBlock {
  id: string;
  type: string;
  archived: boolean;
  plainText?: string;
  parentId: string;
  children: string[];
}

class MockNotion implements NotionClientLike {
  private seq = 0;
  pages = new Map<string, { id: string; url: string; children: string[] }>();
  blocks = new Map<string, MockBlock>();
  createPageCalls: { parent: NotionParent; title: string }[] = [];
  appendCalls: { blockId: string; count: number }[] = [];
  meCalled = false;
  failArchive = false;
  failDatabaseCreate = false; // simulate "this id is a page, not a database" (Notion 400)

  private newId(prefix: string): string {
    return `${prefix}-${++this.seq}`;
  }
  private childrenOf(parentId: string): string[] {
    const p = this.pages.get(parentId);
    if (p) return p.children;
    const b = this.blocks.get(parentId);
    if (b) return b.children;
    throw new Error(`unknown parent ${parentId}`);
  }

  seedPage(id: string): void {
    this.pages.set(id, { id, url: `https://notion.so/${id}`, children: [] });
  }
  seedBlock(parentId: string, type: string, plainText?: string): string {
    const id = this.newId("blk");
    this.blocks.set(id, { id, type, archived: false, plainText, parentId, children: [] });
    this.childrenOf(parentId).push(id);
    return id;
  }

  async me(): Promise<NotionBotUser> {
    this.meCalled = true;
    return { id: "bot", name: "test" };
  }

  async retrievePage(pageId: string): Promise<NotionPageRef> {
    const p = this.pages.get(pageId);
    if (!p) throw new NotionApiError("not found", 404, "notfound");
    return { id: p.id, url: p.url };
  }

  async retrieveBlock(blockId: string): Promise<NotionBlockRef | null> {
    const b = this.blocks.get(blockId);
    if (!b || b.archived) return null;
    return { id: b.id, type: b.type, archived: b.archived, plainText: b.plainText };
  }

  async listChildren(blockId: string): Promise<NotionBlockRef[]> {
    return this.childrenOf(blockId)
      .map((id) => this.blocks.get(id))
      .filter((b): b is MockBlock => !!b && !b.archived)
      .map((b) => ({ id: b.id, type: b.type, archived: b.archived, plainText: b.plainText }));
  }

  async appendChildren(blockId: string, children: NotionBlock[]): Promise<NotionBlockRef[]> {
    this.appendCalls.push({ blockId, count: children.length });
    const refs: NotionBlockRef[] = [];
    for (const c of children) {
      const id = this.newId("blk");
      this.blocks.set(id, {
        id,
        type: c.type,
        archived: false,
        plainText: plainTextOf(c),
        parentId: blockId,
        children: [],
      });
      this.childrenOf(blockId).push(id);
      refs.push({ id, type: c.type });
    }
    return refs;
  }

  async archiveBlock(blockId: string): Promise<void> {
    if (this.failArchive) throw new Error("archive failed");
    const b = this.blocks.get(blockId);
    if (b) b.archived = true;
  }

  async createPage(parent: NotionParent, title: string): Promise<NotionPageRef> {
    this.createPageCalls.push({ parent, title });
    if (this.failDatabaseCreate && "database_id" in parent)
      throw new NotionApiError("not a database", 400, "validation");
    const id = this.newId("page");
    this.pages.set(id, { id, url: `https://notion.so/${id}`, children: [] });
    return { id, url: `https://notion.so/${id}` };
  }
}

class MemStore implements NotionExportStoreLike {
  data = new Map<string, NotionExport>();
  async load(caseId: string): Promise<NotionExport> {
    return this.data.get(caseId) ?? notionExportSchema.parse({});
  }
  async record(caseId: string, patch: Partial<NotionExport>): Promise<NotionExport> {
    const next: NotionExport = { ...(this.data.get(caseId) ?? notionExportSchema.parse({})), ...patch };
    this.data.set(caseId, next);
    return next;
  }
}

function finding(i: number, severity: Finding["severity"] = "High"): Finding {
  return {
    id: `f${i}`,
    severity,
    title: `Finding ${i}`,
    description: `desc ${i}`,
    relatedIocs: [],
    sourceScreenshots: [`cap-${i}.png`],
    mitreTechniques: ["T1059"],
    firstSeen: AT,
    lastUpdated: AT,
    status: "open",
  };
}

function sampleState(): InvestigationState {
  return {
    ...emptyState("Case Alpha"),
    findings: [finding(1, "Critical"), finding(2, "High")],
    iocs: [{ id: "i1", type: "ip", value: "8.8.8.8", firstSeen: AT }],
    forensicTimeline: [
      {
        id: "e1",
        timestamp: "2026-06-04T10:00:00Z",
        description: "logon to DC01",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "DC01",
      },
    ],
  };
}

describe("pushCaseToNotion", () => {
  it("creates a new page as a database row, builds the container, and records the pointer", async () => {
    const m = new MockNotion();
    const store = new MemStore();
    const res = await pushCaseToNotion(
      m,
      { caseName: "Case Alpha", state: sampleState() },
      { mode: "new", databaseId: "db-123" },
      { exportedAt: AT, sleep: noop },
      store,
    );
    expect(m.meCalled).toBe(true);
    expect(res.created).toBe(true);
    expect(m.createPageCalls).toHaveLength(1);
    expect(m.createPageCalls[0].parent).toEqual({ database_id: "db-123" });
    expect(m.createPageCalls[0].title).toContain("Case Alpha");
    expect(res.containerBlockId).toBeTruthy();
    expect(res.blocksAppended).toBeGreaterThan(0);
    const saved = await store.load("Case Alpha");
    expect(saved.pageId).toBe(res.pageId);
    expect(saved.containerBlockId).toBe(res.containerBlockId);
    expect(saved.databaseId).toBe("db-123");
  });

  it("exports into an existing page (empty store) without creating a page", async () => {
    const m = new MockNotion();
    m.seedPage("page-1");
    const store = new MemStore();
    const res = await pushCaseToNotion(
      m,
      { caseName: "c1", state: sampleState() },
      { mode: "existing", pageId: "page-1" },
      { exportedAt: AT, sleep: noop },
      store,
    );
    expect(m.createPageCalls).toHaveLength(0);
    expect(res.created).toBe(false);
    const pageChildren = await m.listChildren("page-1");
    expect(pageChildren.some((b) => b.type === "toggle")).toBe(true);
    expect((await store.load("c1")).pageId).toBe("page-1");
  });

  it("re-export refreshes the managed container and never archives the user's own blocks", async () => {
    const m = new MockNotion();
    m.seedPage("page-1");
    const userNote = m.seedBlock("page-1", "paragraph", "my investigator note"); // OUTSIDE the container
    const store = new MemStore();
    await pushCaseToNotion(
      m,
      { caseName: "c1", state: sampleState() },
      { mode: "existing", pageId: "page-1" },
      { exportedAt: AT, sleep: noop },
      store,
    );
    const container = (await store.load("c1")).containerBlockId;

    const res2 = await pushCaseToNotion(
      m,
      { caseName: "c1", state: sampleState() },
      { mode: "existing", pageId: "page-1" },
      { exportedAt: AT, sleep: noop },
      store,
    );
    expect(res2.containerRecreated).toBe(false);
    expect(res2.containerBlockId).toBe(container); // same container reused
    expect(res2.blocksArchived).toBeGreaterThan(0); // old container children archived
    expect(m.blocks.get(userNote)!.archived).toBe(false); // user note survived
    expect((await m.listChildren("page-1")).some((b) => b.id === userNote)).toBe(true);
  });

  it("recreates the container when the user deleted it", async () => {
    const m = new MockNotion();
    m.seedPage("page-1");
    const store = new MemStore();
    await pushCaseToNotion(
      m,
      { caseName: "c1", state: sampleState() },
      { mode: "existing", pageId: "page-1" },
      { exportedAt: AT, sleep: noop },
      store,
    );
    const container = (await store.load("c1")).containerBlockId;
    await m.archiveBlock(container); // user trashed the managed block

    const res = await pushCaseToNotion(
      m,
      { caseName: "c1", state: sampleState() },
      { mode: "existing", pageId: "page-1" },
      { exportedAt: AT, sleep: noop },
      store,
    );
    expect(res.containerRecreated).toBe(true);
    expect(res.containerBlockId).not.toBe(container);
  });

  it("#31: does NOT adopt a same-titled analyst toggle when the remembered container is gone (creates a fresh one instead)", async () => {
    // An analyst has a toggle titled with the Companion container title containing their own notes.
    // The store is lost (fresh install, store cleared). The previous code adopted that toggle by
    // title and archived its children. The fix creates a fresh toggle instead.
    const m = new MockNotion();
    m.seedPage("page-1");
    const containerTitle = "🔍 DFIR Companion — Auto-generated";
    const analystToggle = m.seedBlock("page-1", "toggle", containerTitle);
    m.seedBlock(analystToggle, "paragraph", "analyst's own note 1");
    m.seedBlock(analystToggle, "paragraph", "analyst's own note 2");
    const store = new MemStore(); // empty — remembered container is gone
    const res = await pushCaseToNotion(
      m,
      { caseName: "c1", state: sampleState() },
      { mode: "existing", pageId: "page-1" },
      { exportedAt: AT, sleep: noop },
      store,
    );
    // A fresh container was created, NOT the analyst's toggle.
    expect(res.containerBlockId).not.toBe(analystToggle);
    // The analyst's toggle + its children were NOT archived.
    expect(m.blocks.get(analystToggle)!.archived).toBe(false);
    expect(m.blocks.get(analystToggle)!.children.length).toBe(2);
  });

  it("batches content into ≤100-block appends", async () => {
    const m = new MockNotion();
    const store = new MemStore();
    const big: InvestigationState = {
      ...emptyState("big"),
      findings: Array.from({ length: 40 }, (_, i) => finding(i)),
    };
    const res = await pushCaseToNotion(
      m,
      { caseName: "big", state: big },
      { mode: "new", databaseId: "db" },
      { exportedAt: AT, sleep: noop },
      store,
    );
    const contentAppends = m.appendCalls.filter((a) => a.blockId === res.containerBlockId);
    expect(contentAppends.length).toBeGreaterThan(1);
    for (const a of contentAppends) expect(a.count).toBeLessThanOrEqual(100);
  });

  it("falls back to a parent page when the supplied 'new target' id is a page, not a database", async () => {
    const m = new MockNotion();
    m.failDatabaseCreate = true; // the id isn't a database
    const store = new MemStore();
    // The dashboard sends the same id as both database and parent.
    const res = await pushCaseToNotion(
      m,
      { caseName: "c1", state: sampleState() },
      { mode: "new", databaseId: "x", parentPageId: "x" },
      { exportedAt: AT, sleep: noop },
      store,
    );
    expect(res.created).toBe(true);
    // First create attempt was as a database (failed), then a successful parent-page create.
    expect(m.createPageCalls[0].parent).toEqual({ database_id: "x" });
    expect(m.createPageCalls[1].parent).toEqual({ page_id: "x" });
    expect((await store.load("c1")).databaseId).toBe(""); // recorded as a page parent, not a DB
  });

  // #2414: appending after a failed archive left the previous export's content beside the new one.
  it("stops before writing anything new when the previous content cannot be removed", async () => {
    const m = new MockNotion();
    m.seedPage("page-1");
    const store = new MemStore();
    await pushCaseToNotion(
      m,
      { caseName: "c1", state: sampleState() },
      { mode: "existing", pageId: "page-1" },
      { exportedAt: AT, sleep: noop },
      store,
    );
    m.failArchive = true;
    const appendsBefore = m.appendCalls.length;
    const err = await pushCaseToNotion(
      m,
      { caseName: "c1", state: sampleState() },
      { mode: "existing", pageId: "page-1" },
      { exportedAt: AT, sleep: noop },
      store,
    ).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(NotionExportIncompleteError);
    expect((err as NotionExportIncompleteError).pageId).toBe("page-1");
    expect((err as Error).message).toMatch(/Nothing new was written/);
    expect(m.appendCalls.length).toBe(appendsBefore);
  });

  it("a container failure after the page was made names the page, and the retry finishes that page", async () => {
    const m = new MockNotion();
    const store = new MemStore();
    const real = m.appendChildren.bind(m);
    m.appendChildren = async () => {
      throw new Error("container append failed");
    };
    const err = await pushCaseToNotion(
      m,
      { caseName: "c1", state: sampleState() },
      { mode: "new", databaseId: "db-1" },
      { exportedAt: AT, sleep: noop },
      store,
    ).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(NotionExportIncompleteError);
    const pageId = (err as NotionExportIncompleteError).pageId;
    expect(pageId).toMatch(/^page-/);
    expect((err as Error).message).toMatch(/container append failed/);
    const saved = await store.load("c1");
    expect(saved.pageId).toBe(pageId);
    expect(saved.containerBlockId).toBe("");
    // What the dashboard now sends: the same page, in "existing" mode.
    m.appendChildren = real;
    const res = await pushCaseToNotion(
      m,
      { caseName: "c1", state: sampleState() },
      { mode: "existing", pageId },
      { exportedAt: AT, sleep: noop },
      store,
    );
    expect(res.pageId).toBe(pageId);
    expect(m.createPageCalls).toHaveLength(1);
    expect(res.blocksAppended).toBeGreaterThan(0);
  });

  it("a failed middle batch fails the export, appends nothing after the gap, and names the page", async () => {
    const m = new MockNotion();
    const store = new MemStore();
    const many: InvestigationState = {
      ...sampleState(),
      findings: Array.from({ length: 120 }, (_, i) => finding(i)),
    };
    const real = m.appendChildren.bind(m);
    let calls = 0;
    m.appendChildren = async (blockId, children) => {
      calls++;
      if (calls === 3) throw new Error("rate limited too long"); // container, batch 1, then batch 2 fails
      return real(blockId, children);
    };
    const err = await pushCaseToNotion(
      m,
      { caseName: "c1", state: many },
      { mode: "new", databaseId: "db-1" },
      { exportedAt: AT, sleep: noop },
      store,
    ).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(NotionExportIncompleteError);
    expect((err as Error).message).toMatch(/batch 2 of \d+ failed/);
    expect(calls).toBe(3); // nothing appended after the failed batch
    const saved = await store.load("c1");
    expect(saved.pageId).toBe((err as NotionExportIncompleteError).pageId);
    expect(saved.containerBlockId).toBeTruthy();
  });

  it("serializes two exports of one case, so they never create two pages at once", async () => {
    const m = new MockNotion();
    const store = new MemStore();
    let inFlight = 0;
    let maxInFlight = 0;
    const real = m.createPage.bind(m);
    m.createPage = async (parent, title) => {
      inFlight++;
      maxInFlight = Math.max(maxInFlight, inFlight);
      await new Promise((r) => setTimeout(r, 10));
      inFlight--;
      return real(parent, title);
    };
    const run = () =>
      pushCaseToNotion(
        m,
        { caseName: "c1", state: sampleState() },
        { mode: "new", databaseId: "db-1" },
        { exportedAt: AT, sleep: noop },
        store,
      );
    await Promise.all([run(), run()]);
    expect(maxInFlight).toBe(1);
  });
});

// #3900 — a 200 login/proxy/maintenance page is never an empty success.
describe("NotionClient on a 200 HTML page (#3900)", () => {
  const html = () =>
    new Response("<html>Sign in</html>", { status: 200, headers: { "content-type": "text/html" } });
  const client = (fetchFn: (url: string) => Promise<Response>) =>
    new NotionClient({ token: "ntn_x", fetchFn: fetchFn as unknown as typeof fetch });

  it("me() rejects instead of passing the auth check", async () => {
    await expect(client(async () => html()).me()).rejects.toThrow(
      /invalid JSON from Notion.*retry once Notion is healthy/,
    );
  });

  it("createPage rejects with a NotionApiError of kind http", async () => {
    const err = await client(async () => html())
      .createPage({ page_id: "p1" }, "t")
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(NotionApiError);
    expect((err as NotionApiError).kind).toBe("http");
  });

  it("createPage rejects a 200 JSON reply that carries no page id", async () => {
    await expect(
      client(async () => new Response("{}", { status: 200 })).createPage({ page_id: "p1" }, "t"),
    ).rejects.toThrow(/no page id/);
  });

  it("an empty 200 body still resolves", async () => {
    const page = await client(async () => new Response("", { status: 200 })).retrievePage("p1");
    expect(page.id).toBe("p1");
  });

  it("a too-large 200 body still throws ResponseTooLargeError", async () => {
    const big = "x".repeat(RESPONSE_SIZE_LIMITS.json + 1);
    await expect(client(async () => new Response(big, { status: 200 })).me()).rejects.toBeInstanceOf(
      ResponseTooLargeError,
    );
  });

  it("the push fails without claiming a page was created, and records nothing", async () => {
    const store = new MemStore();
    const fetchFn = async (url: string) =>
      String(url).endsWith("/v1/users/me")
        ? new Response(JSON.stringify({ id: "bot-1", name: "bot" }), { status: 200 })
        : html();
    const err = (await pushCaseToNotion(
      client(fetchFn),
      { caseName: "c1", state: sampleState() },
      { mode: "new", parentPageId: "p1" },
      { exportedAt: AT, sleep: noop },
      store,
    ).catch((e: unknown) => e)) as Error;
    expect(err).toBeInstanceOf(Error);
    expect(err.message).toContain("invalid JSON from Notion");
    expect(err.message).not.toContain("after the page was created");
    expect(store.data.size).toBe(0);
  });
});
