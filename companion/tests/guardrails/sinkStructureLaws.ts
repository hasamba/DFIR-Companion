// GUARDRAIL: the text the evidence holds never changes the SHAPE of anything the server hands out or
// sends.
//
// exportSinks.test.ts looks for a few known payloads. Here a case holds text in EVERY string field its
// state type declares (typedState.ts), once plain and once for each kind of hostile text. Every GET
// route of the route inventory is asked, every push and export is pressed, and every written report is
// read. Each document is parsed by its own grammar (sinkParsers.ts: strict CSV, HTML tags and inline
// scripts, the product's Markdown parser, XML, JSON, zip entry names, headers), and it must have the
// same rows, elements, headings and tables as the plain case's. A media type no reader knows fails.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { pollFor, timeBudget } from "../helpers/poll.js";
import { allRoutes, concrete } from "./exitCase.js";
import { startExitServer, startStub, type ExitServer, type Stub } from "./exitHarness.js";
import { CONTENT_DISPOSITION, shapeOf, zipShapes, type Shape } from "./sinkParsers.js";
import { typedState } from "./typedState.js";

/** One flavour of text for the field numbered n. Each keeps "zqx<n>", which finds it again. */
const FLAVOURS: Readonly<Record<string, (n: number, path: string) => string>> = {
  plain: (n) => `zqx${n} words`,
  formula: (n) => `${["=", "+", "-", "@"][n % 4]}HYPERLINK("zqx${n}","a")+cmd|' /C calc'!A0`,
  markup: (n) =>
    `zqx${n}<img src=x onerror=a()></script><script>a(</script><!-- "'>]]> [l](javascript:a) ![i](data:text/html,a) \${a} &x`,
  structure: (n) => `zqx${n}\r\n# H\r\n\`\`\`\nzqx${n}\n<!--\n===\n# H | a | b |\n\\" , ; \\| \` ' "`,
  bytes: (n, path) =>
    `zqx${n}\u0000\u0001\u000b\u007f\u200b\u202e\u2028\ud800\ufffe\t${/description$/.test(path) ? "A".repeat(20_000) : ""}`,
};

/** Routes whose answer is not made from the case, each with why. */
const NOT_READ: readonly [RegExp, string][] = [[/\/(stream|events)$/, "a live stream that stays open"]];
/** Writes that put a document together or send one out. */
const SENDS = /\/(push|export|report)(\/|$)/;

const RESERVED_NAMES = /filename="([^"]*)"/;

/** The laws for the plain case and these flavours: two test files share the flavours out. */
export function sinkLaws(picked: readonly string[]): void {
  describe(`evidence text does not change the shape of a document: ${picked.join(", ")}`, () => {
    let server: ExitServer;
    let stub: Stub;
    const documents: Record<string, Map<string, Shape>> = {};
    const problems: string[] = [];
    const unreadable = new Set<string>();

    async function read(flavour: string, name: string, type: string, bytes: Buffer): Promise<void> {
      const put = (key: string, shape: Shape | null, text: string): void => {
        if (shape) documents[flavour].set(key, shape);
        else if (text.includes("zqx")) unreadable.add(`${key} (${type})`);
      };
      try {
        if (bytes.subarray(0, 2).toString() === "PK")
          for (const [member, shape, text] of await zipShapes(bytes)) put(`${name} » ${member}`, shape, text);
        else {
          const text = bytes.toString("utf8");
          put(name, shapeOf(type, text), text);
        }
      } catch (err) {
        problems.push(`${flavour}: ${name}: ${String((err as Error).message).slice(0, 200)}`);
      }
    }

    async function ask(flavour: string, caseId: string, method: string, pattern: string): Promise<void> {
      const key = `${method.toUpperCase()} ${pattern}`;
      const url = pattern.endsWith(".html") ? pattern.replace(":id", caseId) : concrete(pattern, caseId);
      const res = await fetch(server.base + url, {
        method: method.toUpperCase(),
        headers: method === "get" ? {} : { "content-type": "application/json" },
        body: method === "get" ? undefined : JSON.stringify({ findingId: "f1", findingIds: ["f1"] }),
        signal: AbortSignal.timeout(timeBudget(20_000)),
      });
      const disposition = res.headers.get("content-disposition");
      if (disposition && !CONTENT_DISPOSITION.test(disposition))
        problems.push(`${flavour}: ${key}: Content-Disposition ${JSON.stringify(disposition)}`);
      if (/[/\\]|\.\./.test(RESERVED_NAMES.exec(disposition ?? "")?.[1] ?? ""))
        problems.push(`${flavour}: ${key}: a path in the download name`);
      if (res.status === 500) problems.push(`${flavour}: ${key}: 500 ${(await res.text()).slice(0, 200)}`);
      else if (res.ok)
        await read(flavour, key, res.headers.get("content-type") ?? "", Buffer.from(await res.arrayBuffer()));
      else await res.body?.cancel();
    }

    async function fill(flavour: string, caseId: string): Promise<void> {
      const write = FLAVOURS[flavour];
      let n = 0;
      const state = typedState((path) => write(++n, path));
      await server.ask("post", "/cases", { caseId, name: write(9000, "name"), investigator: "alice" });
      const store = new StateStore(new CaseStore(server.casesRoot));
      await pollFor("the case database to be free for the seed", () =>
        store.save({ ...state, caseId } as never).then(
          () => true,
          (err: unknown) => (/database is locked/.test(String(err)) ? null : Promise.reject(err as Error)),
        ),
      );
      const text = write(9001, "text");
      const note = { text, title: text, body: text, statement: text, description: text, author: text };
      for (const path of ["notebook", "hypotheses", "playbook", "findings", "iocs"])
        await server.ask("post", `/cases/${caseId}/${path}`, {
          ...note,
          severity: "High",
          value: text,
          type: "other",
        });
      await server.ask("post", `/cases/${caseId}/comments`, { ...note, targetType: "event", targetId: "e1" });
    }

    beforeAll(async () => {
      stub = await startStub(() => ({
        status: 200,
        body: JSON.stringify({ id: "1", key: "IR-1", data: { case_id: 1, id: 1, cases: [] }, results: [] }),
      }));
      const env: Record<string, string> = {
        DFIR_OCR_SEARCH: "off",
        DFIR_JIRA_PROJECT_KEY: "IR",
        DFIR_NOTION_PARENT_PAGE_ID: "0".repeat(32),
        DFIR_CLICKUP_LIST_ID: "1",
      };
      for (const service of ["MISP", "IRIS", "TIMESKETCH", "JIRA", "SERVICENOW", "NOTION", "CLICKUP"]) {
        for (const key of ["KEY", "TOKEN", "PASSWORD", "USER", "API_KEY"])
          env[`DFIR_${service}_${key}`] = "alice";
        env[`DFIR_${service}_URL`] = stub.origin;
      }
      server = await startExitServer(env, stub.origin);
      const routes = allRoutes().filter(
        ([method, path]) =>
          path.startsWith("/cases/:id/") &&
          !NOT_READ.some(([re]) => re.test(path)) &&
          (method === "get" || (method === "post" && SENDS.test(path))),
      );
      const flavours = ["plain", ...picked];
      for (const flavour of flavours) {
        documents[flavour] = new Map();
        await fill(flavour, `sink-${flavour}`);
      }
      // The reads of one case touch nothing of another, so the cases are read side by side.
      await Promise.all(
        flavours.map(async (flavour) => {
          const caseId = `sink-${flavour}`;
          // The report first: the reads of the report files need it.
          await ask(flavour, caseId, "post", "/cases/:id/report");
          for (const [method, pattern] of routes)
            if (method === "get") await ask(flavour, caseId, method, pattern);
          await ask(flavour, caseId, "get", "/cases/:id/report/report.html");
        }),
      );
      // Pushes one case at a time: what the stand-in receives must belong to one case.
      for (const flavour of flavours) {
        const caseId = `sink-${flavour}`;
        const before = stub.sent.length;
        for (const [method, pattern] of routes)
          if (method === "post") await ask(flavour, caseId, method, pattern);
        await server.idle(caseId);
        for (const [i, sent] of stub.sent.slice(before).entries()) {
          const type = String((sent.headers as Record<string, string>)["content-type"] ?? "");
          if (/json/.test(type) && sent.body)
            await read(flavour, `SENT ${sent.url.replace(caseId, "")} #${i}`, type, Buffer.from(sent.body));
        }
      }
    }, timeBudget(150_000));

    afterAll(async () => {
      await server?.stop();
      await stub?.close();
    });

    it("reads the documents it claims to", () => {
      const names = [...documents.plain.keys()];
      const kinds = new Set([...documents.plain.values()].map((s) => s.kind));
      expect([...kinds].sort()).toEqual(expect.arrayContaining(["csv", "html", "json", "markdown", "xml"]));
      expect(names.length).toBeGreaterThan(80);
      expect(names.filter((n) => n.startsWith("SENT ")).length).toBeGreaterThan(0);
    });

    it("knows how to read every media type that carries case text", () => {
      expect([...unreadable].sort()).toEqual([]);
    });

    it("gets a well-formed document for every kind of text", () => {
      expect([...new Set(problems)].sort()).toEqual([]);
    });

    it.each([...picked])(
      "has the same rows, elements and headings with %s text as with plain text",
      (flavour) => {
        const differs: string[] = [];
        for (const [name, plain] of documents.plain) {
          const other = documents[flavour].get(name);
          // The redacted package is still parsed above. Its shape is not compared: the anonymizer finds
          // entities by the text itself, so which rows it merges depends on that text.
          if (!other || plain.kind === "json" || name.includes("/export/redacted")) continue;
          const at = plain.parts.findIndex((p, i) => other.parts[i] !== p);
          const where = at >= 0 ? at : plain.parts.length;
          // Fewer rows of a text format is a value that no longer qualifies; MORE is injected structure.
          const injected =
            plain.kind === "lines" || plain.kind === "csv"
              ? other.parts.length > plain.parts.length || (at >= 0 && at < other.parts.length)
              : at >= 0 || other.parts.length !== plain.parts.length;
          if (injected)
            differs.push(
              `${name} (${plain.kind}) at ${where}: ${plain.parts.slice(where, where + 3).join(" / ")} became ${other.parts.slice(where, where + 3).join(" / ")} (${plain.parts.length} → ${other.parts.length})`,
            );
        }
        expect(differs).toEqual([]);
      },
    );
  });
}
