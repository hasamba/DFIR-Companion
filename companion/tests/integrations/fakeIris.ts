// A small in-memory IRIS for the client tests. The answers follow what live v2.4.29 and v3.0.0
// servers sent (#4376): paths, envelopes, field names, page sizes and the `#<id> - ` case prefix.

type Row = Record<string, unknown>;

export interface FakeIris {
  fetchFn: typeof fetch;
  calls: string[];
  cases: Row[];
  version: "v2.4.29" | "v3.0.0";
  /** Answers a request itself when it returns a Response. */
  intercept?: (method: string, url: URL) => Response | undefined;
}

const json = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const page404 = (): Response =>
  new Response("<!doctype html><title>404</title>", {
    status: 404,
    headers: { "content-type": "text/html" },
  });

const TYPES: Record<"ioc" | "asset" | "category" | "status", Row[]> = {
  ioc: [
    ...Array.from({ length: 220 }, (_, i) => ({ type_id: i + 1, type_name: `type-${i + 1}` })),
    { type_id: 221, type_name: "ip-dst" },
  ],
  asset: [
    { asset_id: 5, asset_name: "Account" },
    { asset_id: 9, asset_name: "Windows - Computer" },
  ],
  category: [
    { id: 1, name: "Unspecified" },
    { id: 5, name: "Execution" },
  ],
  status: [
    { id: 1, status_name: "To do" },
    { id: 4, status_name: "Done" },
  ],
};

const V3_ID_FIELDS: Record<string, string> = {
  assets: "asset_id",
  iocs: "ioc_id",
  events: "event_id",
  notes: "note_id",
};

function paged(list: Row[], url: URL, fallback = 10) {
  const per = Number(url.searchParams.get("per_page") ?? fallback);
  const page = Number(url.searchParams.get("page") ?? 1);
  const last_page = Math.ceil(list.length / per);
  return {
    total: list.length,
    data: list.slice((page - 1) * per, page * per),
    last_page,
    current_page: page,
    next_page: page < last_page ? page + 1 : null,
  };
}

export function fakeIris(version: FakeIris["version"]): FakeIris {
  const calls: string[] = [];
  const cases: Row[] = [];
  const store = new Map<string, Row[]>();
  let nextId = 1;

  const rows = (cid: string, kind: string): Row[] => {
    const key = `${cid}/${kind}`;
    const held = store.get(key) ?? [];
    store.set(key, held);
    return held;
  };
  const add = (list: Row[], idField: string, body: Row): Row => {
    const row = { ...body, [idField]: nextId++ };
    list.push(row);
    return row;
  };
  const addCase = (body: Row): Row => {
    const id = cases.length + 1;
    const row = { ...body, case_id: id, case_name: `#${id} - ${String(body.case_name)}` };
    cases.push(row);
    return row;
  };
  const named = (url: URL): Row[] => {
    const wanted = (url.searchParams.get("case_name") ?? "").toLowerCase();
    return cases.filter((c) => String(c.case_name).toLowerCase().includes(wanted));
  };

  function v3(method: string, url: URL, body: Row): Response {
    const p = url.pathname.replace("/api/v2/", "");
    if (p === "manage/case-objects/ioc-types") return json(paged(TYPES.ioc, url));
    if (p === "manage/case-objects/asset-types") return json(paged(TYPES.asset, url));
    if (p === "manage/event-categories") return json(paged(TYPES.category, url));
    if (p === "manage/task-statuses") return json(paged(TYPES.status, url));
    if (p === "cases") {
      if (method === "GET") return json(paged(named(url), url));
      if (!body.case_customer_id) return json({ message: "Data error", data: {} }, 400);
      return json(addCase(body), 201);
    }
    const m = /^cases\/(\d+)(?:\/([a-z-]+)(?:\/(\d+))?)?$/.exec(p);
    if (!m) return page404();
    const [, cid, kind, id] = m;
    if (!kind) return json({ case_id: Number(cid), ...body });
    const held = rows(cid!, kind);
    if (method === "DELETE") {
      const at = held.findIndex((r) => r.id === Number(id));
      if (at < 0) return json({}, 404);
      held.splice(at, 1);
      return new Response(null, { status: 204 });
    }
    if (method === "POST") return json(add(held, V3_ID_FIELDS[kind] ?? "id", body), 201);
    if (kind !== "events") return json(paged(held, url));
    // The last event comes on every page, as IRIS repeats the relative of a listed event.
    const { data, last_page } = paged(held, url, held.length || 1);
    const last = held.at(-1);
    return json({ tim: last && !data.includes(last) ? [...data, last] : data, pagination: { last_page } });
  }

  function legacy(url: URL, body: Row): Response {
    const ok = (data: unknown) => json({ status: "success", message: "", data });
    const cid = String(url.searchParams.get("cid") ?? body.cid ?? "");
    const gone = /^\/case\/notes\/directories\/delete\/(\d+)$/.exec(url.pathname);
    if (gone) {
      store.set(
        `${cid}/directories`,
        rows(cid, "directories").filter((r) => r.id !== Number(gone[1])),
      );
      return ok([]);
    }
    switch (url.pathname) {
      case "/manage/cases/filter": {
        const { data, ...rest } = paged(named(url), url);
        return ok({
          ...rest,
          cases: data.map((c) => ({
            case_id: c.case_id,
            name: c.case_name,
            client: { customer_id: c.case_customer },
          })),
        });
      }
      case "/manage/cases/list":
        return ok(cases);
      case "/manage/cases/add":
        return ok(addCase(body));
      case "/case/summary/update":
        return ok([]);
      case "/manage/ioc-types/list":
        return ok(TYPES.ioc);
      case "/manage/asset-type/list":
        return ok(TYPES.asset);
      case "/manage/event-categories/list":
        return ok(TYPES.category);
      case "/manage/task-status/list":
        return ok(TYPES.status);
      case "/case/assets/list":
        return ok({ assets: rows(cid, "assets") });
      case "/case/ioc/list":
        return ok({ ioc: rows(cid, "iocs") });
      case "/case/timeline/events/list/filter/0":
        return ok({ timeline: rows(cid, "events") });
      case "/case/tasks/list":
        return ok({ tasks: rows(cid, "tasks") });
      case "/case/assets/add":
        return ok(add(rows(cid, "assets"), "asset_id", body));
      case "/case/ioc/add":
        return ok(add(rows(cid, "iocs"), "ioc_id", body));
      case "/case/timeline/events/add":
        return ok(add(rows(cid, "events"), "event_id", body));
      case "/case/tasks/add":
        return ok(add(rows(cid, "tasks"), "task_id", body));
      case "/case/notes/directories/filter":
        return ok(rows(cid, "directories"));
      case "/case/notes/directories/add":
        return ok(add(rows(cid, "directories"), "id", body));
      case "/case/notes/add":
        return ok(add(rows(cid, "notes"), "note_id", body));
      default:
        return page404();
    }
  }

  const iris: FakeIris = {
    calls,
    cases,
    version,
    fetchFn: (async (input: string, init?: RequestInit) => {
      const url = new URL(String(input));
      const method = init?.method ?? "GET";
      calls.push(`${method} ${url.pathname}`);
      const taken = iris.intercept?.(method, url);
      if (taken) return taken;
      const body = init?.body ? (JSON.parse(String(init.body)) as Row) : {};
      if (url.pathname === "/api/ping") return json({ status: "success", message: "pong", data: [] });
      if (url.pathname === "/api/versions")
        return json({ status: "success", message: "", data: { iris_current: iris.version } });
      const isV3 = iris.version === "v3.0.0";
      if (url.pathname.startsWith("/api/v2/")) return isV3 ? v3(method, url, body) : page404();
      return isV3 ? page404() : legacy(url, body);
    }) as unknown as typeof fetch,
  };
  return iris;
}
