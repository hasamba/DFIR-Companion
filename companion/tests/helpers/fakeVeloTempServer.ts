// A fake Velociraptor server for the temporary-artifact cleanup tests (#3334). It models the lab
// behaviour verified on 0.77.3: once a definition is deleted, a read of its finished flow or hunt
// returns ZERO rows (with only a "not known" log line), and registering the identical definition
// again brings the rows back. Only the VQL shapes the Companion sends are understood.
import type { VqlRunner, VqlRunResult } from "../../src/integrations/velociraptor/velociraptorApi.js";

export interface FakeFlow {
  clientId: string;
  artifact: string;
  state: string;
  rows: unknown[];
}
export interface FakeHunt {
  artifact: string;
  state: string;
  expires?: unknown;
  rows: unknown[];
}

const log = (msg: string): string => `[INFO] 2026-12-05T00:00:00Z ${msg}`;
const nameOf = (yaml: string): string => /^name: (\S+)/m.exec(yaml)?.[1] ?? "";

export class FakeVeloTempServer {
  definitions = new Map<string, string>();
  flows = new Map<string, FakeFlow>();
  hunts = new Map<string, FakeHunt>();
  programs: string[] = [];
  refuseSet = false;
  failLookups: string | Error | null = null;
  /** Called before every program runs; a test can await a gate here to interleave operations. */
  beforeRun: ((program: string) => Promise<void> | void) | null = null;
  /** Rows the next launched flow / hunt will hold. */
  nextRows: unknown[] = [{ A: 1 }, { A: 2 }];
  private seq = 0;

  runner: VqlRunner = async (statements) => {
    const program = statements.join("\n");
    this.programs.push(program);
    if (this.beforeRun) await this.beforeRun(program);
    return this.answer(program);
  };

  private result(rows: unknown[], stderr = ""): VqlRunResult {
    return { rows, raw: rows.map((r) => JSON.stringify(r)).join("\n"), stderr };
  }

  private define(program: string): boolean {
    const yaml = /'''([\s\S]*?)'''/.exec(program)?.[1] ?? "";
    if (this.refuseSet) return false;
    this.definitions.set(nameOf(yaml), yaml);
    return true;
  }

  private answer(program: string): VqlRunResult {
    if (program.includes("hunt(description=")) return this.launchHunt(program);
    if (program.includes("collect_client(")) return this.launchFlow(program);
    if (program.includes("SELECT artifact_set(definition=def)")) {
      return this.define(program)
        ? this.result([{ S: "ok" }])
        : this.result([{ S: null }], log("artifact_set: PermissionDenied: ARTIFACT_WRITER"));
    }
    const presence = /artifact_definitions\(names='([^']+)'\)/.exec(program);
    if (presence) {
      const n = presence[1];
      return this.definitions.has(n)
        ? this.result([{ name: n }])
        : this.result([], log(`artifact_definitions: artifact ${n} not known`));
    }
    if (program.includes("FROM artifact_definitions() WHERE name =~")) {
      return this.result([...this.definitions.keys()].map((name) => ({ name })));
    }
    const del = /artifact_delete\(name='([^']+)'\)/.exec(program);
    if (del) {
      const had = this.definitions.delete(del[1]);
      return this.result(
        [{ D: had ? del[1] : null }],
        had ? "" : log(`artifact_delete: Artifact '${del[1]}' not found`),
      );
    }
    const info =
      /artifacts_with_results, request\.artifacts AS req_artifacts FROM flows\(client_id='[^']+'\) WHERE session_id='([^']+)'/.exec(
        program,
      );
    if (info) {
      const f = this.flows.get(info[1]);
      return this.result(
        f ? [{ artifacts_with_results: [`${f.artifact}/Pivot0`], req_artifacts: [f.artifact] }] : [],
      );
    }
    if (program.includes("client_info(")) return this.result([]);
    if (program.includes("FROM hunts() WHERE") || program.includes("FROM flows(client_id="))
      return this.lookups(program);
    const src = /source\(client_id='([^']+)', flow_id='([^']+)', artifact='([^'/]+)\/?[^']*'\)/.exec(program);
    if (src) return this.readRows(src[3], this.flows.get(src[2])?.rows ?? []);
    const hr = /hunt_results\(hunt_id='([^']+)', artifact='([^'/]+)\/?[^']*'\)/.exec(program);
    if (hr) return this.readRows(hr[2], this.hunts.get(hr[1])?.rows ?? []);
    return this.result([]);
  }

  private readRows(artifact: string, rows: unknown[]): VqlRunResult {
    if (!this.definitions.has(artifact))
      return this.result([], log(`source: Artifact ${artifact}/Pivot0 not known`));
    return this.result(rows);
  }

  private launchHunt(program: string): VqlRunResult {
    if (!this.define(program)) return this.result([{ Hunt: null }], log("artifact_set: PermissionDenied"));
    const artifact = /artifacts='([^']+)'/.exec(program)?.[1] ?? "";
    const huntId = `H.T${++this.seq}`;
    this.hunts.set(huntId, {
      artifact,
      state: "RUNNING",
      expires: Date.now() * 1000 + 3.6e9,
      rows: [...this.nextRows],
    });
    return this.result([{ Hunt: { HuntId: huntId, state: "RUNNING" } }]);
  }

  private launchFlow(program: string): VqlRunResult {
    if (!this.define(program)) return this.result([{ Flow: null }], log("artifact_set: PermissionDenied"));
    const clientId = /client_id='([^']+)'/.exec(program)?.[1] ?? "";
    const artifact = /artifacts=\['([^']+)'\]/.exec(program)?.[1] ?? "";
    const flowId = `F.T${++this.seq}`;
    this.flows.set(flowId, { clientId, artifact, state: "RUNNING", rows: [...this.nextRows] });
    return this.result([{ Flow: { flow_id: flowId } }]);
  }

  private lookups(program: string): VqlRunResult {
    if (this.failLookups instanceof Error) throw this.failLookups;
    if (typeof this.failLookups === "string") return this.result([], log(`hunts: ${this.failLookups}`));
    const rows: unknown[] = [];
    for (const m of program.matchAll(/'([^']+)' IN start_request\.artifacts/g))
      for (const [id, h] of this.hunts)
        if (h.artifact === m[1]) rows.push({ Q: "name", hunt_id: id, state: h.state, expires: h.expires });
    for (const m of program.matchAll(/hunt_id='([^']+)'/g)) {
      const h = this.hunts.get(m[1]);
      if (h) rows.push({ Q: "hunt", hunt_id: m[1], state: h.state, expires: h.expires });
    }
    for (const m of program.matchAll(/flows\(client_id='([^']+)'\) WHERE session_id='([^']+)'/g)) {
      const f = this.flows.get(m[2]);
      if (f && f.clientId === m[1])
        rows.push({ Q: "flow", client_id: m[1], session_id: m[2], state: f.state });
    }
    return this.result(rows);
  }
}
