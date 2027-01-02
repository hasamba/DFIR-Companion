// The real server with a counting stand-in for every model it can call.
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { startGuardServer, type GuardOptions, type GuardServer } from "./guardServer.js";

const ANSWER = {
  findings: [
    {
      id: "f1",
      severity: "High",
      title: "Repeated failed logon",
      description: "Failed logons from one source",
      relatedIocs: [],
      mitreTechniques: ["T1110"],
    },
  ],
  iocs: [],
  mitreTechniques: [{ id: "T1110", name: "Brute Force" }],
  threads: [],
  summary: "alpha",
  executiveSummary: "alpha",
  attackerPath: "alpha",
  narrativeTimeline: "alpha",
};

/** What the second-opinion model says: one finding more, so the two disagree and there is something to referee. */
const SECOND_ANSWER = {
  ...ANSWER,
  findings: [
    ...ANSWER.findings,
    { ...ANSWER.findings[0], id: "f2", title: "Lateral movement", mitreTechniques: ["T1021"] },
  ],
};

export interface ContractServer extends GuardServer {
  /** Requests the stand-in model has received. */
  modelCalls(): number;
  /** Which model each request named, and whether it carried a picture, in order. */
  asked(): readonly { model: string; image: boolean; body: string }[];
  /** Holds the stand-in model's answers until released, and reports each request it holds. */
  model: {
    hold(): void;
    release(): void;
    onHeld(heard: () => void): () => void;
  };
}

export async function startContractServer(options: GuardOptions = {}): Promise<ContractServer> {
  let calls = 0;
  const log: { model: string; image: boolean; body: string }[] = [];
  let holding = false;
  const held: (() => void)[] = [];
  const listeners = new Set<() => void>();
  const stub = createServer((req, res) => {
    calls++;
    let asked = "";
    req.setEncoding("utf8").on("data", (chunk: string) => (asked += chunk));
    req.on("end", () => {
      log.push({
        model: /"model":"([^"]*)"/.exec(asked)?.[1] ?? "",
        image: asked.includes('"image_url"'),
        body: asked,
      });
      const answer = asked.includes('"model":"second"') ? SECOND_ANSWER : ANSWER;
      const reply = () => {
        if (res.destroyed) return; // the run gave up while it waited
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            id: "stub",
            model: "stub",
            choices: [
              {
                index: 0,
                finish_reason: "stop",
                message: { role: "assistant", content: JSON.stringify(answer) },
              },
            ],
            usage: { prompt_tokens: 1, completion_tokens: 1 },
          }),
        );
      };
      if (!holding) return reply();
      held.push(reply);
      for (const heard of listeners) heard();
    });
  });
  await new Promise<void>((done) => stub.listen(0, "127.0.0.1", done));
  const origin = `http://127.0.0.1:${(stub.address() as AddressInfo).port}`;
  // Every model the server can be set up with, so that no AI button answers "not configured".
  const server = await startGuardServer({
    sealed: true,
    allowOrigin: origin,
    ...options,
    env: {
      DFIR_AI_SECOND_OPINION_PROVIDER: "openai",
      DFIR_AI_SECOND_OPINION_MODEL: "second",
      DFIR_AI_SECOND_OPINION_BASE_URL: `${origin}/v1`,
      DFIR_AI_SECOND_OPINION_KEY: "stub",
      DFIR_JEV_ENABLED: "1",
      DFIR_JEV_BASE_URL: `${origin}/v1`,
      DFIR_JEV_KEY: "stub",
      DFIR_JEV_MODEL: "stub",
      // A deferred run fires soon after an import, so that it cannot land minutes into a test.
      DFIR_AI_AUTO_SYNTHESIZE_MS: "300",
      ...options.env,
    },
  });
  return {
    ...server,
    modelCalls: () => calls,
    asked: () => log,
    model: {
      hold: () => void (holding = true),
      release() {
        holding = false;
        for (const reply of held.splice(0)) reply();
      },
      onHeld(heard) {
        listeners.add(heard);
        return () => void listeners.delete(heard);
      },
    },
    async stop() {
      stub.closeAllConnections();
      stub.close();
      await server.stop();
    },
  };
}
