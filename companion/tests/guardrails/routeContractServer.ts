// The real server with a counting stand-in for every model it can call.
import { createServer, type AddressInfo } from "node:http";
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

export interface ContractServer extends GuardServer {
  /** Requests the stand-in model has received. */
  modelCalls(): number;
}

export async function startContractServer(options: GuardOptions = {}): Promise<ContractServer> {
  let calls = 0;
  const stub = createServer((req, res) => {
    calls++;
    req.resume().on("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          id: "stub",
          model: "stub",
          choices: [
            {
              index: 0,
              finish_reason: "stop",
              message: { role: "assistant", content: JSON.stringify(ANSWER) },
            },
          ],
          usage: { prompt_tokens: 1, completion_tokens: 1 },
        }),
      );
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
      DFIR_AI_SECOND_OPINION_MODEL: "stub",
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
    async stop() {
      stub.closeAllConnections();
      stub.close();
      await server.stop();
    },
  };
}
