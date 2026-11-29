import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { HttpPresidioClient } from "../../src/analysis/presidio.js";

// #3136: the analyzer request must never follow a redirect. fetch's default re-sends a POST body on
// 307/308, so an analyzer at a local address could forward masked prompt text to another host, while
// Diagnostics (which judges the configured address) still says it stays on this machine.
// Two real loopback servers: "analyzer" redirects, "elsewhere" records whether it was reached.
const servers: Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => new Promise((r) => s.close(() => r(undefined)))));
});

async function listen(handler: Parameters<typeof createServer>[1]): Promise<string> {
  const server = createServer(handler);
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

describe("HttpPresidioClient — redirects (#3136)", () => {
  it.each([301, 302, 307, 308])(
    "refuses a %i and never sends the text to the redirect target",
    async (status) => {
      const received: string[] = [];
      const elsewhere = await listen((req, res) => {
        let body = "";
        req.on("data", (c) => (body += c));
        req.on("end", () => {
          received.push(body);
          res.setHeader("content-type", "application/json");
          res.end("[]");
        });
      });
      const analyzer = await listen((_req, res) => {
        res.statusCode = status;
        res.setHeader("location", `${elsewhere}/analyze`);
        res.end();
      });
      await expect(new HttpPresidioClient(analyzer, 5_000).analyze("masked text")).rejects.toThrow(
        /redirect/i,
      );
      expect(received).toEqual([]);
    },
  );

  it("releases a redirect whose body never ends, well inside the scan budget", async () => {
    let closed = false;
    const analyzer = await listen((req, res) => {
      req.socket.on("close", () => (closed = true));
      res.writeHead(307, { location: "http://127.0.0.1:9/analyze" });
      res.write("x"); // a body that never finishes
    });
    await expect(new HttpPresidioClient(analyzer, 60_000).analyze("masked text")).rejects.toThrow(
      /redirect/i,
    );
    await expect.poll(() => closed, { timeout: 2_000 }).toBe(true);
  });
});
