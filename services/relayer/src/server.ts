import http from "node:http";
import type { AddressInfo } from "node:net";
import { toPublicConfig } from "./config.ts";
import type { RelayerEngine } from "./sync.ts";

function sendJson(
  res: http.ServerResponse,
  statusCode: number,
  body: unknown,
  corsOrigin: string,
): void {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "access-control-allow-origin": corsOrigin,
    "access-control-allow-methods": "GET, OPTIONS",
    "access-control-allow-headers": "content-type",
  });
  res.end(payload);
}

export interface RelayerHttpServer {
  readonly server: http.Server;
  listen(port?: number, host?: string): Promise<{ host: string; port: number; url: string }>;
  close(): Promise<void>;
}

/**
 * Read-only REST API for the Quietmark Explorer:
 *   GET /health
 *   GET /heads
 *   GET /attestation
 *   GET /ratings[?payee=<agentId>&nullifier=<0x...>]
 * Never exposes API keys, signer keys, or write endpoints.
 */
export function createRelayerServer(engine: RelayerEngine): RelayerHttpServer {
  const corsOrigin = engine.config.corsOrigin;

  const server = http.createServer(async (req, res) => {
    const method = req.method ?? "GET";
    if (method === "OPTIONS") {
      res.writeHead(204, {
        "access-control-allow-origin": corsOrigin,
        "access-control-allow-methods": "GET, OPTIONS",
        "access-control-allow-headers": "content-type",
      });
      res.end();
      return;
    }

    if (method !== "GET") {
      sendJson(res, 405, { error: "method_not_allowed", allowed: ["GET"] }, corsOrigin);
      return;
    }

    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const pathname = url.pathname.replace(/\/+$/, "") || "/";

    try {
      if (pathname === "/health") {
        const health = await engine.getHealthSnapshot();
        sendJson(
          res,
          health.ok ? 200 : 503,
          { ...health, config: toPublicConfig(engine.config) },
          corsOrigin,
        );
        return;
      }

      if (pathname === "/heads") {
        const heads = await engine.getHeadsSnapshot();
        sendJson(res, 200, heads, corsOrigin);
        return;
      }

      if (pathname === "/attestation") {
        const report = engine.getAttestationSnapshot();
        if (!report) {
          sendJson(
            res,
            503,
            { error: "attestation_not_yet_verified", detail: "Run syncOnce() first" },
            corsOrigin,
          );
          return;
        }
        sendJson(res, 200, report, corsOrigin);
        return;
      }

      if (pathname === "/ratings") {
        const payeeId = url.searchParams.get("payee")?.trim() || undefined;
        const nullifier = url.searchParams.get("nullifier")?.trim() || undefined;
        const ratings = await engine.getRatingsSnapshot({ payeeId, nullifier });
        sendJson(res, 200, ratings, corsOrigin);
        return;
      }

      sendJson(
        res,
        404,
        {
          error: "not_found",
          endpoints: ["/health", "/heads", "/attestation", "/ratings"],
        },
        corsOrigin,
      );
    } catch (err) {
      sendJson(
        res,
        500,
        { error: "internal_error", message: err instanceof Error ? err.message : String(err) },
        corsOrigin,
      );
    }
  });

  return {
    server,
    listen(port = engine.config.port, host = engine.config.host) {
      return new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(port, host, () => {
          server.off("error", reject);
          const addr = server.address() as AddressInfo;
          resolve({
            host: addr.address,
            port: addr.port,
            url: `http://${addr.address}:${addr.port}`,
          });
        });
      });
    },
    close() {
      return new Promise((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
    },
  };
}
