// Tiny local HTTP server for a MockLog: tiles, checkpoint and /tee/witness. Plain HTTP, local use only.
// (The official `logTileReader` insists on HTTPS; use `httpTileReader` below with this server.)
import { createServer, type Server } from "node:http";
import type { MockLog } from "./log.ts";
import { tileBytes } from "./tiles.ts";
import { checkpointNote } from "./tiles.ts";

export function startMockLogServer(log: MockLog, port = 8621): Promise<{ server: Server; url: string }> {
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://localhost");
    if (url.pathname === "/tee/witness") {
      const nonce = url.searchParams.get("nonce") ?? "";
      if (!/^[0-9a-f]{64}$/.test(nonce)) {
        res.writeHead(400).end("bad nonce");
        return;
      }
      res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
      res.end(JSON.stringify(log.witness(nonce).envelope));
      return;
    }
    if (url.pathname === "/checkpoint") {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end(checkpointNote(log.origin, log.size, log.root(), log.logKey));
      return;
    }
    const bytes = tileBytes(log.tree, log.entries, url.pathname.slice(1));
    if (!bytes) {
      res.writeHead(404).end("not found");
      return;
    }
    res.writeHead(200, { "content-type": "application/octet-stream" });
    res.end(bytes);
  });
  return new Promise((resolve) => {
    server.listen(port, "127.0.0.1", () => resolve({ server, url: `http://127.0.0.1:${port}` }));
  });
}

/** Tile reader over plain HTTP for a local mock log (same contract as the SDK's `logTileReader`). */
export function httpTileReader(baseUrl: string) {
  return async (path: string): Promise<Uint8Array | null> => {
    const r = await fetch(new URL(path, baseUrl.endsWith("/") ? baseUrl : `${baseUrl}/`));
    if (r.status === 404) return null;
    if (!r.ok) throw new Error(`tile ${path}: HTTP ${r.status}`);
    return new Uint8Array(await r.arrayBuffer());
  };
}

/** Tile reader over a folder of published tiles (for example `fixtures/logs/main`). */
export function folderTileReader(dir: string) {
  return async (path: string): Promise<Uint8Array | null> => {
    const { readFileSync, existsSync } = await import("node:fs");
    const { join } = await import("node:path");
    const file = join(dir, path);
    return existsSync(file) ? new Uint8Array(readFileSync(file)) : null;
  };
}
