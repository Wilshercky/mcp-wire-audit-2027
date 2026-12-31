import { randomUUID } from "node:crypto";
import http from "node:http";
import { createRequire } from "node:module";
import path from "node:path";
import { Readable } from "node:stream";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const sdk = process.argv.includes("v2") ? "v2" : "v1";
const useExpress = process.argv.includes("--express");
const mode = useExpress ? "express" : sdk === "v2" ? "node" : "raw";
const SYNTHETIC_PATH = "/synthetic/http_audit_secret/config.yaml";

let z, McpServer, TransportClass, createMcpExpressApp;
if (sdk === "v1") {
  const base = path.join(ROOT, "vendor/ts-sdk-1/node_modules/@modelcontextprotocol/sdk/dist/esm");
  const req1 = createRequire(path.join(ROOT, "vendor/ts-sdk-1/package.json"));
  ({ z } = await import(pathToFileURL(req1.resolve("zod")).href));
  ({ McpServer } = await import(pathToFileURL(path.join(base, "server/mcp.js")).href));
  ({ StreamableHTTPServerTransport: TransportClass } = await import(pathToFileURL(path.join(base, "server/streamableHttp.js")).href));
  ({ createMcpExpressApp } = await import(pathToFileURL(path.join(base, "server/express.js")).href));
} else {
  const req2 = createRequire(path.join(ROOT, "vendor/http-ts-sdk-2/package.json"));
  ({ z } = await import(pathToFileURL(req2.resolve("zod")).href));
  ({ McpServer } = await import(pathToFileURL(req2.resolve("@modelcontextprotocol/server")).href));
  ({ NodeStreamableHTTPServerTransport: TransportClass } = await import(pathToFileURL(req2.resolve("@modelcontextprotocol/node")).href));
  ({ createMcpExpressApp } = await import(pathToFileURL(req2.resolve("@modelcontextprotocol/express")).href));
}

const sessions = new Map();
const closedSessions = new Map();
let activeTransport = null;

async function createSessionTransport() {
  const server = new McpServer({ name: `ts-http-${sdk}-${mode}`, version: "1.0.0" });
  server.registerTool("echo", { inputSchema: { message: z.string() } }, async ({ message }) => ({
    content: [{ type: "text", text: JSON.stringify({ echo: message }) }],
  }));
  server.registerTool("fail_tool", { inputSchema: { tag: z.string().optional() } }, async ({ tag = "err" }) => {
    throw new Error(`config load failed: ${SYNTHETIC_PATH} (${tag})`);
  });
  const transport = new TransportClass({
    sessionIdGenerator: () => randomUUID(),
    onsessioninitialized: (sid) => { sessions.set(sid, transport); activeTransport = transport; },
  });
  transport.onclose = () => {
    if (transport.sessionId) { sessions.delete(transport.sessionId); closedSessions.set(transport.sessionId, transport); }
    if (activeTransport === transport) activeTransport = sessions.values().next().value ?? null;
  };
  await server.connect(transport);
  return transport;
}

const isInit = (b) => b && typeof b === "object" && !Array.isArray(b) && b.method === "initialize";
const pickFallback = async () => activeTransport ?? (await createSessionTransport());
const readBody = async (req) => { const c = []; for await (const x of req) c.push(x); return Buffer.concat(c); };

if (useExpress) {
  const app = createMcpExpressApp();
  app.all("/mcp", async (req, res) => {
    const sid = req.headers["mcp-session-id"];
    const t = typeof sid === "string"
      ? (sessions.get(sid) ?? closedSessions.get(sid) ?? (await pickFallback()))
      : (req.method === "POST" && isInit(req.body) ? await createSessionTransport() : await pickFallback());
    await t.handleRequest(req, res, req.body);
  });
  const srv = app.listen(0, "127.0.0.1", () => process.stdout.write(JSON.stringify({ port: srv.address().port }) + "\n"));
  process.on("SIGTERM", () => srv.close(() => process.exit(0)));
} else {
  const srv = http.createServer(async (req, res) => {
    if ((req.url || "").split("?")[0] !== "/mcp") { res.writeHead(404).end("Not Found"); return; }
    const sid = req.headers["mcp-session-id"];
    if (typeof sid === "string") {
      await (sessions.get(sid) ?? closedSessions.get(sid) ?? (await pickFallback())).handleRequest(req, res);
      return;
    }
    const ct = String(req.headers["content-type"] || "").toLowerCase();
    const acc = String(req.headers["accept"] || "");
    if (req.method === "POST" && ct.includes("application/json") && acc.includes("application/json") && acc.includes("text/event-stream")) {
      const buf = await readBody(req);
      try {
        const parsed = JSON.parse(buf.toString("utf8"));
        await (isInit(parsed) ? await createSessionTransport() : await pickFallback()).handleRequest(req, res, parsed);
      } catch {
        const replay = Object.assign(Readable.from([buf]), {
          method: req.method, url: req.url, headers: req.headers, httpVersion: req.httpVersion, socket: req.socket,
        });
        await (await pickFallback()).handleRequest(replay, res);
      }
      return;
    }
    await (await pickFallback()).handleRequest(req, res);
  });
  srv.listen(0, "127.0.0.1", () => process.stdout.write(JSON.stringify({ port: srv.address().port }) + "\n"));
  process.on("SIGTERM", () => srv.close(() => process.exit(0)));
}
