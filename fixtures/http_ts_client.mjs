import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const [sdk, url] = process.argv.slice(2);
try {
  let Client, StreamableHTTPClientTransport;
  if (sdk === "v1") {
    const base = path.join(ROOT, "vendor/ts-sdk-1/node_modules/@modelcontextprotocol/sdk/dist/esm");
    ({ Client } = await import(pathToFileURL(path.join(base, "client/index.js")).href));
    ({ StreamableHTTPClientTransport } = await import(pathToFileURL(path.join(base, "client/streamableHttp.js")).href));
  } else {
    const req = createRequire(path.join(ROOT, "vendor/http-ts-sdk-2/package.json"));
    ({ Client, StreamableHTTPClientTransport } = await import(pathToFileURL(req.resolve("@modelcontextprotocol/client")).href));
  }
  const client = new Client({ name: `ts-http-client-${sdk}`, version: "1.0.0" });
  const transport = new StreamableHTTPClientTransport(new URL(url));
  await client.connect(transport);
  const tools = await client.listTools();
  const call = await client.callTool({ name: "echo", arguments: { message: "http-interop-ok" } });
  const txt = call.content?.[0]?.text ?? null;
  const out = {
    ok: true, negotiated_version: transport.protocolVersion ?? null,
    server_name: client.getServerVersion?.()?.name ?? null, has_session_id: Boolean(transport.sessionId),
    tool_names: tools.tools.map((t) => t.name).sort(), call_is_error: Boolean(call.isError),
    call_payload: txt ? JSON.parse(txt) : null,
  };
  await client.close();
  process.stdout.write(JSON.stringify(out) + "\n");
} catch (err) {
  process.stdout.write(JSON.stringify({ ok: false, error: `${err?.name || "Error"}: ${err?.message || String(err)}` }) + "\n");
  process.exit(1);
}
