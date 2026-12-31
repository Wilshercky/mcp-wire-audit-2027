import { Client } from "../../vendor/ts-sdk-1/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js";
import { StdioClientTransport } from "../../vendor/ts-sdk-1/node_modules/@modelcontextprotocol/sdk/dist/esm/client/stdio.js";

const [command, ...args] = process.argv.slice(2);
if (!command) {
  console.error("Usage: client_v1.mjs <command> [args...]");
  process.exit(2);
}

const transport = new StdioClientTransport({ command, args, stderr: "pipe" });
const client = new Client({ name: "ts-client-v1", version: "1.0.0" });

try {
  await client.connect(transport);
  const tools = await client.listTools();
  const call = await client.callTool({
    name: "schema_probe",
    arguments: { required: "interop-ok", enum_arg: "a" },
  });
  const firstText = call.content?.[0]?.type === "text" ? call.content[0].text : null;
  console.log(JSON.stringify({
    ok: true,
    serverInfo: client.getServerVersion() ?? null,
    toolNames: (tools.tools || []).map((t) => t.name).sort(),
    callIsError: Boolean(call.isError),
    callPayload: firstText ? JSON.parse(firstText) : null,
  }));
} catch (err) {
  console.log(JSON.stringify({ ok: false, error: String(err?.message || err) }));
  process.exitCode = 1;
} finally {
  await client.close().catch(() => {});
  await transport.close().catch(() => {});
}
