import { Client } from "../../vendor/ts-sdk-2/node_modules/@modelcontextprotocol/client/dist/index.mjs";
import { StdioClientTransport } from "../../vendor/ts-sdk-2/node_modules/@modelcontextprotocol/client/dist/stdio.mjs";

const argv = process.argv.slice(2);
let mode = "legacy";
if (argv[0]?.startsWith("--negotiation=")) {
  mode = argv.shift().slice("--negotiation=".length);
}
const [command, ...args] = argv;
if (!command) {
  console.error("Usage: client_v2.mjs [--negotiation=legacy|auto] <command> [args...]");
  process.exit(2);
}

const transport = new StdioClientTransport({ command, args, stderr: "pipe" });
const client = new Client(
  { name: "ts-client-v2", version: "1.0.0" },
  {
    versionNegotiation: { mode },
    logger: { error() {}, warn() {}, info() {}, debug() {} },
  },
);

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
    mode,
    negotiatedVersion: client.getNegotiatedProtocolVersion?.() ?? null,
    serverInfo: client.getServerVersion?.() ?? null,
    toolNames: (tools.tools || []).map((t) => t.name).sort(),
    callIsError: Boolean(call.isError),
    callPayload: firstText ? JSON.parse(firstText) : null,
  }));
} catch (err) {
  console.log(JSON.stringify({ ok: false, mode, error: String(err?.message || err) }));
  process.exitCode = 1;
} finally {
  await client.close().catch(() => {});
  await transport.close().catch(() => {});
}
