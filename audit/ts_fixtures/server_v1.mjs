import { McpServer, ResourceTemplate } from "../../vendor/ts-sdk-1/node_modules/@modelcontextprotocol/sdk/dist/esm/server/mcp.js";
import { Server } from "../../vendor/ts-sdk-1/node_modules/@modelcontextprotocol/sdk/dist/esm/server/index.js";
import { StdioServerTransport } from "../../vendor/ts-sdk-1/node_modules/@modelcontextprotocol/sdk/dist/esm/server/stdio.js";
import { ReadResourceRequestSchema } from "../../vendor/ts-sdk-1/node_modules/@modelcontextprotocol/sdk/dist/esm/types.js";
import { z } from "../../vendor/ts-sdk-1/node_modules/zod/index.js";

if (process.argv.includes("--uri-echo")) {
  const srv = new Server({ name: "ts-uri-echo-v1", version: "1.0.0" }, { capabilities: { resources: {} } });
  srv.setRequestHandler(ReadResourceRequestSchema, async (req) => ({
    contents: [{ uri: req.params.uri, text: JSON.stringify({ raw_uri: req.params.uri }) }],
  }));
  await srv.connect(new StdioServerTransport());
} else {
  const server = new McpServer({ name: "ts-audit-v1", version: "1.0.0" });
  server.registerTool(
    "schema_probe",
    {
      description: "Cross-language schema parity tool",
      inputSchema: { required: z.string(), optional_non_null: z.string().optional(), nullable_opt: z.string().nullable().optional(), enum_arg: z.enum(["a", "b"]) },
    },
    async (args, extra) => {
      const meta = extra?._meta && typeof extra._meta === "object" ? extra._meta : {};
      return { content: [{ type: "text", text: JSON.stringify({ received_keys: Object.keys(args).sort(), received_args: args, handler_saw_meta: "auditProbe" in meta, meta_keys: Object.keys(meta).sort() }) }] };
    },
  );
  server.registerTool("fail_tool", { description: "Throws synthetic path error", inputSchema: { tag: z.string().optional() } }, async () => {
    throw new Error("db open failed: /tmp/audit-secret-root/db.sqlite");
  });
  server.registerTool("elicit_probe", { description: "Legacy 2025 form elicitation probe", inputSchema: { target: z.string() } }, async ({ target }) => {
    const res = await server.server.elicitInput({ mode: "form", message: `Approve ${target}?`, requestedSchema: { type: "object", properties: { confirm: { type: "boolean" } }, required: ["confirm"] } });
    return { content: [{ type: "text", text: JSON.stringify({ target, res }) }] };
  });
  server.registerResource("static_doc", "audit://host/base/doc", { mimeType: "application/json" }, async (uri) => ({
    contents: [{ uri: uri.href, text: JSON.stringify({ kind: "static", href: uri.href }) }],
  }));
  server.registerResource("static_space", "audit://host/base/hello world", { mimeType: "application/json" }, async (uri) => ({
    contents: [{ uri: uri.href, text: JSON.stringify({ kind: "static_space", href: uri.href }) }],
  }));
  server.registerResource("tpl_item", new ResourceTemplate("audit://host/tpl/{item}", { list: undefined }), { mimeType: "application/json" }, async (uri, vars) => ({
    contents: [{ uri: uri.href, text: JSON.stringify({ kind: "template", href: uri.href, item: vars.item }) }],
  }));
  await server.connect(new StdioServerTransport());
}
