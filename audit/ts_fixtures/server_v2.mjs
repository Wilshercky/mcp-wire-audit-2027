import { McpServer, ResourceTemplate, Server, acceptedContent, inputRequired, inputResponse } from "../../vendor/ts-sdk-2/node_modules/@modelcontextprotocol/server/dist/index.mjs";
import { StdioServerTransport, serveStdio } from "../../vendor/ts-sdk-2/node_modules/@modelcontextprotocol/server/dist/stdio.mjs";
import { z } from "../../vendor/ts-sdk-2/node_modules/zod/index.js";

if (process.argv.includes("--uri-echo")) {
  const srv = new Server({ name: "ts-uri-echo-v2", version: "1.0.0" }, { capabilities: { resources: {} } });
  srv.setRequestHandler("resources/read", async (req) => ({
    contents: [{ uri: req.params.uri, text: JSON.stringify({ raw_uri: req.params.uri }) }],
  }));
  await srv.connect(new StdioServerTransport());
} else {
  const confirmSchema = z.object({ confirm: z.boolean() });
  serveStdio(() => {
    const server = new McpServer({ name: "ts-audit-v2", version: "1.0.0" }, { logger: { error() {}, warn() {}, info() {}, debug() {} } });
    server.registerTool(
      "schema_probe",
      {
        description: "Cross-language schema parity tool",
        inputSchema: z.object({ required: z.string(), optional_non_null: z.string().optional(), nullable_opt: z.string().nullable().optional(), enum_arg: z.enum(["a", "b"]) }),
      },
      async (args, ctx) => {
        const meta = ctx?.mcpReq?._meta && typeof ctx.mcpReq._meta === "object" ? ctx.mcpReq._meta : {};
        return { content: [{ type: "text", text: JSON.stringify({ received_keys: Object.keys(args).sort(), received_args: args, handler_saw_meta: "auditProbe" in meta, meta_keys: Object.keys(meta).sort() }) }] };
      },
    );
    server.registerTool("fail_tool", { description: "Throws synthetic path error", inputSchema: z.object({ tag: z.string().optional() }) }, async () => {
      throw new Error("db open failed: /tmp/audit-secret-root/db.sqlite");
    });
    server.registerTool("elicit_probe", { description: "2026-07-28 inputRequired elicitation probe", inputSchema: z.object({ target: z.string() }) }, async ({ target }, ctx) => {
      const resp = inputResponse(ctx.mcpReq.inputResponses, "confirm");
      if (resp.kind === "missing") {
        return inputRequired({ inputRequests: { confirm: inputRequired.elicit({ message: `Approve ${target}?`, requestedSchema: confirmSchema }) }, requestState: `ts-state:${target}` });
      }
      const accepted = acceptedContent(ctx.mcpReq.inputResponses, "confirm", confirmSchema);
      return { content: [{ type: "text", text: JSON.stringify({ target, action: resp.kind === "elicit" ? resp.action : resp.kind, confirmed: accepted?.confirm ?? null, requestState: ctx.mcpReq.requestState() ?? null }) }] };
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
    return server;
  });
}
