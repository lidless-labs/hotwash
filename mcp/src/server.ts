import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { HotwashClient } from "./client.js";
import { getConfig, type HotwashConfig } from "./config.js";
import { registerArtifactTools, registerExportTools } from "./tools/artifacts.js";
import { registerPlaybookTools, registerPlaybookWriteTools } from "./tools/playbooks.js";
import { registerRunTools } from "./tools/runs.js";
import { registerSuggestionTools } from "./tools/suggestions.js";
import { registerSocTools } from "./tools/soc.js";
import { registerSocWriteTools } from "./tools/soc-writes.js";

// Protocol registrations and client configuration belong to one MCP session.
export function createMcpServer(config: HotwashConfig = getConfig()): McpServer {
  const server = new McpServer({
    name: "hotwash-mcp",
    version: "0.4.0",
    description:
      "Drive Hotwash incident response playbooks: list playbooks, start runs against incidents, advance steps, attach evidence, query timelines, review the Wazuh ingest suggestion queue, and create bounded TheHive triage cases. Wraps the Hotwash REST API.",
  }, {
    // Bound collection validation work before Zod parses free-form run context.
    maxToolInputElements: 10_000,
  });

  const client = new HotwashClient(config);
  // Two independent conditions: the operator opt-in, and the loopback-HTTP
  // write capability that only http.ts grants. stdio never has the latter.
  // Every register* call omits its state-changing tools when this is false, so
  // a read-only server does not list them at all.
  const policy = { allowMutations: config.allowMutations === true && config.writesEnabled === true };

  registerPlaybookTools(server, client);
  registerPlaybookWriteTools(server, client, policy);
  registerRunTools(server, client, policy);
  registerArtifactTools(server, client, policy);
  registerExportTools(server, client);
  registerSuggestionTools(server, client, policy);
  registerSocTools(server, client);
  registerSocWriteTools(server, client, policy, config.analyzerAllowlist ?? {});

  return server;
}

// Anthropic rejects draft-07 schema markers when the full tool set is sent.
// Apply the existing stdio compatibility behavior to both transports.
export function stripToolSchemaDialect(transport: Transport): void {
  const send = transport.send.bind(transport);
  transport.send = (message, options) => {
    const tools = "result" in message ? message.result.tools : undefined;
    if (Array.isArray(tools)) {
      for (const tool of tools) {
        if (tool?.inputSchema) delete tool.inputSchema.$schema;
        if (tool?.outputSchema) delete tool.outputSchema.$schema;
      }
    }
    return send(message, options);
  };
}
