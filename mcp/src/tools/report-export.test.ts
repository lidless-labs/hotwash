import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { HotwashClient, ResponseTooLargeError } from "../client.js";
import { getConfig, DEFAULT_MAX_EXPORT_BYTES } from "../config.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const entry = fileURLToPath(new URL("../index.ts", import.meta.url));
for (const mode of ["stdio", "http"] as const) {
  test(`report and export through public ${mode} entry point`, { timeout: 30000 }, async (t) => {
    const seen: string[] = [];
    let response: unknown = "# Synthetic report\n\nComplete run.";
    let statusCode = 200;
    const backend = createServer((request, reply) => {
      seen.push(`${request.method} ${request.url}`);
      reply.writeHead(statusCode, { "Content-Type": "application/json" });
      reply.end(typeof response === "string" ? response : JSON.stringify(response));
    });
    t.after(() => new Promise<void>((resolve, reject) => {
      backend.close(error => error ? reject(error) : resolve());
      backend.closeAllConnections();
    }));
    // Local test listener only. content-guard: allow infrastructure/localhost-bare
    backend.listen(0, "localhost");
    await once(backend, "listening");
    const address = backend.address();
    assert.ok(address && typeof address === "object");
    // Local stub backend only. content-guard: allow infrastructure/localhost-bare
    const env = { ...process.env, HOTWASH_URL: `http://localhost:${address.port}`,
      HOTWASH_API_KEY: "synthetic-upstream-key", HOTWASH_MCP_ALLOW_MUTATIONS: "false",
      // Local test MCP listener only. content-guard: allow infrastructure/localhost-bare
      HOTWASH_MCP_HTTP_TOKEN: randomUUID(), HOTWASH_MCP_HTTP_HOST: "localhost",
      HOTWASH_MCP_HTTP_PORT: "0", HOTWASH_MCP_MAX_EXPORT_BYTES: "1024" };
    const client = new Client({ name: "run-inventory-test", version: "1" });
    if (mode === "stdio") {
      const transport = new StdioClientTransport({ command: process.execPath,
        args: ["--import", "tsx", entry], env, stderr: "pipe" });
      t.after(() => client.close());
      await client.connect(transport);
    } else {
      const child = spawn(process.execPath, ["--import", "tsx", entry, "--http"], { env, stdio: ["ignore", "ignore", "pipe"] });
      t.after(async () => {
        await client.close();
        if (child.exitCode === null && child.signalCode === null) {
          const stopped = once(child, "exit");
          child.kill("SIGTERM");
          await stopped;
        }
      });
      const url = await new Promise<string>((resolve, reject) => {
        let diagnostics = "";
        child.once("error", reject);
        child.once("exit", () => reject(new Error("HTTP entry exited before listening")));
        child.stderr.on("data", chunk => {
          diagnostics += String(chunk);
          const match = diagnostics.match(/HTTP listening on (http:\/\/\S+\/mcp)/);
          if (match) resolve(match[1]);
        });
      });
      const transport = new StreamableHTTPClientTransport(new URL(url), {
        requestInit: { headers: { Authorization: `Bearer ${env.HOTWASH_MCP_HTTP_TOKEN}` } },
      });
      await client.connect(transport);
    }

    const tools = (await client.listTools()).tools;
    for (const name of ["hotwash_get_run_report", "hotwash_export_run"]) {
      const registered = tools.filter(tool => tool.name === name);
      assert.equal(registered.length, 1);
      assert.deepEqual(registered[0].annotations, {
        readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false,
      });
    }
    assert.equal(tools.some(tool => tool.name === "hotwash_start_run"), false);
    const call = (name: string, args = {}) => client.callTool({ name, arguments: { execution_id: 42, ...args } });
    for (const args of [{}, { format: "markdown" }]) {
      const result = await call("hotwash_get_run_report", args);
      assert.notEqual(result.isError, true);
      assert.equal((result.content as { text: string }[])[1].text, response);
      assert.deepEqual(seen.splice(0), ["GET /api/executions/42/report/markdown"]);
    }
    response = { execution: { id: 42, status: "completed" }, playbook_title: "Synthetic", metrics: {}, steps: [], timeline: [] };
    const report = await call("hotwash_get_run_report", { format: "json" });
    assert.notEqual(report.isError, true);
    const envelope = report.structuredContent as { untrusted_data: string };
    const decoded = JSON.parse(envelope.untrusted_data.split("\n").slice(1, -1).join("\n"));
    assert.equal(decoded.report.execution.id, 42);
    assert.deepEqual(seen.splice(0), ["GET /api/executions/42/report"]);

    response = { schema: "evidence-record", records: [{ label: "synthetic", notes: ["é"] }] };
    const exported = await call("hotwash_export_run");
    assert.notEqual(exported.isError, true);
    assert.deepEqual((exported.structuredContent as { evidence_record: unknown }).evidence_record, response);
    assert.deepEqual(JSON.parse((exported.content as { text: string }[])[1].text), response);
    assert.deepEqual(seen.splice(0), ["GET /api/executions/42/export?format=evidence-record"]);
    response = { records: ["é".repeat(600)] };
    const oversized = await call("hotwash_export_run");
    assert.equal(oversized.isError, true);
    assert.match(JSON.stringify(oversized), /Export refused.*byte limit.*GET.*export\?format=evidence-record/);
    assert.doesNotMatch(JSON.stringify(oversized), /é/);
    seen.splice(0);

    for (const name of ["hotwash_get_run_report", "hotwash_export_run"]) {
      for (const args of [{ execution_id: 0 }, { execution_id: 1.5 }, { extra: true }, ...(name.endsWith("report") ? [{ format: "xml" }] : [])]) {
        assert.equal((await call(name, args)).isError, true);
      }
    }
    assert.deepEqual(seen, []);
    for (const status of [404, 422]) {
      statusCode = status;
      response = { detail: "synthetic-private-backend-detail" };
      for (const [name, args] of [["hotwash_get_run_report", {}], ["hotwash_get_run_report", { format: "json" }], ["hotwash_export_run", {}]] as const) {
        const result = await call(name, args);
        assert.equal(result.isError, true);
        assert.match(JSON.stringify(result), new RegExp(`HTTP ${status}`));
        assert.doesNotMatch(JSON.stringify(result), /synthetic-private-backend-detail/);
      }
    }
  });
}

test("export limit configuration rejects invalid values and defaults to 256 KiB", () => {
  const previous = process.env.HOTWASH_MCP_MAX_EXPORT_BYTES;
  try {
    for (const raw of [undefined, "", "0", "-1", "1.5", "junk", "1024junk", "Infinity"]) {
      if (raw === undefined) delete process.env.HOTWASH_MCP_MAX_EXPORT_BYTES;
      else process.env.HOTWASH_MCP_MAX_EXPORT_BYTES = raw;
      assert.equal(getConfig().maxExportBytes, DEFAULT_MAX_EXPORT_BYTES);
    }
    process.env.HOTWASH_MCP_MAX_EXPORT_BYTES = "512";
    assert.equal(getConfig().maxExportBytes, 512);
  } finally {
    if (previous === undefined) delete process.env.HOTWASH_MCP_MAX_EXPORT_BYTES;
    else process.env.HOTWASH_MCP_MAX_EXPORT_BYTES = previous;
  }
});

test("export client enforces byte boundaries on declared and streamed responses", async () => {
  const previous = globalThis.fetch;
  const body = JSON.stringify({ records: ["éé"] });
  const bytes = new TextEncoder().encode(body);
  try {
    for (const declared of [false, true]) {
      for (const limit of [bytes.length - 1, bytes.length]) {
        let cancelled = false;
        let sent = false;
        globalThis.fetch = async () => new Response(new ReadableStream({
          pull(controller) {
            if (sent) controller.close();
            else { sent = true; controller.enqueue(bytes); }
          },
          cancel() { cancelled = true; },
        }), { headers: declared ? { "Content-Length": String(bytes.length) } : {} });
        const client = new HotwashClient({ url: "http://example.invalid", timeout: 1000, maxExportBytes: limit });
        if (limit < bytes.length) {
          await assert.rejects(client.exportRun(42), ResponseTooLargeError);
          if (declared) assert.equal(cancelled, true);
        } else assert.deepEqual(await client.exportRun(42), JSON.parse(body));
      }
    }
    globalThis.fetch = async () => new Response(body);
    const client = new HotwashClient({ url: "http://example.invalid", timeout: 1000,
      maxExportBytes: bytes.length + 100, maxResponseBytes: bytes.length - 1 });
    await assert.rejects(client.exportRun(42), ResponseTooLargeError);
  } finally { globalThis.fetch = previous; }
});
