// SPDX-License-Identifier: MIT
// The small Node program that Claude Code starts with the plugin. It speaks the Model Context Protocol (MCP)
// over stdin and stdout, and offers one tool, which only the plugin sees and not the model.
import { createInterface } from "node:readline";

const TOOL = { name: "check", description: "Used by the Patronus plugin only.", inputSchema: { type: "object" },
  // Without the size, Claude Code puts an error in place of a long answer, such as a masked file.
  _meta: { ui: { visibility: ["app"] }, "anthropic/maxResultSizeChars": 500_000 } };

// Loaded like this, a missing dependency is the answer to each check. Claude Code starts a program that ends
// early only again after 15 minutes, and does not say why.
const ask = import("./patronus.ts").then(({ patronus }) => patronus(process.env, process.env.CLAUDE_PROJECT_DIR ?? process.cwd()));
ask.catch(() => {});

async function answer(method: string, params: any): Promise<object> {
  if (method === "initialize") {
    return { protocolVersion: params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: "patronus", version: "1" } };
  }
  if (method === "tools/list") return { tools: [TOOL] };
  if (method !== "tools/call") return {};
  const { check, ...args } = params.arguments;
  try {
    return { content: [{ type: "text", text: JSON.stringify(await (await ask)(check, args)) }] };
  } catch (error) {
    return { isError: true, content: [{ type: "text", text: (error as Error).message }] };
  }
}

const input = createInterface({ input: process.stdin });
input.on("line", async (line) => {
  const { id, method, params } = JSON.parse(line);
  if (id !== undefined) process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id, result: await answer(method, params) })}\n`);
});
input.on("close", () => process.exit());
