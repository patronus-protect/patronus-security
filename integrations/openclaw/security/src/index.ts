// SPDX-License-Identifier: MIT
// Patronus Security for OpenClaw: blocks prompt attacks in messages and tool results, and dangerous shell
// commands before they run, or asks the user first where Cat asks.
import { CommandLog, NOTE, maskRequest, textOf } from "./shared/agent.ts";
import { LONG, checkMessage, plugin } from "./shared/openclaw.ts";

const SHELL = "exec";
type ToolResult = { role: string; toolName?: string; content?: Parameters<typeof textOf>[0] };

export default plugin("security", (patronus, api) => {
  const { run } = patronus;
  checkMessage(patronus, api);

  /** The tool results checked so far: a note if one is withheld. Also for the summaries OpenClaw writes from them. */
  const results = new Map<string, string | undefined>();
  api.on("before_model_request", async ({ payload, messages }) => {
    if (results.size >= 10_000) results.clear();
    const texts = (messages as ToolResult[]).filter((m) => m.role === "toolResult").map((m) => ({ text: textOf(m.content ?? ""), shell: m.toolName === SHELL }));
    await Promise.all(texts.filter(({ text }) => !results.has(text)).map(async ({ text, shell }) => {
      results.set(text, await run(async (guard) => {
        const { blocked, found } = await guard.toolResult(text, shell);
        return blocked ? NOTE.tool(found) : undefined;
      }, (note) => { throw new Error(note); }));
    }));
    const attacks = [...results].filter((result): result is [string, string] => result[1] !== undefined);
    if (!attacks.length) return;
    const replaced = new Set<string>();
    const clean = maskRequest(payload, (value) => attacks.reduce((rest, [text, note]) => {
      if (!rest.includes(text)) return rest;
      replaced.add(text);
      return rest.replaceAll(text, () => note);
    }, value));
    // The request holds it in another form than OpenClaw's own messages: better no request than an attack.
    if (texts.some(({ text }) => results.get(text) && !replaced.has(text))) throw new Error("Patronus Security could not remove a prompt attack from this request.");
    return { payload: clean };
    // Before Privacy: a masked text is not what the tool returned.
  }, { ...LONG, priority: 10 });

  const log = new CommandLog();
  api.on("before_tool_call", async ({ toolName, params }, { sessionKey = "" }) => {
    if (toolName !== SHELL) return;
    const command = String(params.command);
    return run(async (guard) => {
      const { decision, policies, facts } = await guard.command(command, log.ran(sessionKey));
      if (decision === "block") return { block: true, blockReason: NOTE.command(policies) };
      if (decision === "allow") return void log.add(sessionKey, facts);
      return { requireApproval: { title: "Patronus Security", description: `Run this command (${policies.join(", ")})? ${command}`,
        severity: "warning" as const, allowedDecisions: ["allow-once" as const, "deny" as const],
        onResolution: (answer: string) => { if (answer.startsWith("allow")) log.add(sessionKey, facts); } } };
    }, (note) => ({ block: true, blockReason: note }));
  }, LONG);
});
