// SPDX-License-Identifier: MIT
// Patronus Security for Pi: blocks prompt attacks in user messages and tool results, and dangerous
// bash commands before they run (or asks the user first, where Cat asks).
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";

import { NOTE, textOf } from "./shared/agent.ts";
import type { Guard } from "./shared/guard.ts";
import { Patronus } from "./shared/patronus.ts";

// Cat sees the facts of the last commands that ran, so a download and its execution in two calls are seen together.
const PRIOR = 64;
// The tools whose output is that of a shell command.
const SHELLS = ["bash", "powershell"];

export default function (pi: ExtensionAPI) {
  const patronus = new Patronus(pi, "security", ["wolf"]);
  let ran: object[] = [];
  pi.on("session_start", () => void (ran = []));
  patronus.guardInput();

  const withheld = (text: string) => ({ content: [{ type: "text" as const, text }], isError: true });
  pi.on("tool_result", (event, ctx) => patronus.run(ctx, (guard) => {
    const checked = guard.toolResult(textOf(event.content), SHELLS.includes(event.toolName));
    return checked.blocked ? withheld(NOTE.tool(checked.found)) : undefined;
  }, withheld));

  // Cat's `ask` asks the user when Pi has a UI; without one (print and JSON mode) it blocks.
  const allowed = async (ctx: ExtensionContext, command: string, policies: string[]) => {
    if (!ctx.hasUI) return false;
    try {
      return await ctx.ui.confirm("Patronus Security: run this command?", `${command}\n\nCat asks first (${policies.join(", ")}).`);
    } catch {
      return false;
    }
  };
  pi.on("tool_call", async (event, ctx) => {
    if (event.toolName !== "bash") return;
    const command = String(event.input.command);
    const verdict = patronus.run<ReturnType<Guard["command"]> | string>(ctx, (guard) => guard.command(command, ran), (reason) => reason);
    if (typeof verdict === "string") return { block: true, reason: verdict };
    const { decision, policies, facts } = verdict;
    if (decision === "block") return { block: true, reason: NOTE.command(policies) };
    if (decision === "ask" && !(await allowed(ctx, command, policies))) {
      return { block: true, reason: ctx.hasUI ? NOTE.declined(policies) : NOTE.command(policies) };
    }
    if (facts) ran = [...ran, facts].slice(-PRIOR);
    return undefined;
  });
}
