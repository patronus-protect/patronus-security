// SPDX-License-Identifier: MIT
// Patronus Security for Pi: blocks prompt attacks in user messages and tool results, and dangerous
// bash commands before they run (or asks the user first, where Cat asks).
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";

import { CommandLog, NOTE, filesOf, textOf } from "./shared/agent.ts";
import type { Verdict } from "./shared/guard.ts";
import { Patronus } from "./shared/patronus.ts";

export default function (pi: ExtensionAPI) {
  const patronus = new Patronus(pi, "security");
  let log = new CommandLog();
  pi.on("session_start", () => void (log = new CommandLog()));
  patronus.guardInput();

  const withheld = (text: string) => ({ content: [{ type: "text" as const, text }], isError: true });
  pi.on("tool_result", (event, ctx) => patronus.run<ReturnType<typeof withheld> | undefined>(ctx, async (guard) => {
    const checked = await guard.toolResult(textOf(event.content), filesOf(event.content));
    if (!checked.blocked) return undefined;
    return { ...withheld(NOTE.tool(checked)), isError: checked.rest === undefined || event.isError };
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
    const verdict = await patronus.run<Verdict | string>(ctx, (guard) => guard.command(command, log.ran("")), (reason) => reason);
    if (typeof verdict === "string") return { block: true, reason: verdict };
    const { decision, policies, facts } = verdict;
    if (decision === "block") return { block: true, reason: NOTE.command(policies) };
    if (decision === "ask" && !(await allowed(ctx, command, policies))) {
      return { block: true, reason: ctx.hasUI ? NOTE.declined(policies) : NOTE.command(policies) };
    }
    log.add("", facts);
    return undefined;
  });
}
