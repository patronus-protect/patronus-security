// SPDX-License-Identifier: MIT
// Patronus Security for Pi: blocks prompt attacks in user messages and tool results, and dangerous
// bash commands before they run.
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

import { NOTE, Patronus, textOf } from "./shared/patronus.ts";

// Cat sees the facts of the last commands that ran, so a download and its execution in two calls are seen together.
const PRIOR = 64;

export default function (pi: ExtensionAPI) {
  const patronus = new Patronus(pi, "security", ["wolf"]);
  let ran: object[] = [];
  pi.on("session_start", () => void (ran = []));
  patronus.guardInput();

  const withheld = (text: string) => ({ content: [{ type: "text" as const, text }], isError: true });
  pi.on("tool_result", (event, ctx) => patronus.run(ctx, (guard) => {
    const checked = guard.toolResult(textOf(event.content));
    return checked.blocked ? withheld(NOTE.tool(checked.found)) : undefined;
  }, withheld));

  pi.on("tool_call", (event, ctx) => {
    if (event.toolName !== "bash") return;
    return patronus.run(ctx, (guard) => {
      const { policies, facts } = guard.command(String(event.input.command), ran);
      if (policies.length) return { block: true, reason: NOTE.command(policies) };
      if (facts) ran = [...ran, facts].slice(-PRIOR);
      return undefined;
    }, (reason) => ({ block: true, reason }));
  });
}
