// SPDX-License-Identifier: MIT
// Patronus Privacy for Pi: masks personal data and secrets in every message before the model reads it.
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

import { FILE_TOOLS, Masker, maskStrings } from "./shared/agent.ts";
import { Patronus } from "./shared/patronus.ts";

type Part = { type: string; text?: string; thinking?: string; arguments?: unknown };
type Message = { role: string; content?: string | Part[]; summary?: string; command?: string; output?: string };

/** `message` with `mask` applied to each of its texts; the same object if nothing changed. */
function maskMessage(message: Message, maskText: (text: string) => string): Message {
  let changed = false;
  const mask = (text: string) => {
    const masked = maskText(text);
    changed ||= masked !== text;
    return masked;
  };
  const out: Message = { ...message };
  if (typeof message.content === "string") out.content = mask(message.content);
  else if (message.content) {
    out.content = message.content.map((p) => p.type === "text" && p.text ? { ...p, text: mask(p.text) }
      : p.type === "thinking" && p.thinking ? { ...p, thinking: mask(p.thinking) }
      : p.type === "toolCall" ? { ...p, arguments: maskStrings(p.arguments, mask) } : p);
  }
  for (const key of ["summary", "command", "output"] as const) if (message[key]) out[key] = mask(message[key]);
  return changed ? out : message;
}

export default function (pi: ExtensionAPI) {
  const patronus = new Patronus(pi, "privacy");
  const masker = new Masker();

  pi.on("context", async (event, ctx) => {
    const all = (mask: (text: string) => string) => (event.messages as Message[]).map((m) => maskMessage(m, mask));
    const masked = await patronus.run(ctx, (guard) => masker.mask(all, (text) => guard.pieces(text)), (note) => all(() => note));
    return masked.some((m, i) => m !== event.messages[i]) ? { messages: masked as typeof event.messages } : undefined;
  });

  pi.on("tool_call", ({ toolName, input }) => {
    if (!FILE_TOOLS.includes(toolName)) return;
    try {
      Object.assign(input, masker.restore(input));
    } catch (error) {
      return { block: true, reason: (error as Error).message };
    }
  });
}
