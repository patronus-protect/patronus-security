// SPDX-License-Identifier: MIT
// Patronus Privacy for Pi: masks personal data and secrets in every message before the model reads it.
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

import { Patronus } from "./shared/patronus.ts";

type Part = { type: string; text?: string; thinking?: string; arguments?: unknown };
type Message = { role: string; content?: string | Part[]; summary?: string; command?: string; output?: string };

/** `value` with `mask` applied to every string in it. */
const maskStrings = (value: unknown, mask: (text: string) => string): unknown =>
  typeof value === "string" ? mask(value)
    : Array.isArray(value) ? value.map((v) => maskStrings(v, mask))
    : value && typeof value === "object" ? Object.fromEntries(Object.entries(value).map(([k, v]) => [k, maskStrings(v, mask)]))
    : value;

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
  // Masked texts by original, so the history is not scanned again before each call.
  const cache = new Map<string, string>();

  pi.on("context", (event, ctx) => {
    const masked = patronus.run(ctx, (guard) => {
      const mask = (text: string) => {
        let result = cache.get(text);
        if (result === undefined) {
          result = guard.input(text).text;
          if (cache.size >= 10_000) cache.clear();
          cache.set(text, result);
        }
        return result;
      };
      return (event.messages as Message[]).map((m) => maskMessage(m, mask));
    }, (note) => (event.messages as Message[]).map((m) => maskMessage(m, () => note)));
    return masked.some((m, i) => m !== event.messages[i]) ? { messages: masked as typeof event.messages } : undefined;
  });
}
