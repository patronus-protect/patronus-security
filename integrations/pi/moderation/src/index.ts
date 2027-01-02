// SPDX-License-Identifier: MIT
// Patronus Moderation for Pi: blocks toxic or harmful user messages and replaces such answers.
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

import { NOTE, textOf } from "./shared/agent.ts";
import { Patronus } from "./shared/patronus.ts";

export default function (pi: ExtensionAPI) {
  const patronus = new Patronus(pi, "moderation");
  patronus.guardInput();

  // The answer has already streamed to the screen; this replaces it in the session and for the model.
  pi.on("message_end", (event, ctx) => {
    const message = event.message;
    if (message.role !== "assistant") return;
    const replaced = (text: string) => ({ message: { ...message,
      content: [{ type: "text" as const, text }, ...message.content.filter((p) => p.type !== "text")] } });
    return patronus.run<ReturnType<typeof replaced> | undefined>(ctx, async (guard) => {
      const text = textOf(message.content);
      const checked = text ? await guard.answer(text) : undefined;
      return checked?.blocked ? replaced(NOTE.answer(checked.found)) : undefined;
    }, replaced);
  });
}
