// SPDX-License-Identifier: MIT
// Patronus Moderation for OpenCode: blocks toxic or harmful user messages, and in OpenCode 1 replaces such answers.
import { NOTE } from "./shared/agent.ts";
import { checkMessage1, checkMessage2, plugin } from "./shared/opencode.ts";

export default plugin("moderation", (patronus) => ({
  "chat.message": checkMessage1(patronus),
  // The answer has already streamed to the screen; this replaces it in the session and for the model.
  "experimental.text.complete": async (_input, output) => {
    output.text = await patronus.run(async (guard) => {
      const checked = await guard.answer(output.text);
      return checked.blocked ? NOTE.answer(checked.found) : output.text;
    }, (note) => note);
  },
}), checkMessage2);  // OpenCode 2 has no hook for a finished answer.
