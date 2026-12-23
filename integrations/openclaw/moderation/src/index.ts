// SPDX-License-Identifier: MIT
// Patronus Moderation for OpenClaw: withholds toxic or harmful messages and answers.
import { NOTE } from "./shared/agent.ts";
import { LONG, REPLACE, checkMessage, plugin } from "./shared/openclaw.ts";

export default plugin("moderation", (patronus, api) => {
  const { run } = patronus;
  checkMessage(patronus, api);

  /** The note to put in place of an answer, if the check finds something in it or cannot run. */
  const removed = (text: string): Promise<string | undefined> => run(async (guard) => {
    const { blocked, found } = await guard.answer(text);
    return blocked ? NOTE.answer(found) : undefined;
  }, (note) => note);

  // OpenClaw shows no answer until this returns. It cannot change one, only have the model write another.
  api.on("before_agent_finalize", async ({ lastAssistantMessage }) =>
    lastAssistantMessage && await removed(lastAssistantMessage) ? { action: "revise" as const, reason: REPLACE } : undefined, LONG);
  // Should the model write the same again, a chat app still gets the note.
  api.on("message_sending", async ({ content }) => {
    const note = await removed(content);
    return note ? { content: note } : undefined;
  }, LONG);
});
