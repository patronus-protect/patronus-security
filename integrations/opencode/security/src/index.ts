// SPDX-License-Identifier: MIT
// Patronus Security for OpenCode: blocks prompt attacks in user messages and tool results, and dangerous
// shell commands before they run (or asks the user first, where Cat asks and OpenCode 2 runs).
import { CommandLog, NOTE, textOf, unnumbered } from "./shared/agent.ts";
import { checkMessage1, checkMessages2, plugin, type Patronus } from "./shared/opencode.ts";

// The shell tool of OpenCode 1 and 2.
const SHELLS = ["bash", "shell"];
/** The permission OpenCode 2 asks the user for. */
const ASK = "patronus_security";

type Content = Parameters<typeof textOf>[0];
/** A tool result: `output` holds the text of OpenCode 1's own tools, `content` that of MCP tools and of OpenCode 2. */
type Result = { output?: unknown; content?: Content };

/** What OpenCode 1 and 2 put around the content of a file they read. */
const READ1 = /^<path>(.*)<\/path>\n<type>file<\/type>\n<content>\n([^]*?)(?:\n\n\(End of file - total \d+ lines\))?\n<\/content>/;
const READ2 = /^Read file (.*), lines \d+-\d+\n([^]*)/;
/** A tool result without what OpenCode adds to a file, as that weakens the models; the path goes to the end. */
const fileText = (text: string): string => [READ1, READ2].reduce((t, read) => t.replace(read, (_all, path: string, content: string) => `${content}\n${path}`),
  unnumbered(text).plain);

/** The note to put in place of a tool result, if it holds a prompt attack or cannot be checked. */
const withheld = ({ run }: Patronus, tool: string, text: string): Promise<string | undefined> => run(async (guard) => {
  const checked = await guard.toolResult(fileText(text), SHELLS.includes(tool));
  return checked.blocked ? NOTE.tool(checked.found) : undefined;
}, (note) => note);

/** Checks a shell command and throws if it must not run; `ask` lets the user decide, or throws. */
function commands({ run }: Patronus) {
  const log = new CommandLog();
  return async (tool: string, session: string, input: unknown, ask: (command: string, policies: string[]) => Promise<void>) => {
    if (!SHELLS.includes(tool)) return;
    const command = String((input as { command?: unknown }).command);
    await log.turn(session, async () => {
      const { decision, policies, facts } = await run((guard) => guard.command(command, log.ran(session)), (note) => { throw new Error(note); });
      if (decision === "block") throw new Error(NOTE.command(policies));
      if (decision === "ask") await ask(command, policies);
      log.add(session, facts);
    });
  };
}

export default plugin("security", (patronus) => {
  const check = commands(patronus);
  /** The outcome per error text and kind of tool, so the history is not checked again for each request. */
  const errors = new Map<string, string>();
  return {
    "chat.message": checkMessage1(patronus),
    "tool.execute.before": ({ tool, sessionID }, { args }) =>
      // A plugin cannot ask the user in OpenCode 1.
      check(tool, sessionID, args, async (_command, policies) => { throw new Error(NOTE.command(policies)); }),
    "tool.execute.after": async ({ tool }, result: Result | undefined) => {
      if (!result) return;
      const note = await withheld(patronus, tool, [result.output, textOf(result.content ?? "")].filter((t) => typeof t === "string").join("\n"));
      if (!note) return;
      if (result.output !== undefined) result.output = note;
      if (result.content) result.content = [{ type: "text", text: note }];
    },
    // OpenCode 1 calls no hook when a tool fails, and the error can hold text from outside.
    "experimental.chat.messages.transform": async (_input, { messages }) => {
      for (const part of messages.flatMap((m) => m.parts)) {
        if (part.type !== "tool" || part.state.status !== "error") continue;
        const { error } = part.state;
        // Shell output has a cut of its own.
        const key = `${SHELLS.includes(part.tool)} ${error}`;
        if (!errors.has(key)) errors.set(key, await withheld(patronus, part.tool, error) ?? error);
        part.state = { ...part.state, error: errors.get(key)! };
      }
    },
  };
}, async (patronus, context) => {
  const { permission, tool } = context;
  const check = commands(patronus);
  await checkMessages2(patronus, context);
  // Without this the default rules would allow it unasked; a rule that denies it stays.
  await permission.hook("evaluate", (event) => {
    if (event.action === ASK && event.effect !== "deny") event.effect = "ask";
  });
  await tool.hook("execute.before", ({ tool, sessionID, agent, messageID, id, input }) =>
    check(tool, sessionID, input, (command, policies) => permission.assert({ sessionID, agent, action: ASK, resources: [command],
      metadata: { command, policies }, source: { type: "tool", messageID, id } })));
  await tool.hook("execute.after", async (event) => {
    if (event.status === "error") {
      const { error } = event;
      const note = await withheld(patronus, event.tool, error.message);
      // OpenCode takes only its own error class here.
      if (note) event.error = new (error.constructor as new (fields: { message: string }) => typeof error)({ message: note });
      return;
    }
    // The model reads `content`; `output` holds the same as data, and is what it reads if there is no `content`.
    const { output, content = "" } = event.result;
    const note = await withheld(patronus, event.tool, textOf(content as Content) || (typeof output === "string" ? output : JSON.stringify(output) ?? ""));
    if (note) event.result = { content: note };
  });
});
