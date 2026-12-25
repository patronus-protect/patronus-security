// SPDX-License-Identifier: MIT
// The checks for Claude Code. hooks/register.js asks for them: `privacy`, `security` and `moderation` in one program.
import { isDeepStrictEqual } from "node:util";

import { Checker, CommandLog, Masker, NOTE, maskRequest, textOf, type Check, type Choices } from "./shared/agent.ts";
import { WorkerGuard } from "./shared/worker.ts";

type Text = Parameters<typeof textOf>[0];
/** A block of a conversation row, as the Messages API spells it. */
type Block = { type: string; text?: string; content?: Text };
/** A row of the conversation: `door` is the way it came in, `name` the kind of an attachment, `tool` whose result it is. */
export type Row = { door: string; name?: string; tool?: string; content: Block[] };

/** The checks, with the plugin's options from `options` (plugin.json hands them over). */
export function patronus(options: Record<string, string | undefined>, cwd: string) {
  /** What the user should see; it goes out with the next answer. */
  const warnings: string[] = [];
  const host = { cwd, notify: (message: string) => void warnings.push(message) };
  const start = (check: Check, choices: Choices) => {
    if (options[check] === "false") return undefined;
    const checker = new Checker(check, () => choices, (settings) => new WorkerGuard(settings), { injectionCuts: "injection_cuts", shellClear: "shell_clear" });
    checker.load(host);
    return { name: checker.name, run: <T>(work: (guard: WorkerGuard) => Promise<T>, failed: (note: string) => Awaited<T>) => checker.run(host, work, failed) };
  };
  const privacy = start("privacy", { classes: options.privacy_classes });
  const security = start("security", { classes: options.security_classes, injectionCuts: options.injection_cuts, shellClear: options.shell_clear, wolf: options.wolf !== "false" });
  const moderation = start("moderation", { classes: options.moderation_classes, tigerGuard: options.tiger_guard !== "false" });
  const masker = new Masker();
  const log = new CommandLog();
  /** Whether hooks/register.js has asked for anything: Claude Code goes on without it when it cannot load it. */
  let connected = false;

  const mask = async <T>(value: T): Promise<T> => privacy ? await privacy.run(
    (guard) => masker.mask((mask) => maskRequest(value, mask), guard.pieces), (note) => { throw new Error(note); }) as T : value;
  /** `text`, or the note in its place. */
  const result = async (text: string, shell: boolean): Promise<string | undefined> => security?.run(async (guard) => {
    const { blocked, found } = await guard.toolResult(text, shell);
    return blocked ? NOTE.tool(found) : undefined;
  }, (note) => note);
  const answer = async (text: string): Promise<string | undefined> => moderation?.run(async (guard) => {
    const { blocked, found } = await guard.answer(text);
    return blocked ? NOTE.answer(found) : undefined;
  }, (note) => note);
  const checkRow = async ({ door, name, tool, content }: Row): Promise<Block[]> => {
    if (door === "response") {
      const text = textOf(content as Text);
      const note = text && await answer(text);
      return note ? [...content.filter((b) => b.type !== "text"), { type: "text", text: note }] : content;
    }
    if (door === "tool-result" || name === "file") {
      content = await Promise.all(content.map(async (block) => {
        const key = block.type === "tool_result" ? "content" : "text";
        const text = textOf(block[key] ?? "");
        const note = text && await result(text, tool === "Bash");
        return note ? { ...block, [key]: note } : block;
      }));
    }
    return mask(content);
  };

  const checks = {
    /** A message of the user: `{ drop }` with the reason, or the text for the model. */
    async prompt({ text }: { text: string }) {
      connected = true;
      for (const patronus of [security, moderation]) {
        const drop = await patronus?.run(async (guard) => {
          const { blocked, found } = await guard.input(text);
          return blocked ? NOTE.input(patronus.name, found) : undefined;
        }, (note) => note);
        if (drop) return { drop };
      }
      return { text: await mask(text) };
    },
    /**
     * What Claude Code is about to add to the conversation, as the model may read it; `{}` if it can stay.
     * A file whose text was changed counts as not read once a session is resumed.
     */
    async row(row: Row) {
      const content = await checkRow(row);
      return isDeepStrictEqual(content, row.content) ? {} : { content };
    },
    /** A shell command before it runs. `facts` come back to `ran` when it does. */
    async command({ command }: { command: string }) {
      if (!security) return {};
      return security.run(async (guard) => {
        const { decision, policies, facts } = await guard.command(command, log.ran(""));
        if (decision === "block") return { decision: "deny", reason: NOTE.command(policies) };
        if (decision === "ask") return { decision: "ask", reason: `Patronus Security: run this command? (${policies.join(", ")})`, facts };
        return { facts };
      }, (reason) => ({ decision: "deny", reason }));
    },
    async ran({ facts }: { facts: object }) {
      log.add("", facts);
      return {};
    },
    /** The input of a file tool, with the values back in place of their placeholders. */
    async restore({ input }: { input: unknown }) {
      try {
        return { input: masker.restore(input) };
      } catch (error) {
        return { deny: (error as Error).message };
      }
    },
    /** Lines of an answer on their way to the screen; in the form of a MessageDisplay hook's answer. */
    async display({ text }: { text: string }) {
      const note = text.trim() && await answer(text);
      return note ? { hookSpecificOutput: { hookEventName: "MessageDisplay", displayContent: note } } : {};
    },
    /** Stops a message that hooks/register.js did not see; in the form of a UserPromptSubmit hook's answer. */
    async connected() {
      return connected ? {} : { decision: "block", reason: "Patronus is not active: Claude Code could not load its mod. Update Claude Code, or turn the plugin off." };
    },
  };
  return async (check: string, args: unknown): Promise<object> => {
    const value = await checks[check as keyof typeof checks](args as never);
    return warnings.length ? { ...value, warnings: warnings.splice(0) } : value;
  };
}
