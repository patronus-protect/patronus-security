// SPDX-License-Identifier: MIT
// The checks for Claude Code. hooks/register.js asks for them: `privacy`, `security` and `moderation` in one program.
import { isDeepStrictEqual } from "node:util";

import { Checker, CommandLog, Masker, NOTE, OPTIONS, filesOf, maskRequest, textOf, type Check } from "./shared/agent.ts";
import type { Guard } from "./shared/guard.ts";
import { CHECKS, askSetup, selfTest, type Question } from "./shared/setup.ts";

type Text = Parameters<typeof textOf>[0];
/** A block of a conversation row, as the Messages API spells it. */
type Block = { type: string; text?: string; content?: Text };
/** A row of the conversation: `door` is the way it came in, `name` the kind of an attachment. */
export type Row = { door: string; name?: string; content: Block[] };

/** The name in plugin.json of a setting in agent.ts, such as `security_classes` or `tiger_guard`. */
export const optionName = (check: Check, name: string) =>
  name === "classes" ? `${check}_classes` : name.replace(/[A-Z]/g, (letter) => `_${letter.toLowerCase()}`);

/** The checks, with the plugin's options from `options` (plugin.json hands them over). */
export function patronus(options: Record<string, string | undefined>, cwd: string) {
  /** What the user should see; it goes out with the next answer. */
  const warnings: string[] = [];
  const host = { agent: "claude-code", cwd, notify: (message: string) => void (warnings.includes(message) || warnings.push(message)) };
  /** The checks that still load, each with how far its download is. */
  const loading = new Map<Check, string | undefined>();
  const checkers = new Map<Check, Checker>();
  const start = (check: Check) => {
    // After the setup: what still loads with the settings from before is not shown any more.
    checkers.get(check)?.reset();
    loading.delete(check);
    if (options[check] === "false") return undefined;
    const choices = Object.fromEntries(Object.entries(OPTIONS[check]).map(([name, option]) => {
      const value = options[optionName(check, name)];
      return [name, option.default === true ? value !== "false" : value];
    }));
    const checker = new Checker(check, () => choices, (name) => optionName(check, name));
    checkers.set(check, checker);
    loading.set(check, undefined);
    void checker.load({ ...host, progress: (text) => void loading.set(check, text) }).finally(() => checkers.get(check) === checker && loading.delete(check));
    return { name: checker.name, run: <T>(work: (guard: Guard) => Promise<T>, failed: (note: string) => T) => checker.run(host, work, failed) };
  };
  let [privacy, security, moderation] = CHECKS.map(start);
  const masker = new Masker(() => options.restore);
  const log = new CommandLog();
  /** Whether hooks/register.js has asked for anything: Claude Code goes on without it when it cannot load it. */
  let connected = false;

  const mask = async <T>(value: T): Promise<T> => privacy ? await privacy.run(
    (guard) => masker.mask((mask) => maskRequest(value, mask), (text) => guard.pieces(text)), (note) => { throw new Error(note); }) as T : value;
  /** `text`, or the note in its place. */
  const result = async (text: string, files: Buffer[]): Promise<string | undefined> => security?.run(async (guard) => {
    const checked = await guard.toolResult(text, files);
    return checked.blocked ? NOTE.tool(checked) : undefined;
  }, (note) => note);
  const answer = async (text: string): Promise<string | undefined> => moderation?.run(async (guard) => {
    const { blocked, found } = await guard.answer(text);
    return blocked ? NOTE.answer(found) : undefined;
  }, (note) => note);
  /** The note if a message of the user, or a file attached to it, may not reach the model. */
  const input = async (text: string, files?: Buffer[]): Promise<string | undefined> => {
    for (const patronus of [security, moderation]) {
      const note = await patronus?.run(async (guard) => {
        const { blocked, found } = await guard.input(text, files);
        return blocked ? NOTE.input(patronus.name, found) : undefined;
      }, (note) => note);
      if (note) return note;
    }
  };

  const checkRow = async ({ door, name, content }: Row): Promise<Block[]> => {
    if (door === "response") {
      const text = textOf(content as Text);
      const note = text && await answer(text);
      return note ? [...content.filter((b) => b.type !== "text"), { type: "text", text: note }] : content;
    }
    if (door === "prompt") {
      // Its text has been through `prompt`.
      const files = filesOf(content);
      const note = files.length && await input("", files);
      return note ? [{ type: "text", text: note }] : mask(content);
    }
    if (door === "tool-result" || name === "file") {
      content = await Promise.all(content.map(async (block) => {
        const key = block.type === "tool_result" ? "content" : "text";
        const text = textOf(block[key] ?? "");
        const files = filesOf(block);
        const note = (text || files.length) && await result(text, files);
        if (!note) return block;
        return key === "text" ? { type: "text", text: note } : { ...block, content: note };
      }));
    }
    return mask(content);
  };

  const checks = {
    /** A message of the user: `{ drop }` with the reason, or the text for the model. */
    async prompt({ text }: { text: string }) {
      connected = true;
      const drop = await input(text);
      return drop ? { drop } : { text: await mask(text) };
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
    /** The input of a tool, with the values it may get back in place of their placeholders. */
    async restore({ input }: { input: { tool: string } }) {
      try {
        return { input: masker.restore(input.tool, input) };
      } catch (error) {
        return { deny: (error as Error).message };
      }
    },
    /** Lines of an answer on their way to the screen: the note in their place, if they may not be shown. */
    async display({ text }: { text: string }) {
      return { note: text.trim() && await answer(text) };
    },
    /** How far the downloads are, for the status line, as long as something loads. */
    async status() {
      return { loading: loading.size > 0, text: [...loading.values()].filter(Boolean).join(" ") || undefined };
    },
    /**
     * The next question of the setup after `answers`, or the options of this plugin that follow from them, which
     * then hold here at once: Claude Code does not start this program again for them. `{}`: an answer names nothing.
     */
    async setup({ answers }: { answers: string[] }) {
      const given = answers.values();
      let question: Question | undefined;
      const chosen = await askSetup(async (next) => {
        const { value, done } = given.next();
        if (done) question ??= next;
        return value;
      });
      if (question) return { question };
      if (!chosen) return {};
      const set = { ...Object.fromEntries(CHECKS.map((check) => [check, chosen.checks.includes(check)])),
        ...Object.fromEntries(Object.entries(chosen.settings).flatMap(([check, settings]) =>
          Object.entries(settings).map(([name, value]) => [optionName(check as Check, name), value]))) };
      for (const [name, value] of Object.entries(set)) options[name] = String(value);
      [privacy, security, moderation] = CHECKS.map(start);
      return { options: set };
    },
    /** Waits for the models and tries each check that is on. */
    async test() {
      const checks = { privacy, security, moderation };
      return { lines: await selfTest(CHECKS.filter((check) => checks[check]), (check, work) => checks[check]!.run(work, (note) => note)) };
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
