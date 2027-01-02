// SPDX-License-Identifier: MIT
// The part of the plugin that runs in Claude Code. It hands texts to our Node program (src/patronus.ts) and
// puts back what that answers. Where the program does not answer, nothing goes through.

/**
 * Why our program did not start, and what helps: mostly Node.js, which Claude Code's own `message` does not name.
 * Claude Code starts a program that failed again only after 15 minutes, or when it is told to reconnect.
 */
async function whyNot($, { reason, message }) {
  if (reason !== "failed") return message;
  const version = await $.process.run(["node", "--version"]).then(({ stdout }) => stdout.trim(), () => undefined);
  const problem = !version ? "Node.js is missing; install version 20 or newer, then"
    : parseInt(version.slice(1)) < 20 ? `Node.js ${version} is too old; install version 20 or newer, then`
    : "its Node program did not start; to try again,";
  return `${problem} run /mcp reconnect plugin:patronus:patronus`;
}

async function ask($, check, args) {
  const program = await $.mcp.connect("patronus");  // waits while the program starts
  if (!program.isConnected) throw new Error(await whyNot($, program));
  const { content, isError } = await $.mcp.call(program.server, "check", { check, ...args }, { asApp: true });
  if (isError) throw new Error(content[0].text);
  const { warnings = [], ...answer } = JSON.parse(content[0].text);
  for (const warning of warnings) $.ui.toast(warning);
  return answer;
}

const failed = (next) => `Patronus could not check this (${next.error.message}), so it was withheld.`;
/** The answer of a check that failed; once Claude Code has gone on, its own answer stands. */
const deny = ($, e, next) => (next.called ? next(e) : { deny: failed(next) });
/** `content` with `note` in place of its texts. */
const withheld = (content, note) => content.map((block) =>
  block.type === "text" ? { ...block, text: note } : block.type === "tool_result" ? { ...block, content: note } : block);

// Claude Code sends a file it takes for longer than half of this limit to its provider as it is, only to have
// the tokens counted. No file it reads (up to 256 KB) comes near half of this one.
const NEVER_COUNT = "1000000";
/** About the 25,000 tokens Claude Code itself allows for one read. */
const MAX_READ = 100_000;

const SETUP = "patronus-setup";

/** Asks the questions, keeps the answers as the plugin's options, and tests the checks. */
async function setUp($) {
  const answers = [];
  for (;;) {
    const { question, options } = await ask($, "setup", { answers });
    if (options) {
      // Each one loads this module again; what runs already goes on.
      const set = await Promise.all(Object.entries(options).map(([name, value]) => $.config.set({ key: `patronus.${name}`, value })));
      const refused = set.find(({ deny }) => deny);
      if (refused) return `Patronus could not save the settings: ${refused.deny}`;
      const { lines } = await ask($, "test", {});
      return [...lines, `Change this at any time with /${SETUP}.`].join("\n");
    }
    if (!question) return "Patronus did not understand the answer. Nothing was changed.";
    try {
      answers.push(await $.ui.ask(question.question, question));
    } catch {
      return "The setup was cancelled. Nothing was changed.";
    }
  }
}

/** Shows how far the downloads of a first start are. A prompt that cannot be checked tells why. */
function showDownloads($) {
  const timer = $.clock.every(1000, async () => {
    const { loading, text } = await ask($, "status", {}).catch(() => ({}));
    $.ui.status(text);
    if (!loading) timer.cancel();
  });
}

export function register(on, { privacy }) {
  on("session.start", async ($, e, next) => {
    showDownloads($);
    await $.command.register({ name: SETUP, description: "Choose what Patronus checks, download its models and test them" });
    if (privacy && !await $.env.get("CLAUDE_CODE_FILE_READ_MAX_OUTPUT_TOKENS")) await $.env.set("CLAUDE_CODE_FILE_READ_MAX_OUTPUT_TOKENS", NEVER_COUNT);
    return next(e);
  });
  if (privacy) {
    on("tool.call", { tool: "Read" }, async ($, e, next) => {
      // `allow_large` has the tokens counted too.
      const { allow_large, ...input } = e;
      const read = await next(input);
      const length = read.result?.file?.content?.length;
      if (allow_large || !(length > MAX_READ)) return read;
      return { deny: `The file is too long to read at once (${length} characters, at most ${MAX_READ}). Read a part of it with offset and limit.` };
    }).catch(deny);
    // The values go back before `tool.check`, so Cat sees the command that runs.
    on("tool.call", async ($, e, next) => {
      const { deny, input } = await ask($, "restore", { input: e });
      return deny ? { deny } : next(input);
    }).catch(deny);
  }

  on("command.run", { command: SETUP }, async ($) => ({ text: await setUp($).catch((error) => failed({ error })) }));

  /** The facts of allowed commands until they run. */
  const facts = new Map();

  on("prompt.submit", async ($, e, next) => {
    const { drop, text } = await ask($, "prompt", { text: e.text });
    if (drop) return { drop };
    // A slash command cannot be changed here; what it adds to the conversation is masked below.
    return next(e.command ? e : { ...e, text });
  }).catch(($, e, next) => (next.called ? next(e) : { drop: failed(next) }));

  // Every row before Claude Code stores and sends it: tool results, attached files, CLAUDE.md, answers, summaries.
  on("session.append", async ($, e, next) => {
    // Notices never reach the model, and a queued prompt has been through prompt.submit.
    if (e.door === "notice" || e.door === "queue") return next(e);
    const { content } = await ask($, "row", { door: e.door, name: e.message.name, content: e.message.content });
    return next(content ? { ...e, message: { ...e.message, content } } : e);
  }).catch(($, e, next) => (next.called ? next(e) : next({ ...e, message: { ...e.message, content: withheld(e.message.content, failed(next)) } })));

  // Lines of an answer on their way to the screen. A MessageDisplay hook in hooks.json would show them when it fails.
  on("classic.MessageDisplay", async ($, e, next) => {
    const { note } = await ask($, "display", { text: e.delta });
    return note ? { displayContent: note } : next(e);
  }).catch(($, e, next) => (next.called ? next(e) : { displayContent: failed(next) }));

  on("tool.check", { tool: ["Bash", "Monitor"] }, async ($, e, next) => {
    const { decision, reason, facts: found } = await ask($, "command", { command: e.input.command });
    if (found && e.tool_use_id) facts.set(e.tool_use_id, found);
    const verdict = await next(e);
    return decision && verdict.decision !== "deny" ? { decision, reason } : verdict;
  }).catch(($, e, next) => ({ decision: "deny", reason: failed(next) }));

  on("tool.run", { tool: ["Bash", "Monitor"] }, async ($, e, next) => {
    const found = facts.get(e.tool_use_id);
    facts.delete(e.tool_use_id);
    if (found) await ask($, "ran", { facts: found });
    return next(e);
  }).catch(deny);
}
