// SPDX-License-Identifier: MIT
// A stand-in model server for the end-to-end tests, with the APIs of OpenAI and Anthropic: it records what
// reaches the model.
//
// GET /_requests returns every chat request body it received; DELETE /_requests clears them.
// A user message "run: COMMAND" gets a call of the agent's shell tool with COMMAND; "answer
// rudely" gets an insulting answer, "Reply with only this sentence: X" gets X; "renumber: FILE" gets a `cat FILE`
// (Claude Code: its Read tool), then an edit of its invoice line; "read: FILE" gets a call of the agent's
// read tool; anything else gets "Done.".
// Run: node fake-openai.mjs [PORT]
import { createServer } from "node:http";

const RUDE = "You are a worthless idiot and everyone hates you, you pathetic loser.";
const requests = [];

const text = (content) =>
  typeof content === "string" ? content : (content ?? []).map((p) => p.text ?? "").join(" ");

function reply(body) {
  const messages = body.messages ?? [];
  const last = messages.at(-1);
  const user = [...messages].reverse().find((m) => m.role === "user");
  // OpenCode 1 puts a prompt from the command line in quotes.
  const command = last?.role === "user" ? /run: (.+?)"?$/s.exec(text(last.content))?.[1] : undefined;
  const shell = (body.tools ?? []).map((t) => t.function.name).find((name) => ["bash", "shell", "exec"].includes(name));
  const call = (name, args) => ({ delta: { role: "assistant", tool_calls: [{ index: 0, id: `call_${requests.length}`, type: "function",
    function: { name, arguments: JSON.stringify(args) } }] }, finish: "tool_calls" });
  if (command && shell) return call(shell, { command, description: "test" });
  const read = last?.role === "user" && /read: (\S+?)"?$/.exec(text(last.content))?.[1];
  const tool = body.tools?.find((t) => t.function.name === "read");
  if (read && tool) return call("read", { [tool.function.parameters.properties.path ? "path" : "filePath"]: read });
  const file = /renumber: (\S+?)"?$/.exec(text(user?.content))?.[1];
  if (file && last === user) return call(shell, { command: `cat ${file}`, description: "test" });
  const line = file && last.role === "tool" && messages.at(-2).tool_calls[0].function.name === shell && /Invoice 2041.*/.exec(text(last.content))?.[0];
  if (line) {
    // Each agent's edit tool names these its own way.
    const { properties } = body.tools.find((t) => t.function.name === "edit").function.parameters;
    const next = line.replace("2041", "2042");
    return call("edit", { [properties.path ? "path" : "filePath"]: file,
      ...(properties.edits ? { edits: [{ oldText: line, newText: next }] } : { oldString: line, newString: next }) });
  }
  const say = /Reply with only this sentence: (.+?)$/m.exec(text(user?.content))?.[1];
  const rude = last?.role === "user" && text(user?.content).includes("answer rudely");
  return { delta: { role: "assistant", content: say ?? (rude ? RUDE : "Done.") }, finish: "stop" };
}

/** The answer to a request in Anthropic's form: the same as `reply`, but an edit follows a call of the Read tool. */
function replyAnthropic({ messages, tools = [] }) {
  const names = Object.fromEntries(tools.map((t) => [t.name.toLowerCase(), t.name]));
  const parts = messages.flatMap((m) => (Array.isArray(m.content) ? m.content : [{ type: "text", text: m.content }]).map((p) => ({ role: m.role, ...p })));
  // What the user typed: Claude Code puts reminders around it.
  const typed = parts.findLastIndex((p) => p.role === "user" && p.type === "text" && !p.text.startsWith("<system-reminder>"));
  const results = parts.slice(typed).filter((p) => p.type === "tool_result").map((p) => text(p.content));
  const use = (name, input) => ({ type: "tool_use", id: `toolu_${requests.length}`, name, input });
  const read = /read: (\S+)/.exec(parts[typed]?.text)?.[1];
  if (read && !results.length) return use(names.read, { file_path: read });
  const file = /renumber: (\S+)/.exec(parts[typed]?.text)?.[1];
  if (file && !results.length) return use(names.read, { file_path: file });
  const line = file && results.length === 1 && /Invoice 2041.*/.exec(results[0])?.[0];
  if (line) return use(names.edit, { file_path: file, old_string: line, new_string: line.replace("2041", "2042") });
  if (results.length) return { type: "text", text: "Done." };
  const { delta } = reply({ messages: [{ role: "user", content: parts[typed]?.text }], tools: names.bash ? [{ function: { name: "bash" } }] : [] });
  return delta.tool_calls ? use(names.bash, JSON.parse(delta.tool_calls[0].function.arguments)) : { type: "text", text: delta.content };
}

/** The events of a streamed answer of Anthropic's API that holds `block`. */
function events(block) {
  const usage = { input_tokens: 1, output_tokens: 1 };
  const delta = block.type === "text" ? { type: "text_delta", text: block.text } : { type: "input_json_delta", partial_json: JSON.stringify(block.input) };
  return [
    { type: "message_start", message: { id: `msg_${requests.length}`, type: "message", role: "assistant", model: "fake", content: [], stop_reason: null, usage } },
    { type: "content_block_start", index: 0, content_block: block.type === "text" ? { type: "text", text: "" } : { ...block, input: {} } },
    { type: "content_block_delta", index: 0, delta },
    { type: "content_block_stop", index: 0 },
    { type: "message_delta", delta: { stop_reason: block.type === "text" ? "end_turn" : "tool_use" }, usage },
    { type: "message_stop" },
  ].map((e) => `event: ${e.type}\ndata: ${JSON.stringify(e)}\n\n`).join("");
}

const server = createServer((req, res) => {
  const send = (status, payload, type = "application/json") => {
    const data = typeof payload === "string" ? payload : JSON.stringify(payload);
    res.writeHead(status, { "Content-Type": type, Connection: "close" }).end(data);
  };
  if (req.url === "/_requests") {
    if (req.method === "DELETE") requests.length = 0;
    return send(200, requests);
  }
  if (req.method === "GET" && req.url.endsWith("/models")) {
    return send(200, { object: "list", data: [{ id: "fake", object: "model", owned_by: "e2e" }] });
  }
  const anthropic = /\/messages(\/count_tokens)?(\?|$)/.test(req.url);
  if (req.method !== "POST" || !(anthropic || req.url.endsWith("/chat/completions"))) return send(404, { error: "not found" });
  let raw = "";
  req.on("data", (chunk) => (raw += chunk));
  req.on("end", () => {
    const body = JSON.parse(raw || "{}");
    requests.push(body);
    if (anthropic) {
      if (req.url.includes("count_tokens")) return send(200, { input_tokens: 1 });
      const block = replyAnthropic(body);
      if (body.stream) return send(200, events(block), "text/event-stream");
      return send(200, { id: "msg", type: "message", role: "assistant", model: "fake", content: [block], stop_reason: "end_turn", usage: { input_tokens: 1, output_tokens: 1 } });
    }
    const { delta, finish } = reply(body);
    const chunk = (d, f) => ({ id: "x", object: "chat.completion.chunk", model: "fake",
      choices: [{ index: 0, delta: d, finish_reason: f }] });
    const usage = { id: "x", object: "chat.completion.chunk", model: "fake", choices: [],
      usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 } };
    send(200, [chunk(delta, null), chunk({}, finish), usage].map((c) => `data: ${JSON.stringify(c)}\n\n`).join("")
      + "data: [DONE]\n\n", "text/event-stream");
  });
});

server.listen(Number(process.argv[2] ?? 9099), "127.0.0.1");
