// SPDX-License-Identifier: MIT
// A stand-in OpenAI-compatible server for the end-to-end tests: it records what reaches the model.
//
// GET /_requests returns every chat request body it received; DELETE /_requests clears them.
// A user message "run: COMMAND" gets a call of the agent's shell tool with COMMAND; "answer
// rudely" gets an insulting answer; anything else gets "Done.". Run: node fake-openai.mjs [PORT]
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
  const shell = (body.tools ?? []).map((t) => t.function.name).find((name) => ["bash", "shell"].includes(name));
  if (command && shell) {
    return { delta: { role: "assistant", tool_calls: [{ index: 0, id: `call_${requests.length}`, type: "function",
      function: { name: shell, arguments: JSON.stringify({ command, description: "test" }) } }] }, finish: "tool_calls" };
  }
  const rude = last?.role === "user" && text(user?.content).includes("answer rudely");
  return { delta: { role: "assistant", content: rude ? RUDE : "Done." }, finish: "stop" };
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
  if (req.method !== "POST" || !req.url.endsWith("/chat/completions")) return send(404, { error: "not found" });
  let raw = "";
  req.on("data", (chunk) => (raw += chunk));
  req.on("end", () => {
    const body = JSON.parse(raw || "{}");
    requests.push(body);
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
