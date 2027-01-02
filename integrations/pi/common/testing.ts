// SPDX-License-Identifier: MIT
// Test helper of the three packages (not shipped): a stand-in for Pi.
import { EventEmitter } from "node:events";

type Handler = (event: any, ctx: any) => unknown;

/**
 * A stand-in for Pi: `emit` runs the handlers of an event as Pi does, `notes` collects notifications,
 * `widgets` what stood above the prompt, `registered` the flags, `asked` the confirmations, which `confirm`
 * answers; `run` runs a command, `answers` are what the user picks; `hasUI: false` is print or JSON mode.
 */
export function fakePi(flags: Record<string, string | boolean> = {},
  { hasUI = true, confirm = async () => false }: { hasUI?: boolean; confirm?: () => Promise<boolean> } = {}) {
  const handlers = new Map<string, Handler[]>();
  const notes: string[] = [];
  const registered: string[] = [];
  const commands = new Map<string, (args: string, ctx: any) => unknown>();
  const answers: string[] = [];
  const pi = {
    events: new EventEmitter(),
    getCommands: () => [...commands.keys()].map((name) => ({ name })),
    registerCommand: (name: string, { handler }: { handler: (args: string, ctx: any) => unknown }) => void commands.set(name, handler),
    on: (event: string, handler: Handler) => void handlers.set(event, [...(handlers.get(event) ?? []), handler]),
    registerFlag: (name: string) => void registered.push(name),
    getFlag: (name: string) => flags[name],
  };
  const asked: string[] = [];
  const widgets: (string[] | undefined)[] = [];
  const ui = { select: async (_title: string, options: string[]) => options.find((option) => option.startsWith(answers[0]) && answers.shift()),
    setWidget: (_key: string, lines?: string[]) => void widgets.push(lines), notify: (message: string) => notes.push(message),
    confirm: (title: string, message: string) => (asked.push(`${title} ${message}`), confirm()) };
  const ctx = { cwd: "/project", hasUI, ui };
  const emit = async (event: string, payload: object = {}) => {
    let result: unknown;
    for (const handler of handlers.get(event) ?? []) result = (await handler(payload, ctx)) ?? result;
    return result as any;
  };
  const run = async (command: string) => commands.get(command)!("", ctx);
  return { pi: pi as any, answers, emit, notes, asked, run, widgets, registered };
}
