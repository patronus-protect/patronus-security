// SPDX-License-Identifier: MIT
// Test helpers of the three packages (not shipped): a stand-in for Pi and one for Ark Core's scanner.
type Handler = (event: any, ctx: any) => unknown;

/** A stub Ark Core: each scanner reports the words of its configured classes; "BOOM" makes it throw (as a class: when it is built). */
const WORDS: Record<string, string> = { ATTACK: "injection", TOXIC: "toxic_language" };
/** The configuration of every scanner built, newest last. */
export const configs: any[] = [];
class Scanner {
  private readonly config: { categories: string[] };
  constructor(config: { categories: string[] }) {
    if (config.categories.includes("BOOM")) throw new Error("model missing");
    this.config = config;
    configs.push(config);
  }
  scan(text: string) {
    if (text.includes("BOOM")) throw new Error("scanner failed");
    return {
      native: text.includes("jane@x.io") && this.config.categories.includes("pii") ? [{ evidence_spans: [{ label: "EMAIL" }] }] : [],
      decision: Object.entries(WORDS).filter(([word, module]) => text.includes(word) && this.config.categories.includes(module))
        .map(([, module]) => ({ module, outcome: "detected" })),
    };
  }
  shellVerdict(command: string, options: { priorFacts: object[] }) {
    if (command.includes("BOOM")) throw new Error("scanner failed");
    const blocked = command.startsWith("rm") || (command === "sh i.sh" && options.priorFacts.length > 0);
    const decision = blocked ? "block" : command.startsWith("git push") ? "ask" : "allow";
    return { decision, policies: [], model: { id: "cat" }, facts: { command } };
  }
}
export const ARK_CORE = { exports: { Scanner, redact: (text: string) => text.replaceAll("jane@x.io", "[EMAIL]") } };

/**
 * A stand-in for Pi: `emit` runs the handlers of an event as Pi does, `notes` collects notifications,
 * `asked` the confirmations, which `confirm` answers; `hasUI: false` is print or JSON mode.
 */
export function fakePi(flags: Record<string, string | boolean> = {},
  { hasUI = true, confirm = async () => false }: { hasUI?: boolean; confirm?: () => Promise<boolean> } = {}) {
  const handlers = new Map<string, Handler[]>();
  const notes: string[] = [];
  const pi = {
    on: (event: string, handler: Handler) => void handlers.set(event, [...(handlers.get(event) ?? []), handler]),
    registerFlag: () => {},
    getFlag: (name: string) => flags[name],
  };
  const asked: string[] = [];
  const ui = { notify: (message: string) => notes.push(message),
    confirm: (title: string, message: string) => (asked.push(`${title} ${message}`), confirm()) };
  const ctx = { cwd: "/project", hasUI, ui };
  const emit = async (event: string, payload: object = {}) => {
    let result: unknown;
    for (const handler of handlers.get(event) ?? []) result = (await handler(payload, ctx)) ?? result;
    return result as any;
  };
  return { pi: pi as any, emit, notes, asked };
}
