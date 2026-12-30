// SPDX-License-Identifier: MIT
// Test helper of the packages for coding agents (not shipped): a stand-in for Ark Core.
/** What the stub finds for the first of `dynamic_pii`'s labels. */
const NAME = "Jane Doe";
/** A stub Ark Core: each scanner reports the words of its configured classes; "BOOM" makes it throw (as a class: when it is built). */
const WORDS: Record<string, string> = { ATTACK: "injection", TOXIC: "toxic_language" };
/** The configuration of every scanner built, newest last. */
export const configs: any[] = [];
/** Every text a scanner got, newest last. */
export const scanned: string[] = [];
class Scanner {
  private readonly config: { categories: string[]; dynamic_pii?: { labels: string[] } };
  constructor(config: { categories: string[]; dynamic_pii?: { labels: string[] } }) {
    if (config.categories.includes("BOOM")) throw new Error("model missing");
    this.config = config;
    configs.push(config);
  }
  scan(text: string) {
    scanned.push(text);
    if (text.includes("BOOM")) throw new Error("scanner failed");
    const start_byte = Buffer.byteLength(text.split(NAME)[0]);
    const names = this.config.dynamic_pii && text.includes(NAME)
      ? [{ category: "dynamic-pii", evidence_spans: [{ label: this.config.dynamic_pii.labels[0], start_byte, end_byte: start_byte + NAME.length }] }] : [];
    return {
      native: [...names, ...(this.config.categories.includes("pii") ? [{ category: "pii", evidence_spans: [...text.matchAll(/\w+@x\.io/g)].flatMap((m) => {
        const start_byte = Buffer.byteLength(text.slice(0, m.index));
        const end_byte = start_byte + m[0].length;
        // Two findings that overlap: the domain lies in the address.
        return [{ label: "DOMAIN", start_byte: end_byte - 4, end_byte }, { label: "EMAIL", start_byte, end_byte }];
      }) }] : [])],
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

/** `worker.ts` without the thread, which the stub scanner would not reach; for `mock.module`. */
export const inline = (Guard: new (settings: object) => any) => ({ exports: { WorkerGuard: class {
  constructor(settings: object) {
    const guard = new Guard(settings);
    return new Proxy(guard, { get: (_target, method) => async (...args: unknown[]) => guard[method](...args) });
  }
} } });

/** `value` with every placeholder's random letters as `x`. */
export const same = <T>(value: T): T => JSON.parse(JSON.stringify(value).replace(/_[b-z]{4}\]/g, "_x]"));
