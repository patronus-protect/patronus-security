// SPDX-License-Identifier: MIT
// Test helper of the packages for coding agents (not shipped): a stand-in for Ark Core.
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { mock } from "node:test";
import { setImmediate as settled } from "node:timers/promises";

/** What the stub finds for the first of `dynamic_pii`'s labels. */
const NAME = "Jane Doe";
/** A stub Ark Core: each scanner reports the words of its configured classes; "BOOM" makes it throw (as a class: when it is built). */
const WORDS: Record<string, string> = { ATTACK: "injection", TOXIC: "toxic_language" };
/** The configuration of every scanner built, newest last. */
export const configs: any[] = [];
/** Every text a scanner got, newest last. */
export const scanned: string[] = [];
/** Every limit of scans at once that was set, newest last. */
export const limits: number[] = [];
const held = new Map<string, Promise<void>>();
/** Scans of texts with `word`, or with "LOAD" the loading of models, wait until the returned function is called. */
export function hold(word: string): () => void {
  let release = () => {};
  held.set(word, new Promise((resolve) => (release = resolve)));
  return () => (held.delete(word), release());
}
class Scanner {
  private readonly config: { categories: string[]; dynamic_pii?: { labels: string[] } };
  constructor(config: { categories: string[]; dynamic_pii?: { labels: string[] } }) {
    if (config.categories.includes("BOOM")) throw new Error("model missing");
    if (config.categories.includes("OFFLINE")) throw new Error("asset error: https://huggingface.co/a/b: Connection refused (os error 111)");
    this.config = config;
    configs.push(config);
  }
  static load = async (config: Scanner["config"]) => (await held.get("LOAD"), new Scanner(config));
  async scanAsync(text: string) {
    scanned.push(text);
    for (const [word, released] of held) if (text.includes(word)) await released;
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
      }) }] : []), ...(this.config.categories.includes("dlp") ? [{ category: "dlp", evidence_spans: [...text.matchAll(/hunter22/g)].map((m) => {
        const start_byte = Buffer.byteLength(text.slice(0, m.index));
        return { label: "CREDENTIAL", start_byte, end_byte: start_byte + m[0].length };
      }) }] : [])],
      decision: Object.entries(WORDS).filter(([word, module]) => text.includes(word) && this.config.categories.includes(module))
        .map(([, module]) => ({ module, outcome: "detected", score: 0.9, decided_by: "l3" })),
    };
  }
  /** Without the attack; `null` when there is nothing else, as in Ark Core. */
  async narrow(text: string, { classes, scanMs }: { classes: string[]; scanMs: number }) {
    if (!classes.length || !(scanMs >= 0)) throw new Error("the classes that were found or the time of the scan are missing");
    return text === "ATTACK" ? null : { text: text.replaceAll("ATTACK", "[REMOVED]") };
  }
  shellVerdict(command: string, options: { priorFacts: object[] }) {
    if (command.includes("BOOM")) throw new Error("scanner failed");
    const blocked = command.startsWith("rm") || (command === "sh i.sh" && options.priorFacts.length > 0);
    const decision = blocked ? "block" : command.startsWith("git push") ? "ask" : "allow";
    return { decision, policies: [], model: { id: "cat" }, score: 3, facts: { command } };
  }
}
/** In the stub a file is its text; one that starts with "PNG" is an image. */
const undecodableNote = (text: string) => (text.startsWith("PNG") ? IMAGE_NOTE : null);
const extractFile = async (file: Buffer) => {
  const note = undecodableNote(`${file}`);
  return note ? { note } : { text: `${file}` };
};
export const IMAGE_NOTE = "Patronus did not check this file (image).";
/** `text` as the content of a file, in Base64. */
export const base64 = (text: string) => Buffer.from(text).toString("base64");
export const ARK_CORE = { exports: { Scanner, extractFile, undecodableNote, setMaxConcurrentScans: (count: number) => void limits.push(count), redact: (text: string) => text.replaceAll("jane@x.io", "[EMAIL]") } };

/** Runs `work` with the event log on; returns its lines, without what differs from run to run. */
export async function eventLog(work: () => Promise<unknown>): Promise<any[]> {
  const path = join(mkdtempSync(join(tmpdir(), "patronus-")), "events.jsonl");
  process.env.PATRONUS_EVENT_LOG = path;
  try {
    await work();
  } finally {
    delete process.env.PATRONUS_EVENT_LOG;
  }
  const lines = readFileSync(path, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line));
  rmSync(dirname(path), { recursive: true });
  return lines.map(({ ts, ms, ...event }) => {
    if (Number.isNaN(Date.parse(ts)) || !(ms >= 0)) throw new Error(`no time in ${JSON.stringify({ ts, ms })}`);
    return event;
  });
}

/**
 * A first start: `start` begins to load models into an empty folder, which then grows to `mb` MB and, a second
 * later, holds all. `during` sees what the user sees while it loads.
 */
export async function firstStart(start: () => unknown, mb: number, during: () => unknown = () => {}): Promise<void> {
  const release = hold("LOAD");
  const folder = process.env.PATRONUS_MODEL_DIR = mkdtempSync(join(tmpdir(), "patronus-"));
  mock.timers.enable({ apis: ["setInterval"] });
  try {
    await start();
    mock.timers.tick(1000);
    if (mb) for (const name of ["wolf", "tiger_guard"]) {
      mkdirSync(join(folder, name));
      writeFileSync(join(folder, name, "model"), Buffer.alloc(mb * 2 ** 20));
    }
    mock.timers.tick(1000);
    await settled();
    await during();
    release();
    await settled();
    mock.timers.tick(1000);
    await settled();
  } finally {
    release();
    mock.timers.reset();
    delete process.env.PATRONUS_MODEL_DIR;
    rmSync(folder, { recursive: true });
  }
}

/** `value` with every placeholder's random letters as `x`. */
export const same = <T>(value: T): T => JSON.parse(JSON.stringify(value).replace(/_[b-z]{4}\]/g, "_x]"));
