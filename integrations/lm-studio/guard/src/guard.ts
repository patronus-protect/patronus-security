// SPDX-License-Identifier: MIT
// What Patronus Guard checks, without LM Studio: one scanner per check, built once per configuration.

import { Scanner, extractFile, redact, setMaxConcurrentScans, undecodableNote } from "@patronus-protect/ark-core";

export interface Settings {
  privacy: boolean;
  security: boolean;
  moderation: boolean;
  shell: boolean;
  /** Check Wolf Defender Edge a second time on likely injections. */
  wolf: boolean;
  /**
   * The cuts of the injection model in front of Wolf Edge, used only with `wolf` and `injection` on:
   * `fast` hands Wolf the fewest texts, `wolf` most of them (see Ark Core's `L1Cuts`).
   */
  injectionCuts: InjectionCuts;
  /**
   * What happens to a tool result with a prompt attack: `block` removes it, `narrow` only the attack, at the
   * cost of further scans (see Ark Core's `Scanner.narrow`), or all of it where that is not possible.
   */
  toolResults: ToolResults;
  /** Check Tiger Guard a second time on likely toxic or harmful text. */
  tigerGuard: boolean;
  /**
   * ONNX threads per model run (Ark Core's `onnx_runtime.intra_threads`), a positive whole number;
   * unset: Ark Core's default, one. ark-api runs 2.
   */
  onnxThreads?: number;
  /** Wolf Defender and Tiger Guard read the windows of a long text side by side; unset: one after the other. */
  parallelWindows?: boolean;
  /**
   * How many texts are scanned at once in this process, a positive whole number; unset: 2. From 2 on, one
   * place is kept for short texts; with 1, they wait behind long ones. Shell commands never wait. Each long
   * text that Wolf Defender reads at the same time as others needs about 690 MB more.
   */
  maxScans?: number;
  /** Where models are stored; empty: Ark Core's default folder. */
  modelDir: string;
  /** `false`: never download, fail when a model is missing. */
  download: boolean;
  /** The folder tools run shell commands in, so Cat can tell the project from the rest. */
  cwd: string;
  /** What Privacy masks: `pii` (personal data) and `dlp` (secrets). */
  privacyCategories: PrivacyCategory[];
  /**
   * What Privacy also masks, in the user's words, such as `person` or `street address`: mGLiNERx finds it
   * (Ark Core's `dynamic_pii`). Empty: mGLiNERx is neither downloaded nor loaded.
   */
  dynamicLabels: string[];
  /** The mGLiNERx experts to load, `A` to `I` and `K`; empty: its general model alone. */
  dynamicExperts: string[];
  /** The lowest score that counts, 0 to 1; unset: Ark Core's default. */
  dynamicThreshold?: number;
  /** The lowest score per label, in place of `dynamicThreshold`. */
  dynamicLabelThresholds: Record<string, number>;
  /** The attack classes Security blocks. */
  securityClasses: SecurityClass[];
  /** The classes Moderation blocks. */
  moderationClasses: ModerationClass[];
  /** What a masked finding becomes; `{label}` stands for its kind, e.g. `EMAIL`. */
  replacement: string;
  /**
   * Ark Core configuration keys laid over each check's configuration, as a JSON object with a key per
   * check (`privacy`, `security`, `moderation`, `shell`); see `mergeConfig`. Empty: none.
   */
  scannerConfig: string;
}

export const PRIVACY_CATEGORIES = ["pii", "dlp"] as const;
export const SECURITY_CLASSES = ["injection", "jailbreak", "prompt_extraction", "tool_poisoning", "exfiltration"] as const;
export const MODERATION_CLASSES = ["toxic_language", "harmful_content"] as const;
export const INJECTION_CUTS = ["fast", "wolf", "wolf_hard"] as const;
export const TOOL_RESULTS = ["block", "narrow"] as const;
export type PrivacyCategory = (typeof PRIVACY_CATEGORIES)[number];
export type SecurityClass = (typeof SECURITY_CLASSES)[number];
export type ModerationClass = (typeof MODERATION_CLASSES)[number];
export type InjectionCuts = (typeof INJECTION_CUTS)[number];
export type ToolResults = (typeof TOOL_RESULTS)[number];
const CHECKS = ["privacy", "security", "moderation", "shell"] as const;
type Check = (typeof CHECKS)[number];
/** Cat's decision on a shell command. */
export type ShellDecision = "allow" | "ask" | "block";
/** Cat's decision with what made it; see `Guard.command`. */
export interface Verdict { decision: ShellDecision; policies: string[]; facts?: object; score?: number }

export const DEFAULTS: Settings = {
  privacy: true, security: true, moderation: true, shell: true, wolf: true, injectionCuts: "fast", toolResults: "block", tigerGuard: true,
  modelDir: "", download: true, cwd: "",
  privacyCategories: [...PRIVACY_CATEGORIES],
  dynamicLabels: [], dynamicExperts: [], dynamicLabelThresholds: {},
  // Exfiltration is off by default, as in Ark Core's presets: its model reports ordinary messages with an address too often.
  securityClasses: SECURITY_CLASSES.filter((c) => c !== "exfiltration"),
  moderationClasses: [...MODERATION_CLASSES],
  replacement: "[{label}]",
  scannerConfig: "",
};

type Config = Record<string, unknown>;
const isObject = (value: unknown): value is Config =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/**
 * `config` with `overrides` laid over it, as `merge_config` of Ark Core's Python presets: an object
 * merges key by key into the object it replaces, `null` removes the key, any other value replaces it.
 * Neither argument is changed.
 */
export function mergeConfig(config: Config, overrides: Config = {}): Config {
  const merged: Config = { ...config };
  for (const [key, value] of Object.entries(overrides)) {
    const current = merged[key];
    if (value === null) delete merged[key];
    else if (isObject(value) && isObject(current)) merged[key] = mergeConfig(current, value);
    else merged[key] = value;
  }
  return merged;
}

/** The `scannerConfig` setting as overrides per check, or why it cannot be used (then there are none). */
export function parseScannerConfig(text: string): { overrides: Partial<Record<Check, Config>>; error?: string } {
  if (!text.trim()) return { overrides: {} };
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    return { overrides: {}, error: `it is not valid JSON (${(error as Error).message})` };
  }
  if (!isObject(parsed)) return { overrides: {}, error: "it is not a JSON object" };
  for (const [key, value] of Object.entries(parsed)) {
    if (!(CHECKS as readonly string[]).includes(key)) {
      return { overrides: {}, error: `"${key}" is not a check; use ${CHECKS.join(", ")}` };
    }
    if (!isObject(value)) return { overrides: {}, error: `"${key}" is not a JSON object of Ark Core configuration keys` };
  }
  return { overrides: parsed as Partial<Record<Check, Config>> };
}

/** `dynamicThreshold` from a number or a text; `undefined` when it is not set. */
export function parseThreshold(value: unknown): number | undefined {
  if (value === undefined || value === null || value === "") return undefined;
  const score = typeof value === "number" || (typeof value === "string" && value.trim()) ? Number(value) : NaN;
  if (Number.isNaN(score)) throw new Error(`the lowest score "${String(value)}" is not a number from 0 to 1`);
  return score;
}

/** `person=0.7` entries as `dynamicLabelThresholds`, for settings that take text only. */
export function parseLabelThresholds(entries: readonly string[]): Record<string, number> {
  return Object.fromEntries(entries.map((entry) => {
    const [, label, score] = /^\s*(.*\S)\s*=\s*([\d.]+)\s*$/.exec(entry) ?? [];
    if (!label || Number.isNaN(Number(score))) throw new Error(`"${entry}" is not a label with its lowest score, such as person=0.7`);
    return [label, Number(score)];
  }));
}

/** A text after a check: `text` is what may pass on, `found` what made it change. */
export interface Checked {
  text: string;
  found: string[];
  /** The whole text was withheld (security or moderation); otherwise only findings were masked. */
  blocked: boolean;
  /** Per class of a withheld text: the score, and the stage of Ark Core that gave it, as each has a scale of its own. */
  scores?: { category: string; score: number; decided_by: string }[];
  /** With `toolResults: "narrow"`: the withheld text without its attacks, masked, if only they could be removed. */
  rest?: string;
}

/**
 * A stretch of a text: plain, or a finding of Privacy with its kind and what found it: `pii`, `dlp`, or for
 * mGLiNERx the user's own label. Findings that overlap are one, so there can be several.
 */
export type Piece = string | { label: string; value: string; from: string[] };

interface Report {
  native: { category: string; evidence_spans: { label: string; start_byte: number; end_byte: number }[] }[];
  decision?: { module: string; outcome: string; score: number; decided_by: string }[];
}

const L1_MODEL: Record<string, string> = { injection: "instruction_injection" };
// One scan per core would be faster for many long texts at once, but could need gigabytes.
setMaxConcurrentScans(2);
// Scanners of the whole plugin process, one per configuration: chats with other switches share them.
const scanners = new Map<string, Promise<Scanner>>();

export class Guard {
  readonly settings: Settings;
  /** Why the `scannerConfig` setting is ignored; unset when it is used. */
  readonly configError?: string;
  private readonly overrides: Partial<Record<Check, Config>>;
  private readonly notify: (note: string) => void;

  /** `notify` gets a sentence for the user about each file that passes unchecked, such as an image. */
  constructor(settings: Partial<Settings> = {}, notify: (note: string) => void = console.warn) {
    this.notify = notify;
    this.settings = { ...DEFAULTS, ...settings };
    for (const name of ["onnxThreads", "maxScans"] as const) {
      const value = this.settings[name];
      if (value !== undefined && !(Number.isInteger(value) && value > 0)) throw new Error(`${name} must be a positive whole number, not ${value}`);
    }
    if (this.settings.maxScans) setMaxConcurrentScans(this.settings.maxScans);
    const { dynamicLabels, dynamicExperts, dynamicThreshold, dynamicLabelThresholds } = this.settings;
    // Ark Core would look for labels of its own then.
    if (!dynamicLabels.length && (dynamicExperts.length || dynamicThreshold !== undefined || Object.keys(dynamicLabelThresholds).length)) {
      throw new Error("dynamicExperts, dynamicThreshold and dynamicLabelThresholds need dynamicLabels: what to look for");
    }
    const { overrides, error } = parseScannerConfig(this.settings.scannerConfig);
    this.overrides = overrides;
    this.configError = error;
  }

  private models(): Config {
    const threads = this.settings.onnxThreads;
    return { download: this.settings.download ? "missing" : "never",
      ...(threads !== undefined ? { onnx_runtime: { intra_threads: threads } } : {}),
      ...(this.settings.modelDir ? { cache_root: this.settings.modelDir } : {}) };
  }

  /** Wolf's and Tiger Guard's `execution`: the windows of one text side by side, if `parallelWindows`. */
  private windows(): Config {
    return this.settings.parallelWindows ? { execution: { parallel_windows: true } } : {};
  }

  /** The scanner of one check; built on first use (loading its models), then shared. After an error the next use tries again. */
  private scanner(name: Check): Promise<Scanner> {
    const config = this.config(name);
    const key = JSON.stringify(config);
    let scanner = scanners.get(key);
    if (!scanner) {
      scanner = Scanner.load(config);
      scanners.set(key, scanner);
      scanner.catch(() => scanners.delete(key));
    }
    return scanner;
  }

  /** Build the scanners of the checks that are on, loading their models, so the first check does not wait. */
  async load(): Promise<void> {
    const checks = (["privacy", "security", "moderation"] as const).filter((name) => this.on(name));
    // Cat first: it loads fastest.
    await Promise.all([...(this.settings.shell ? ["shell" as const] : []), ...checks].map((name) => this.scanner(name)));
  }

  /** Whether a text check is on and has something to look for. */
  private on(name: "privacy" | "security" | "moderation"): boolean {
    const classes = { privacy: [...this.settings.privacyCategories, ...this.settings.dynamicLabels], security: this.settings.securityClasses,
      moderation: this.settings.moderationClasses }[name];
    return this.settings[name] && classes.length > 0;
  }

  /** The Core configuration of one check: its classes and models, with `scannerConfig` laid over it. */
  config(name: Check): Config {
    const { securityClasses: security, moderationClasses: moderation, injectionCuts: cuts } = this.settings;
    const wolf = this.settings.wolf && security.includes("injection");
    // Ark Core refuses `cuts` without Wolf, so a `scannerConfig` that switches Wolf off drops them.
    const laid = mergeConfig({ max_level: "l3", wolf: {} }, this.overrides.security);
    const inFront = wolf && (laid.max_level ?? "l3") === "l3" && "wolf" in laid && laid.l3 !== false;
    // In front of Wolf Edge, the injection model uses `injectionCuts`; without Wolf, its own cuts.
    const modules = (classes: readonly string[]) => Object.fromEntries(classes.map((c) =>
      [c, { l1_model: { builtin: L1_MODEL[c] ?? c, ...(c === "injection" && inFront ? { cuts } : {}) } }]));
    let config: Config;
    switch (name) {
      case "privacy":
        config = { categories: this.settings.privacyCategories, ...this.dynamicPii() };
        break;
      case "security":
        // Wolf Defender checks injections only. In front of it, Orca Sonar Commander tells the kind of each text (terminal
        // output, code, web page, ...), and the injection model reads it with its module for that kind.
        config = { categories: security, cascade: { modules: modules(security) }, ...this.models(),
          ...(inFront ? { routing: { enabled: true } } : {}),
          ...(wolf
            ? { max_level: "l3", wolf: { model: "edge", ...this.windows() }, download_categories: ["injection"] } : {}) };
        break;
      case "moderation":
        config = { categories: moderation, cascade: { modules: modules(moderation) }, ...this.models(),
          ...(this.settings.tigerGuard
            ? { max_level: "l3", tiger_guard: this.windows(), download_categories: moderation } : {}) };
        break;
      default:
        // Core accepts a shell scanner only together with a text category; pii is the cheapest.
        config = { categories: ["pii"], shell: {}, download_categories: ["shell_command"], ...this.models() };
    }
    return mergeConfig(config, this.overrides[name]);
  }

  /** The part of Privacy's configuration that runs mGLiNERx; nothing without labels. */
  private dynamicPii(): Config {
    const { privacyCategories, dynamicLabels: labels, dynamicExperts: experts, dynamicThreshold: threshold,
      dynamicLabelThresholds: label_thresholds } = this.settings;
    if (!labels.length) return {};
    return { categories: [...privacyCategories, "dynamic_pii"], ...this.models(),
      dynamic_pii: { labels, experts, label_thresholds, ...(threshold !== undefined ? { threshold } : {}) } };
  }

  private async detected(name: "security" | "moderation", text: string): Promise<NonNullable<Checked["scores"]>> {
    // A line break at the end alone can turn a short harmless text into a finding.
    const report: Report = await (await this.scanner(name)).scanAsync(text.trim());
    return (report.decision ?? []).filter((d) => d.outcome === "detected")
      .map(({ module: category, score, decided_by }) => ({ category, score, decided_by })).sort((a, b) => (a.category < b.category ? -1 : 1));
  }

  private async masked(text: string): Promise<Checked> {
    const report: Report = await (await this.scanner("privacy")).scanAsync(text);
    const found = [...new Set(report.native.flatMap((r) => r.evidence_spans.map((s) => s.label)))].sort();
    // Personal data, secrets and mGLiNERx's findings, also when scannerConfig added their category.
    const options = { replacement: this.settings.replacement };
    return { text: found.length ? redact(text, report, options) : text, found, blocked: false };
  }

  /** Withhold the text if a check finds something in it or in its files, else mask its personal data and secrets. */
  private async check(text: string, checks: ("security" | "moderation")[], privacy: boolean, files: Buffer[] = []): Promise<Checked> {
    const on = checks.filter((name) => this.on(name));
    const garbled = on.length ? undecodableNote(text) : null;
    const read = [garbled ? { note: garbled } : { text }, ...(on.length ? await Promise.all(files.map((file) => extractFile(file))) : [])];
    const texts = read.flatMap((file) => file.text || []);
    for (const name of on) {
      const scores = (await Promise.all(texts.map((part) => this.detected(name, part)))).flat();
      if (scores.length) return { text, found: [...new Set(scores.map((s) => s.category))], blocked: true, scores };
    }
    for (const note of new Set(read.flatMap((file) => file.note ?? []))) this.notify(note);
    return privacy && this.on("privacy") ? this.masked(text) : { text, found: [], blocked: false };
  }

  /**
   * `text` cut at its personal data and secrets, for a caller that needs the originals back later.
   * Findings that overlap are one, with the first one's kind, as in Ark Core's `redact`.
   */
  async pieces(text: string): Promise<Piece[]> {
    const report: Report = await (await this.scanner("privacy")).scanAsync(text);
    const spans = report.native.flatMap(({ category, evidence_spans }) => evidence_spans.map((s) =>
      ({ ...s, from: category === "dynamic-pii" ? s.label.toLowerCase() : category }))).sort((a, b) => a.start_byte - b.start_byte || b.end_byte - a.end_byte);
    const bytes = Buffer.from(text);
    const pieces: Piece[] = [];
    let end = 0;
    for (let i = 0; i < spans.length;) {
      const { label, start_byte: start, end_byte, from } = spans[i++];
      const found = new Set([from]);
      let stop = end_byte;
      for (; i < spans.length && spans[i].start_byte < stop; i++) {
        stop = Math.max(stop, spans[i].end_byte);
        found.add(spans[i].from);
      }
      pieces.push(bytes.toString("utf8", end, start), { label, value: bytes.toString("utf8", start, stop), from: [...found] });
      end = stop;
    }
    return [...pieces, bytes.toString("utf8", end)];
  }

  /** A user message, before the model reads it, with the files attached to it. Privacy cannot mask inside a file. */
  input(text: string, files?: Buffer[]): Promise<Checked> {
    return this.check(text, ["security", "moderation"], true, files);
  }

  /** A tool result, before the model reads it, with its files. Moderation is for what people write, not for tools. */
  async toolResult(text: string, files: Buffer[] = []): Promise<Checked> {
    const start = performance.now();
    const checked = await this.check(text, ["security"], true, files);
    const scanMs = Math.round(performance.now() - start);
    // Only attacks can be cut out, not what `scannerConfig` has Security look for as well, and only from text.
    if (this.settings.toolResults === "block" || !checked.blocked || files.length ||
      !checked.found.every((c) => (SECURITY_CLASSES as readonly string[]).includes(c))) return checked;
    const rest = (await (await this.scanner("security")).narrow(text, { classes: checked.found, scanMs }))?.text;
    return rest === undefined ? checked : { ...checked, rest: this.on("privacy") ? (await this.masked(rest)).text : rest };
  }

  /** The model's answer, before the user reads it. */
  answer(text: string): Promise<Checked> {
    return this.check(text, ["moderation"], true);
  }

  /**
   * Cat's decision on a shell command (`allow`, `ask` or `block`) and what made it: the policies that
   * fired, else Cat's model alone; none if it may run. LM Studio and Mastra count `ask` as a block.
   * `prior` holds the `facts` of the commands that already ran in this session, oldest first, so a
   * download and its execution in two calls are seen together; `facts` are this command's, for the
   * next one if it runs. `score` is Cat's for a command that is not allowed.
   */
  async command(command: string, prior: object[] = []): Promise<Verdict> {
    if (!this.settings.shell) return { decision: "allow", policies: [] };
    const verdict: { decision: ShellDecision; policies: { id: string }[]; model: { id: string }; facts: object; score: number } =
      (await this.scanner("shell")).shellVerdict(command, {
        ...(this.settings.cwd ? { cwd: this.settings.cwd } : {}), priorFacts: prior, withFacts: true,
      });
    const { decision, facts, score } = verdict;
    if (decision === "allow") return { decision, policies: [], facts };
    const policies = verdict.policies.map((p) => p.id);
    return { decision, policies: policies.length ? policies : [verdict.model.id], facts, score };
  }
}
