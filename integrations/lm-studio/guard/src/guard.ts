// SPDX-License-Identifier: MIT
// What Patronus Guard checks, without LM Studio: one scanner per check, built once per configuration.
import { Scanner, redact } from "@patronus-protect/ark-core";

export interface Settings {
  privacy: boolean;
  security: boolean;
  moderation: boolean;
  shell: boolean;
  /** Check Wolf Defender Edge a second time on likely injections. */
  wolf: boolean;
  /** Check Tiger Guard a second time on likely toxic or harmful text. */
  tigerGuard: boolean;
  /** Where models are stored; empty: Ark Core's default folder. */
  modelDir: string;
  /** `false`: never download, fail when a model is missing. */
  download: boolean;
  /** The folder tools run shell commands in, so Cat can tell the project from the rest. */
  cwd: string;
}

export const DEFAULTS: Settings = {
  privacy: true, security: true, moderation: true, shell: true, wolf: true, tigerGuard: true,
  modelDir: "", download: true, cwd: "",
};

/** A text after a check: `text` is what may pass on, `found` what made it change. */
export interface Checked {
  text: string;
  found: string[];
  /** The whole text was withheld (security or moderation); otherwise only findings were masked. */
  blocked: boolean;
}

interface Report {
  native: { evidence_spans: { label: string }[] }[];
  decision?: { module: string; outcome: string }[];
}

const SECURITY = ["injection", "jailbreak", "prompt_extraction", "tool_poisoning"];
const MODERATION = ["toxic_language", "harmful_content"];
const L1_MODEL: Record<string, string> = { injection: "instruction_injection" };
// Scanners of the whole plugin process, one per configuration: chats with other switches share them.
const scanners = new Map<string, Scanner>();

export class Guard {
  readonly settings: Settings;

  constructor(settings: Partial<Settings> = {}) {
    this.settings = { ...DEFAULTS, ...settings };
  }

  private models(): object {
    return { download: this.settings.download ? "missing" : "never",
      ...(this.settings.modelDir ? { cache_root: this.settings.modelDir } : {}) };
  }

  /** The scanner of one check; built on first use (loading its models), then shared. */
  private scanner(name: "privacy" | "security" | "moderation" | "shell"): Scanner {
    const config = this.config(name);
    const key = JSON.stringify(config);
    let scanner = scanners.get(key);
    if (!scanner) {
      scanner = new Scanner(config);
      scanners.set(key, scanner);
    }
    return scanner;
  }

  private config(name: string): object {
    const modules = (classes: string[]) =>
      Object.fromEntries(classes.map((c) => [c, { l1_model: { builtin: L1_MODEL[c] ?? c } }]));
    switch (name) {
      case "privacy":
        return { categories: ["pii", "dlp"] };
      case "security":
        return { categories: SECURITY, cascade: { modules: modules(SECURITY) }, ...this.models(),
          ...(this.settings.wolf
            ? { max_level: "l3", wolf: { model: "edge" }, download_categories: ["injection"] } : {}) };
      case "moderation":
        return { categories: MODERATION, cascade: { modules: modules(MODERATION) }, ...this.models(),
          ...(this.settings.tigerGuard
            ? { max_level: "l3", tiger_guard: {}, download_categories: MODERATION } : {}) };
      default:
        // Core accepts a shell scanner only together with a text category; pii is the cheapest.
        return { categories: ["pii"], shell: {}, download_categories: ["shell_command"], ...this.models() };
    }
  }

  private detected(name: "security" | "moderation", text: string): string[] {
    const report: Report = this.scanner(name).scan(text);
    return [...new Set((report.decision ?? []).filter((d) => d.outcome === "detected").map((d) => d.module))].sort();
  }

  private masked(text: string): Checked {
    const report: Report = this.scanner("privacy").scan(text);
    const found = [...new Set(report.native.flatMap((r) => r.evidence_spans.map((s) => s.label)))].sort();
    return { text: found.length ? redact(text, report) : text, found, blocked: false };
  }

  /** Withhold the text if a check finds something, else mask its personal data and secrets. */
  private check(text: string, checks: ("security" | "moderation")[], privacy: boolean): Checked {
    for (const name of checks) {
      if (!this.settings[name]) continue;
      const found = this.detected(name, text);
      if (found.length) return { text, found, blocked: true };
    }
    return privacy && this.settings.privacy ? this.masked(text) : { text, found: [], blocked: false };
  }

  /** A user message, before the model reads it. */
  input(text: string): Checked {
    return this.check(text, ["security", "moderation"], true);
  }

  /** A tool result, before the model reads it. Moderation is for what people write, not for tools. */
  toolResult(text: string): Checked {
    return this.check(text, ["security"], true);
  }

  /** The model's answer, before the user reads it. */
  answer(text: string): Checked {
    return this.check(text, ["moderation"], true);
  }

  /**
   * What blocks a shell command: the policies that fired, else Cat's model alone; none if it may run.
   * Cat's `ask` counts as a block. `prior` holds the `facts` of the commands that already ran in this
   * session, oldest first, so a download and its execution in two calls are seen together; `facts`
   * are this command's, for the next one if it runs.
   */
  command(command: string, prior: object[] = []): { policies: string[]; facts?: object } {
    if (!this.settings.shell) return { policies: [] };
    const verdict: { decision: string; policies: { id: string }[]; model: { id: string }; facts: object } =
      this.scanner("shell").shellVerdict(command, {
        ...(this.settings.cwd ? { cwd: this.settings.cwd } : {}), priorFacts: prior, withFacts: true,
      });
    if (verdict.decision === "allow") return { policies: [], facts: verdict.facts };
    const policies = verdict.policies.map((p) => p.id);
    return { policies: policies.length ? policies : [verdict.model.id], facts: verdict.facts };
  }
}
