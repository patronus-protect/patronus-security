// SPDX-License-Identifier: MIT
// The Patronus plugins in OpenCode's global configuration, which may hold comments and other plugins; both stay.
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

import { applyEdits, modify, parse, type ParseError } from "jsonc-parser";

import type { Check } from "./shared/agent.ts";
import { DEFAULTS } from "./shared/guard.ts";
import type { Setup } from "./shared/setup.ts";

/** In this order, Security and Moderation read a text before Privacy masks it. */
const PACKAGES = {
  security: "@patronus-protect/opencode-security-prompt-injection",
  moderation: "@patronus-protect/opencode-moderation",
  privacy: "@patronus-protect/opencode-privacy-pii-redaction",
} as const;

type Options = Record<string, unknown>;

/** The file OpenCode reads; `opencode.json` where there is none yet. */
export function configPath(): string {
  const folder = join(process.env.XDG_CONFIG_HOME || join(homedir(), ".config"), "opencode");
  return ["opencode.jsonc", "opencode.json"].map((name) => join(folder, name)).find((path) => existsSync(path)) ?? join(folder, "opencode.json");
}

/** An entry as OpenCode 1 (`[package, options]`) or 2 (`{ package, options }`) spells it, or only the package. */
function read(entry: any): { spec: string; options: Options } {
  const [spec, options] = Array.isArray(entry) ? entry : typeof entry === "string" ? [entry] : [entry?.package, entry?.options];
  return { spec: String(spec), options: options ?? {} };
}

/**
 * `text` with the chosen plugins for OpenCode `version`, their packages, and the options each of them then has. Options
 * the setup does not ask for stay, and so does a pinned version.
 */
export function configure(text: string, version: 1 | 2, { checks, settings }: Setup): { text: string; packages: string[]; options: Partial<Record<Check, Options>> } {
  const errors: ParseError[] = [];
  const config = parse(text || "{}", errors, { allowTrailingComma: true });
  const key = version === 1 ? "plugin" : "plugins";
  const entries = config?.[key] ?? [];
  if (errors.length || typeof config !== "object" || Array.isArray(config) || !Array.isArray(entries)) throw new Error("it is not a configuration of OpenCode");
  const named = (entry: unknown, name: string) => [name, `${name}@`].some((start, i) => i ? read(entry).spec.startsWith(start) : read(entry).spec === start);
  const names = Object.values(PACKAGES);
  const result: Partial<Record<Check, Options>> = {};
  const ours = (["security", "moderation", "privacy"] as const).filter((check) => checks.includes(check)).map((check) => {
    const { spec, options } = read(entries.find((entry) => named(entry, PACKAGES[check])) ?? PACKAGES[check]);
    const all: Options = { ...options };
    for (const [name, value] of Object.entries(settings[check] ?? {})) {
      if (value === DEFAULTS[name as keyof typeof DEFAULTS]) delete all[name];
      else all[name] = value;
    }
    result[check] = all;
    // OpenCode 1 installs a package without a tag twice, and a short run can end in the middle of the second copy.
    const tagged = spec === PACKAGES[check] ? `${spec}@latest` : spec;
    if (!Object.keys(all).length) return tagged;
    return version === 1 ? [tagged, all] : { package: tagged, options: all };
  });
  const others = entries.filter((entry) => !names.some((name) => named(entry, name)));
  const edits = modify(text || "{}\n", [key], [...others, ...ours], { formattingOptions: { insertSpaces: true, tabSize: 2 } });
  return { text: applyEdits(text || "{}\n", edits), packages: ours.map((entry) => read(entry).spec), options: result };
}
