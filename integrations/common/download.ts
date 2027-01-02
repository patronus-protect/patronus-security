// SPDX-License-Identifier: MIT
// What a check downloads on its first start, and how far that is. Ark Core does not report it, so this looks at
// the size of the model folders. It is for display only; nothing waits for it.
import { readdirSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";

import type { Settings } from "./guard.ts";

/** Ark Core's default model folder (`default_cache_root`). */
function defaultFolder(): string {
  const { LOCALAPPDATA = "", XDG_CACHE_HOME = "" } = process.env;
  const cache = process.platform === "win32" ? LOCALAPPDATA
    : process.platform === "darwin" ? join(homedir(), "Library/Caches")
    : isAbsolute(XDG_CACHE_HOME) ? XDG_CACHE_HOME : join(homedir(), ".cache");
  return join(cache, "patronus_ark");
}

/** The folders a check fills below the model folder, each with its size in MB (Ark Core 0.2.3). */
function folders(settings: Settings): Record<string, number> {
  const { security, moderation, shell, wolf, tigerGuard, privacy, dynamicLabels } = settings;
  return {
    ...(shell ? { shell_command: 4 } : {}),
    ...(security && wolf && settings.securityClasses.includes("injection") ? { wolf: 83, "shared/tokenizer": 42, routing: 16 } : {}),
    ...(moderation && tigerGuard ? { tiger_guard: 272 } : {}),
    ...(privacy && dynamicLabels.length ? { dynamic_pii: 314 } : {}),
  };
}

/** How many MB the models of a check are. */
export const downloadSize = (settings: Settings): number => Object.values(folders(settings)).reduce((sum, mb) => sum + mb, 0);

/** The size of a folder in MB; files may come and go while it is read. */
function sizeOf(folder: string): number {
  try {
    return readdirSync(folder, { recursive: true, withFileTypes: true }).filter((file) => file.isFile())
      .reduce((sum, file) => sum + (statSync(join(file.parentPath, file.name), { throwIfNoEntry: false })?.size ?? 0), 0) / 2 ** 20;
  } catch {
    return 0;
  }
}

/**
 * Calls `tell` once a second with how many of the MB are there, from when the folders grow: models that are there
 * already stay silent. The function it returns ends this, and answers whether anything was told.
 */
export function watchDownload(settings: Settings, tell: (done: number, total: number) => void, everyMs = 1000): () => boolean {
  const total = downloadSize(settings);
  const done = () => Object.keys(folders(settings)).reduce((sum, name) => sum + sizeOf(join(settings.modelDir || defaultFolder(), name)), 0);
  const before = done();
  let told = false;
  const timer = setInterval(() => {
    const now = done();
    // At the end Ark Core holds a second copy of a model for a moment.
    if (told ||= now > before) tell(Math.min(Math.round(now), total), total);
  }, everyMs);
  timer.unref();
  return () => (clearInterval(timer), told);
}
