// SPDX-License-Identifier: MIT
// Copies the shared code into a package's src/shared: `node ../../common/bundle.mjs [more files]` in the package.
// Runs before its tests and when it is packed, so the published package carries its own copy.
import { cpSync, mkdirSync } from "node:fs";
import { basename } from "node:path";

const here = (path) => new URL(path, import.meta.url);
mkdirSync("src/shared", { recursive: true });
for (const file of [here("agent.ts"), here("download.ts"), here("../lm-studio/guard/src/guard.ts")]) cpSync(file, `src/shared/${basename(file.pathname)}`);
for (const file of process.argv.slice(2)) cpSync(file, `src/shared/${basename(file)}`);
