// SPDX-License-Identifier: MIT
// Copies the shared code into a package's src/shared: `node ../common/bundle.mjs` in the package.
// Runs before its tests and when it is packed, so the published package carries its own copy.
import { cpSync, mkdirSync } from "node:fs";

const here = new URL(".", import.meta.url);
mkdirSync("src/shared", { recursive: true });
cpSync(new URL("patronus.ts", here), "src/shared/patronus.ts");
cpSync(new URL("../../lm-studio/guard/src/guard.ts", here), "src/shared/guard.ts");
