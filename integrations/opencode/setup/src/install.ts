// SPDX-License-Identifier: MIT
// OpenCode runs on without a plugin that it cannot install, and says so only in its log.
import { execFile } from "node:child_process";
import { tmpdir } from "node:os";
import { promisify } from "node:util";

/** Those of the packages `specs` that npm cannot download now. npm can list a version whose file it does not serve. */
export async function notInstallable(specs: readonly string[]): Promise<string[]> {
  // npm is a .cmd file on Windows, which needs a shell, and that the quotes.
  const shell = process.platform === "win32";
  const downloads = await Promise.allSettled(specs.map((spec) =>
    promisify(execFile)("npm", ["pack", "--dry-run", "--ignore-scripts", "--prefer-online", shell ? `"${spec}"` : spec], { cwd: tmpdir(), shell })));
  return specs.filter((_, i) => downloads[i].status === "rejected");
}
