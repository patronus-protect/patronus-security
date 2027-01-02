// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { notInstallable } from "../src/install.ts";

test("a plugin that npm lists but does not serve is found, as OpenCode would run without it", async (t) => {
  const folder = mkdtempSync(join(tmpdir(), "opencode-setup-npm-"));
  mkdirSync(join(folder, "package"));
  writeFileSync(join(folder, "package", "package.json"), JSON.stringify({ name: "served", version: "1.0.0" }));
  execFileSync("tar", ["czf", "served.tgz", "package"], { cwd: folder });
  const registry = createServer(({ url, headers }, response) => {
    if (url === "/served.tgz") return response.end(readFileSync(join(folder, "served.tgz")));
    const name = url!.slice(1);
    if (!["served", "listed"].includes(name)) return response.writeHead(404).end("{}");
    const version = { name, version: "1.0.0", dist: { tarball: `http://${headers.host}/${name}.tgz` } };
    response.end(JSON.stringify({ name, "dist-tags": { latest: "1.0.0" }, versions: { "1.0.0": version } }));
  });
  await new Promise<void>((resolve) => registry.listen(0, "127.0.0.1", resolve));
  t.after(() => registry.close());
  const env = { npm_config_registry: `http://127.0.0.1:${(registry.address() as AddressInfo).port}/`, npm_config_cache: join(folder, "cache") };
  const before = Object.keys(env).map((name) => [name, process.env[name]] as const);
  Object.assign(process.env, env);
  t.after(() => before.forEach(([name, value]) => value === undefined ? delete process.env[name] : process.env[name] = value));

  assert.deepEqual(await notInstallable(["served@latest", "served@1.0.0"]), []);
  assert.deepEqual(await notInstallable(["served@latest", "listed@latest", "served@2.0.0"]), ["listed@latest", "served@2.0.0"]);
});
