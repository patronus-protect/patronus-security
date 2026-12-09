// SPDX-License-Identifier: MIT
// Patronus Guard for LM Studio: one prediction loop handler that checks what the model reads and writes.
import { createConfigSchematics, type PluginContext } from "@lmstudio/sdk";
import { resolve } from "node:path";

import { DEFAULTS, Guard } from "./guard.ts";
import { confirmationSettings, guardedPrediction } from "./handler.ts";

/** Switches per chat. */
export const chatConfig = createConfigSchematics()
  .field("privacy", "boolean", {
    displayName: "Privacy",
    subtitle: "Mask personal data and secrets before the model reads them, and in the answer",
  }, DEFAULTS.privacy)
  .field("security", "boolean", {
    displayName: "Security",
    subtitle: "Block prompt attacks in your messages and in tool results",
  }, DEFAULTS.security)
  .field("moderation", "boolean", {
    displayName: "Moderation",
    subtitle: "Block toxic or harmful messages and answers",
  }, DEFAULTS.moderation)
  .field("shell", "boolean", {
    displayName: "Shell commands",
    subtitle: "Block dangerous commands before a tool runs them",
  }, DEFAULTS.shell)
  .build();

/** Settings for every chat. */
export const globalConfig = createConfigSchematics()
  .field("wolf", "boolean", {
    displayName: "Wolf Defender",
    subtitle: "Check likely prompt injections a second time with Wolf Defender Edge (about 125 MB)",
  }, DEFAULTS.wolf)
  .field("tigerGuard", "boolean", {
    displayName: "Tiger Guard",
    subtitle: "Check likely toxic or harmful text a second time with Tiger Guard (about 310 MB)",
  }, DEFAULTS.tigerGuard)
  .field("download", "boolean", {
    displayName: "Download models",
    subtitle: "Off: never download; a missing model is an error",
  }, DEFAULTS.download)
  .field("modelDir", "string", {
    displayName: "Model folder",
    subtitle: "Where the models are stored; empty: Patronus' default folder",
  }, DEFAULTS.modelDir)
  .field("cwd", "string", {
    displayName: "Project folder",
    subtitle: "The folder your tools run shell commands in",
  }, DEFAULTS.cwd)
  .build();

export async function main(context: PluginContext): Promise<void> {
  // LM Studio runs the plugin in <LM Studio folder>/extensions/plugins/<owner>/<name>.
  const skips = confirmationSettings(resolve(process.cwd(), "../../../../settings.json"));
  context.withConfigSchematics(chatConfig);
  context.withGlobalConfigSchematics(globalConfig);
  context.withPredictionLoopHandler(async (ctl) => {
    const chat = ctl.getPluginConfig(chatConfig);
    const global = ctl.getGlobalPluginConfig(globalConfig);
    const guard = new Guard({
      privacy: chat.get("privacy"), security: chat.get("security"), moderation: chat.get("moderation"),
      shell: chat.get("shell"), wolf: global.get("wolf"), tigerGuard: global.get("tigerGuard"),
      download: global.get("download"), modelDir: global.get("modelDir"), cwd: global.get("cwd"),
    });
    await guardedPrediction(ctl, guard, skips);
  });
}
