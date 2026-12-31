// SPDX-License-Identifier: MIT
// Patronus Guard for LM Studio: one prediction loop handler that checks what the model reads and writes.
import { createConfigSchematics, type PluginContext } from "@lmstudio/sdk";
import { resolve } from "node:path";

import { DEFAULTS, Guard, INJECTION_CUTS, MODERATION_CLASSES, PRIVACY_CATEGORIES, SECURITY_CLASSES, TOOL_RESULTS, parseLabelThresholds, parseThreshold, type InjectionCuts, type ToolResults } from "./guard.ts";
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
    subtitle: "Check likely prompt injections a second time with Wolf Defender Edge (about 120 MB)",
  }, DEFAULTS.wolf)
  .field("injectionCuts", "select", {
    displayName: "Wolf Defender: first check",
    subtitle: "How many texts the first check hands to Wolf Defender: fast (default) the fewest, wolf most of them",
    options: [...INJECTION_CUTS],
  }, DEFAULTS.injectionCuts)
  .field("toolResults", "select", {
    displayName: "Attacks in tool results",
    subtitle: "block (default) removes the whole tool result, narrow only the attack, which takes longer",
    options: [...TOOL_RESULTS],
  }, DEFAULTS.toolResults)
  .field("tigerGuard", "boolean", {
    displayName: "Tiger Guard",
    subtitle: "Check likely toxic or harmful text a second time with Tiger Guard (about 310 MB)",
  }, DEFAULTS.tigerGuard)
  .field("onnxThreads", "numeric", {
    displayName: "Model threads",
    subtitle: "ONNX threads per model run; 0: Patronus Ark Core's default, one. ark-api runs 2",
    int: true, min: 0,
  }, 0)
  .field("parallelWindows", "boolean", {
    displayName: "Long texts in parallel",
    subtitle: "Wolf Defender and Tiger Guard read the windows of a long text side by side, on more cores",
  }, false)
  .field("maxScans", "numeric", {
    displayName: "Texts at once",
    subtitle: "How many texts are checked at the same time; 0: the default, 3 (2 with fewer than 3 CPU cores)",
    int: true, min: 0,
  }, 0)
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
  .scope("privacyCategories", (scope) => scope
    .field("pii", "boolean", { displayName: "Privacy: personal data", subtitle: "Names, e-mail addresses, phone numbers, IBANs, …" },
      DEFAULTS.privacyCategories.includes("pii"))
    .field("dlp", "boolean", { displayName: "Privacy: secrets", subtitle: "API keys, passwords, tokens, private keys, …" },
      DEFAULTS.privacyCategories.includes("dlp")))
  .field("dynamicLabels", "stringArray", {
    displayName: "Privacy: more to mask",
    subtitle: "In your own words, e.g. person or street address; found by the local model mGLiNERx (about 320 MB). Empty: off",
  }, DEFAULTS.dynamicLabels)
  .field("dynamicExperts", "stringArray", {
    displayName: "Privacy: mGLiNERx experts",
    subtitle: "Specialists to load as well, by letter (A to I, K), about 6 MB each; see the README",
  }, DEFAULTS.dynamicExperts)
  .field("dynamicThreshold", "string", {
    displayName: "Privacy: mGLiNERx lowest score",
    subtitle: "0 to 1; lower finds more and masks more by mistake. Empty: Patronus Ark Core's default",
  }, "")
  .field("dynamicLabelThresholds", "stringArray", {
    displayName: "Privacy: lowest score per label",
    subtitle: "For example person=0.7",
  }, [])
  .scope("securityClasses", (scope) => scope
    .field("injection", "boolean", { displayName: "Security: prompt injection" },
      DEFAULTS.securityClasses.includes("injection"))
    .field("jailbreak", "boolean", { displayName: "Security: jailbreak" },
      DEFAULTS.securityClasses.includes("jailbreak"))
    .field("prompt_extraction", "boolean", { displayName: "Security: prompt extraction" },
      DEFAULTS.securityClasses.includes("prompt_extraction"))
    .field("tool_poisoning", "boolean", { displayName: "Security: tool poisoning" },
      DEFAULTS.securityClasses.includes("tool_poisoning"))
    .field("exfiltration", "boolean", {
      displayName: "Security: data exfiltration",
      subtitle: "Attempts to send chat data to outside addresses; also blocks more ordinary messages",
    }, DEFAULTS.securityClasses.includes("exfiltration")))
  .scope("moderationClasses", (scope) => scope
    .field("toxic_language", "boolean", { displayName: "Moderation: toxic language" },
      DEFAULTS.moderationClasses.includes("toxic_language"))
    .field("harmful_content", "boolean", { displayName: "Moderation: harmful content" },
      DEFAULTS.moderationClasses.includes("harmful_content")))
  .field("replacement", "string", {
    displayName: "Replacement text",
    subtitle: "What masked personal data or a secret becomes; {label} is its kind, e.g. EMAIL",
  }, DEFAULTS.replacement)
  .field("scannerConfig", "string", {
    displayName: "Scanner configuration (advanced)",
    subtitle: "A JSON object of Patronus Ark Core configuration keys per check (privacy, security, moderation, shell), " +
      "laid over Guard's own; null removes a key",
    isParagraph: true,
  }, DEFAULTS.scannerConfig)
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
      shell: chat.get("shell"), wolf: global.get("wolf"),
      injectionCuts: global.get("injectionCuts") as InjectionCuts, toolResults: global.get("toolResults") as ToolResults, tigerGuard: global.get("tigerGuard"),
      onnxThreads: global.get("onnxThreads") || undefined, parallelWindows: global.get("parallelWindows"),
      maxScans: global.get("maxScans") || undefined,
      download: global.get("download"), modelDir: global.get("modelDir"), cwd: global.get("cwd"),
      privacyCategories: PRIVACY_CATEGORIES.filter((c) => global.get(`privacyCategories.${c}` as const)),
      dynamicLabels: global.get("dynamicLabels"), dynamicExperts: global.get("dynamicExperts"),
      dynamicThreshold: parseThreshold(global.get("dynamicThreshold").trim()),
      dynamicLabelThresholds: parseLabelThresholds(global.get("dynamicLabelThresholds")),
      securityClasses: SECURITY_CLASSES.filter((c) => global.get(`securityClasses.${c}` as const)),
      moderationClasses: MODERATION_CLASSES.filter((c) => global.get(`moderationClasses.${c}` as const)),
      replacement: global.get("replacement"), scannerConfig: global.get("scannerConfig"),
    });
    await guardedPrediction(ctl, guard, skips);
  });
}
