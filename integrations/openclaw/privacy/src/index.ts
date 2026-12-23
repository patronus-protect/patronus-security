// SPDX-License-Identifier: MIT
// Patronus Privacy for OpenClaw: masks personal data and secrets in every request before the model reads it.
import { FILE_TOOLS, Masker, maskRequest } from "./shared/agent.ts";
import { LONG, plugin } from "./shared/openclaw.ts";

export default plugin("privacy", ({ run }, api) => {
  const masker = new Masker();
  // The finished request, for every provider and also for compaction. An error stops it.
  api.on("before_model_request", async ({ payload }) => ({
    payload: await run((guard) => masker.mask((mask) => maskRequest(payload, mask), guard.pieces), (note) => { throw new Error(note); }),
  }), LONG);
  api.on("before_tool_call", ({ toolName, params }) => {
    if (!FILE_TOOLS.includes(toolName)) return;
    try {
      return { params: masker.restore(params) };
    } catch (error) {
      return { block: true, blockReason: (error as Error).message };
    }
  });
});
