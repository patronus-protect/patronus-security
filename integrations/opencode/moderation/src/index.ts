// SPDX-License-Identifier: MIT
// Patronus Moderation for OpenCode: withholds toxic or harmful user messages and answers.
import { checkAnswer1, checkMessage1, checkMessages2, plugin } from "./shared/opencode.ts";

export default plugin("moderation",
  (patronus) => ({ "chat.message": checkMessage1(patronus), "experimental.text.complete": checkAnswer1(patronus) }),
  (patronus, context) => checkMessages2(patronus, context, true));
