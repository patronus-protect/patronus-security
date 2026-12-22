// SPDX-License-Identifier: MIT
// Privacy with the real native Ark Core; it needs no model download.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { PatronusPrivacyProcessor } from '../src/index.ts';

test('masks personal data and secrets with Ark Core', () => {
  const messages = [{ role: 'user', content: { parts: [{ type: 'text', text: 'Mail jane.doe@example.com, password=hunter22' }] } }];
  const [checked] = new PatronusPrivacyProcessor().processInput({ messages, abort: () => assert.fail() } as any);
  assert.equal((checked.content.parts[0] as { text: string }).text, 'Mail [EMAIL], password=[CREDENTIAL]');
});
