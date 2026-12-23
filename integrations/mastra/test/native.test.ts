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

test('a card number in a numeric field of a tool result is masked, not an error', () => {
  const results: unknown[] = [];
  const messageList = { updateToolInvocation: (part: any) => results.push(part.toolInvocation.result) };
  new PatronusPrivacyProcessor().processToolResult({ result: { card: 4532015112830366 }, messageList, abort: () => assert.fail() } as any);
  assert.equal(results.length, 1);
  assert.doesNotMatch(JSON.stringify(results), /4532015112830366/);
});
