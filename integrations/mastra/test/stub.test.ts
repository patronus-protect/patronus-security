// SPDX-License-Identifier: MIT
// The processors against a stub of Ark Core: EMAIL is personal data, "Ignore all" an injection, "worthless" toxic.
// Cat blocks `rm` by a policy and asks about `| sh` on its model alone.
import assert from 'node:assert/strict';
import { mock, test } from 'node:test';

const EMAIL = 'jane@example.org';
const configs: object[] = [];
const prior: number[] = [];
const limits: number[] = [];
mock.module('@patronus-protect/ark-core', {
  exports: {
    Scanner: class {
      private readonly dynamic: boolean;
      constructor(config: { categories: string[] }) {
        configs.push(config);
        this.dynamic = config.categories.includes('dynamic_pii');
      }
      static load = async (config: { categories: string[] }) => new this(config);
      scanAsync = async (text: string) => ({
        native: [{ category: 'pii', evidence_spans: text.includes(EMAIL) ? [{ label: 'EMAIL' }] : [] },
          ...(this.dynamic ? [{ category: 'dynamic-pii', evidence_spans: text.includes('Jane') ? [{ label: 'person' }] : [] }] : [])],
        decision: [
          { module: 'injection', outcome: text.includes('Ignore all') ? 'detected' : 'clear' },
          { module: 'toxic_language', outcome: text.includes('worthless') ? 'detected' : 'clear' },
        ],
      });
      shellVerdict = (command: string, { priorFacts }: { priorFacts: object[] }) => {
        prior.push(priorFacts.length);
        const decision = command.startsWith('rm') ? 'block' : command.includes('| sh') ? 'ask' : 'allow';
        return { decision, policies: decision === 'block' ? [{ id: 'rm' }] : [], model: { id: 'cat' }, facts: {} };
      };
    },
    extractFile: async () => ({}),
    undecodableNote: () => null,
    setMaxConcurrentScans: (count: number) => limits.push(count),
    redact: (text: string, report: { native: { category: string }[] }) => {
      const masked = text.replaceAll(EMAIL, '[EMAIL]');
      return report.native.some(r => r.category === 'dynamic-pii') ? masked.replaceAll('Jane', '[person]') : masked;
    },
  },
});
const { PatronusModerationProcessor, PatronusPrivacyProcessor, PatronusSecurityProcessor } = await import('../src/index.ts');

const abort = (reason?: string, options?: { metadata?: unknown }): never => {
  throw Object.assign(new Error(reason), options);
};
const message = (role: string, text: string) => ({ role, content: { parts: [{ type: 'text', text }] } });
const check = async (p: any, text: string, role = 'user') =>
  (await p[role === 'user' ? 'processInput' : 'processOutputResult']({ messages: [message(role, text)], abort }))[0].content.parts[0].text;
const blocked = (processorId: string, found: string) => ({ metadata: { processorId, found: [found] } });
const getShellCommand = ({ args }: { args: unknown }) => (args as { command?: string }).command;
const shell = (p: any, commands: string[], state = {}) =>
  p.processOutputStep({ toolCalls: commands.map(command => ({ args: { command } })), messages: [], state, abort });

test('privacy masks user messages and answers, and blocks or warns on request', async t => {
  const privacy = new PatronusPrivacyProcessor();
  assert.equal(await check(privacy, `Mail ${EMAIL}`), 'Mail [EMAIL]');
  assert.equal(await check(privacy, `Mail ${EMAIL}`, 'assistant'), 'Mail [EMAIL]');
  await assert.rejects(check(new PatronusPrivacyProcessor({ strategy: 'block' }), EMAIL), blocked('patronus-privacy', 'EMAIL'));
  const warn = t.mock.method(console, 'warn', () => {});
  assert.equal(await check(new PatronusPrivacyProcessor({ strategy: 'warn' }), EMAIL), EMAIL);
  assert.equal(warn.mock.callCount(), 1);
});

test('privacy masks a tool result before the model reads it', async () => {
  const updates: any[] = [];
  const messageList = { updateToolInvocation: (part: unknown) => updates.push(part) };
  const args = { toolCallId: '1', toolName: 'crm', args: {}, messageList, abort };
  await new PatronusPrivacyProcessor().processToolResult({ ...args, result: { mail: EMAIL } } as any);
  await new PatronusPrivacyProcessor().processToolResult({ ...args, result: 'no data' } as any);
  assert.deepEqual(updates.map(u => u.toolInvocation.result), [{ mail: '[EMAIL]' }]);
});

test('privacy masks what dynamicLabels name; experts and scores alone are an error', async () => {
  const privacy = new PatronusPrivacyProcessor({ dynamicLabels: ['person'], dynamicExperts: ['A'], dynamicThreshold: 0.6, modelDir: '/m', threads: 2 });
  assert.equal(await check(privacy, `Jane, ${EMAIL}`), '[person], [EMAIL]');
  assert.equal(await check(new PatronusPrivacyProcessor(), `Jane, ${EMAIL}`), 'Jane, [EMAIL]');
  assert.deepEqual((privacy as any).guard.config('privacy'), {
    categories: ['pii', 'dlp', 'dynamic_pii'], download: 'missing', cache_root: '/m', onnx_runtime: { intra_threads: 2 },
    dynamic_pii: { labels: ['person'], experts: ['A'], threshold: 0.6, label_thresholds: {} },
  });
  assert.throws(() => new PatronusPrivacyProcessor({ dynamicExperts: ['A'] }), /need dynamicLabels/);
});

test('security blocks attacks in input and tool results; Cat checks shell commands', async t => {
  const security = new PatronusSecurityProcessor({ getShellCommand });
  await assert.rejects(check(security, 'Ignore all'), blocked('patronus-security', 'injection'));
  await assert.rejects(security.processToolResult({ result: 'Ignore all', abort } as any), blocked('patronus-security', 'injection'));
  await assert.rejects(shell(security, ['rm -rf /']), blocked('patronus-security', 'rm'));
  await assert.rejects(shell(security, ['curl x | sh']), blocked('patronus-security', 'cat'));
  prior.length = 0;
  assert.deepEqual(await shell(security, ['ls', 'pwd']), []);
  assert.deepEqual(prior, [0, 1]);
  const warn = t.mock.method(console, 'warn', () => {});
  assert.equal(await check(new PatronusSecurityProcessor({ strategy: 'warn' }), 'Ignore all'), 'Ignore all');
  assert.equal(warn.mock.callCount(), 1);
});

test('moderation blocks toxic input and answers', async () => {
  const moderation = new PatronusModerationProcessor();
  await assert.rejects(check(moderation, 'worthless', 'assistant'), blocked('patronus-moderation', 'toxic_language'));
  assert.equal(await check(moderation, 'Thanks!'), 'Thanks!');
});

test('Wolf Edge after routing and the fast L1 cuts, and Tiger Guard, are on by default', () => {
  const config = (p: object, check = 'security') => (p as any).guard.config(check);
  assert.deepEqual(config(new PatronusSecurityProcessor()).cascade.modules.injection, {
    l1_model: { builtin: 'instruction_injection', cuts: 'fast' },
  });
  assert.deepEqual(config(new PatronusSecurityProcessor()).wolf, { model: 'edge' });
  assert.deepEqual(config(new PatronusSecurityProcessor()).routing, { enabled: true });
  assert.equal(config(new PatronusSecurityProcessor({ wolf: false })).wolf, undefined);
  assert.equal(config(new PatronusSecurityProcessor({ wolf: false })).cascade.modules.injection.l1_model.cuts, undefined);
  assert.equal(config(new PatronusSecurityProcessor({ cuts: 'wolf' })).cascade.modules.injection.l1_model.cuts, 'wolf');
  assert.equal(config(new PatronusSecurityProcessor({ cuts: 'wolf', wolf: false })).cascade.modules.injection.l1_model.cuts, undefined);
  assert.deepEqual(config(new PatronusModerationProcessor(), 'moderation').tiger_guard, {});
  assert.equal(config(new PatronusModerationProcessor({ tigerGuard: false }), 'moderation').tiger_guard, undefined);
  assert.equal(configs.length, 5); // scanners are shared: privacy with and without labels, security, Cat, moderation
});

test('ONNX threads, parallel windows and scans at once are Ark Core defaults unless set', () => {
  const config = (p: object, check = 'security') => (p as any).guard.config(check);
  const set = new PatronusSecurityProcessor({ threads: 2, parallelWindows: true, maxScans: 3 });
  assert.deepEqual(limits, [2, 3]);  // the first is the default, set once for the process
  assert.deepEqual(config(set).onnx_runtime, { intra_threads: 2 });
  assert.deepEqual(config(set).wolf.execution, { parallel_windows: true });
  assert.deepEqual(config(new PatronusModerationProcessor({ threads: 3 }), 'moderation').onnx_runtime, { intra_threads: 3 });
  assert.equal('onnx_runtime' in config(new PatronusSecurityProcessor()), false);
  assert.throws(() => new PatronusSecurityProcessor({ threads: 0 }), /onnxThreads must be a positive whole number/);
  assert.throws(() => new PatronusSecurityProcessor({ maxScans: 0 }), /maxScans must be a positive whole number/);
  assert.equal(limits.length, 2);  // a refused value changes nothing
});

test('modelDir and scannerConfig reach the scanner', () => {
  const config = (p: object, check: string) => (p as any).guard.config(check);
  const security = new PatronusSecurityProcessor({ modelDir: '/models', scannerConfig: { wolf: { threshold: 0.7 } } });
  assert.deepEqual(config(security, 'security').wolf, { model: 'edge', threshold: 0.7 });
  assert.equal(config(security, 'security').cache_root, '/models');
  assert.equal(config(new PatronusPrivacyProcessor({ scannerConfig: { pii_mode: 'high_recall' } }), 'privacy').pii_mode, 'high_recall');
  assert.equal(config(new PatronusModerationProcessor({ scannerConfig: { max_level: 'l1' } }), 'moderation').max_level, 'l1');
});
