// SPDX-License-Identifier: MIT
// Mastra processors that check messages, tool results and shell commands locally with Patronus Ark Core.
// The checks are LM Studio Guard's (guard.ts), which `npm run bundle` copies into src/shared.
import type {
  ProcessInputArgs,
  Processor,
  ProcessOutputStepArgs,
  ProcessToolResultArgs,
  ToolCallInfo,
} from '@mastra/core/processors';
import { Guard, type InjectionCuts, type ModerationClass, type PrivacyCategory, type SecurityClass, type Settings } from './shared/guard.ts';

type Message = ProcessInputArgs['messages'][number];
type Abort = ProcessInputArgs<PatronusTripwireMetadata>['abort'];
type MessageArgs = { messages: Message[]; abort: Abort };
type ToolResultArgs = ProcessToolResultArgs<PatronusTripwireMetadata>;
type Strategy = 'redact' | 'block' | 'warn';

export type PatronusOptions<TCategory, TStrategy> = {
  categories?: TCategory[];
  strategy?: TStrategy;
  /** `'missing'` (default) downloads missing models on the first check; `'never'` is for offline use. */
  download?: 'missing' | 'never';
  /** Where the models are stored; unset: Ark Core's default folder. */
  modelDir?: string;
  /** ONNX threads per model run, a positive whole number; unset: Ark Core's default, one (ark-api runs 2). */
  threads?: number;
  /** Wolf Defender and Tiger Guard read the windows of a long text side by side; unset: one after the other. */
  parallelWindows?: boolean;
  /** How many texts all processors of the app scan at once, a positive whole number; unset: 3, or 2 with fewer than 3 CPU cores. */
  maxScans?: number;
  /** Ark Core configuration keys laid over this processor's own; `null` removes a key. */
  scannerConfig?: Record<string, unknown>;
};
type Models = Pick<PatronusOptions<never, never>, 'download' | 'modelDir' | 'threads' | 'parallelWindows' | 'maxScans'>;
export type PatronusTripwireMetadata = { processorId: string; found: string[] };

const OFF = { privacy: false, security: false, moderation: false, shell: false };

/** The `scannerConfig` option of one processor as Guard's setting, which holds a key per check. */
const overrides = (check: string, config: Record<string, unknown> = {}) => ({ scannerConfig: JSON.stringify({ [check]: config }) });

/** Masked JSON as a value; as text where a mask replaced a bare number, which is no JSON any more. */
function parsed(json: string): unknown {
  try {
    return JSON.parse(json);
  } catch {
    return json;
  }
}

abstract class PatronusProcessor<TId extends string> implements Processor<TId, PatronusTripwireMetadata> {
  abstract readonly id: TId;
  private readonly strategy: Strategy;
  protected readonly guard: Guard;
  constructor(strategy: Strategy, settings: Partial<Settings>, models: Models = {}) {
    this.strategy = strategy;
    this.guard = new Guard({ ...OFF, ...settings, download: models.download !== 'never',
      modelDir: models.modelDir ?? '', onnxThreads: models.threads, parallelWindows: models.parallelWindows,
      maxScans: models.maxScans });
  }
  protected flag(found: string[], abort: Abort) {
    const message = `${this.id} found ${found.join(', ')}`;
    if (this.strategy === 'block') abort(message, { metadata: { processorId: this.id, found } });
    console.warn(`[${this.id}] ${message}`);
  }
  /** `text` after a check: masked on `redact`; aborts on `block`. */
  private async check(text: string, abort: Abort, how: 'input' | 'toolResult' | 'answer') {
    const { text: masked, found } = await this.guard[how](text);
    if (found.length && this.strategy === 'redact') return masked;
    if (found.length) this.flag(found, abort);
    return text;
  }
  protected checkMessages({ messages, abort }: MessageArgs, role: 'user' | 'assistant'): Promise<Message[]> {
    const how = role === 'user' ? 'input' : 'answer';
    const checkPart = async (part: Message['content']['parts'][number]) =>
      part.type === 'text' ? { ...part, text: await this.check(part.text, abort, how) } : part;
    return Promise.all(messages.map(async m =>
      m.role === role ? { ...m, content: { ...m.content, parts: await Promise.all(m.content.parts.map(checkPart)) } } : m));
  }
  /** Checks a tool result before the model reads it. */
  protected async checkToolResult({ result, toolCallId, toolName, args, messageList, abort }: ToolResultArgs) {
    const text = typeof result === 'string' ? result : JSON.stringify(result ?? null);
    const checked = await this.check(text, abort, 'toolResult');
    if (checked === text) return;
    const masked = typeof result === 'string' ? checked : parsed(checked);
    messageList.updateToolInvocation({
      type: 'tool-invocation',
      toolInvocation: { state: 'result', toolCallId, toolName, args, result: masked },
    });
  }
}

type PrivacyOptions = Omit<PatronusOptions<PrivacyCategory, Strategy>, 'parallelWindows'> &
  /** What else to mask, in your own words, found by mGLiNERx: see `Settings` in Patronus Guard. */
  Partial<Pick<Settings, 'dynamicLabels' | 'dynamicExperts' | 'dynamicThreshold' | 'dynamicLabelThresholds'>>;

/** Masks personal data (`pii`) and secrets (`dlp`) in user messages, tool results and the final answer. */
export class PatronusPrivacyProcessor extends PatronusProcessor<'patronus-privacy'> {
  readonly id = 'patronus-privacy';
  constructor(options: PrivacyOptions = {}) {
    const { dynamicLabels = [], dynamicExperts = [], dynamicThreshold, dynamicLabelThresholds = {} } = options;
    super(options.strategy ?? 'redact', {
      ...overrides('privacy', options.scannerConfig), privacy: true, dynamicLabels, dynamicExperts, dynamicThreshold, dynamicLabelThresholds,
      ...(options.categories && { privacyCategories: options.categories }),
    }, options);
  }
  processInput = (args: MessageArgs) => this.checkMessages(args, 'user');
  processToolResult = (args: ToolResultArgs) => this.checkToolResult(args);
  processOutputResult = (args: MessageArgs) => this.checkMessages(args, 'assistant');
}

type SecurityOptions = PatronusOptions<SecurityClass, 'block' | 'warn'> & {
  /** Wolf Defender Edge decides unclear injection cases, behind Ark L1 at its fast cuts. Default `true`. */
  wolf?: boolean;
  /** How many texts Ark L1 hands to Wolf: `'fast'` (default) the fewest, `'wolf'` most of them. Used only with Wolf. */
  cuts?: InjectionCuts;
  /** The command of a tool call that runs one: Cat checks it before the tool runs. */
  getShellCommand?: (call: ToolCallInfo) => string | undefined;
};

/**
 * Stops prompt attacks in user messages and tool results; Wolf Defender Edge decides unclear injection cases.
 * With `getShellCommand`, Cat checks shell commands before their tool runs.
 */
export class PatronusSecurityProcessor extends PatronusProcessor<'patronus-security'> {
  readonly id = 'patronus-security';
  private readonly getShellCommand;
  constructor(options: SecurityOptions = {}) {
    super(options.strategy ?? 'block', {
      ...overrides('security', options.scannerConfig), security: true, shell: !!options.getShellCommand, wolf: options.wolf ?? true,
      ...(options.cuts && { injectionCuts: options.cuts }),
      ...(options.categories && { securityClasses: options.categories }),
    }, options);
    this.getShellCommand = options.getShellCommand;
  }
  processInput = (args: MessageArgs) => this.checkMessages(args, 'user');
  processToolResult = (args: ToolResultArgs) => this.checkToolResult(args);
  /** Cat's verdict on each shell command before its tool runs; `ask` counts as a finding. */
  processOutputStep = async ({ toolCalls, messages, state, abort }: ProcessOutputStepArgs<PatronusTripwireMetadata>) => {
    const priorFacts = ((state.shellFacts as object[] | undefined) ??= []);
    for (const call of this.getShellCommand ? (toolCalls ?? []) : []) {
      const command = this.getShellCommand!(call);
      if (command === undefined) continue;
      const { policies, facts } = await this.guard.command(command, priorFacts);
      if (policies.length) this.flag(policies, abort);
      if (facts) priorFacts.push(facts);
    }
    return messages;
  };
}

type ModerationOptions = PatronusOptions<ModerationClass, 'block' | 'warn'> & {
  /** Tiger Guard decides unclear cases. Default `true`. */
  tigerGuard?: boolean;
};

/** Stops toxic language and harmful content in user messages and the answer; Tiger Guard decides unclear cases. */
export class PatronusModerationProcessor extends PatronusProcessor<'patronus-moderation'> {
  readonly id = 'patronus-moderation';
  constructor(options: ModerationOptions = {}) {
    super(options.strategy ?? 'block', {
      ...overrides('moderation', options.scannerConfig), moderation: true, tigerGuard: options.tigerGuard ?? true,
      ...(options.categories && { moderationClasses: options.categories }),
    }, options);
  }
  processInput = (args: MessageArgs) => this.checkMessages(args, 'user');
  processOutputResult = (args: MessageArgs) => this.checkMessages(args, 'assistant');
}
