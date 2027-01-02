import {
  agentActionClaimsSchema,
  agentActionSchema,
  QAUTH_AGENT_ACTION,
} from '@qauth-labs/shared-events';
import { loadVectors } from '@qauth-labs/shared-test-vectors';
import {
  AGENT_TASK_TYPE,
  parseAgentTaskPart,
} from '@qauth-labs/shared-validation';
import { describe, expect, it } from 'vitest';

/**
 * The shared vectors of the event that reports an agent's action
 * (`test-vectors/agent/action-event.json`, #1658), on the schema of
 * `@qauth-labs/shared-events`. A resource and a node are to build their events
 * against the same file. They run here because a shared library imports no other.
 */

interface ActionEventInput {
  readonly events: Readonly<Record<string, unknown>>;
}

const vectors = loadVectors<
  ActionEventInput,
  { valid: true } | { valid: false; err: 'invalid_request' }
>('agent/action-event');

describe('agent/action-event shared vectors (ADR-014 §7)', () => {
  it.each(vectors.cases)('$id', ({ input, expected }) => {
    const { success } = agentActionClaimsSchema.safeParse(input);
    expect(
      success ? { valid: true } : { valid: false, err: 'invalid_request' }
    ).toEqual(expected);
  });
});

/** The reason an event of the vectors gives, when it gives one. */
const reasonOf = ({ events }: ActionEventInput): unknown =>
  (events[QAUTH_AGENT_ACTION] as { reason?: unknown } | undefined)?.reason;

// ADR-014 §7 bounds `reason` exactly as `purpose`, and the two schemas are in
// libraries that cannot import each other.
describe('the reason of an action and the purpose of an agent task', () => {
  const texts = [
    ...vectors.cases.flatMap(({ input }) => reasonOf(input) ?? []),
    'r'.repeat(200),
    '發布 2.0 版',
    'Ship it 🚀',
    'မြို့ 2.0',
    `q${'\u0302'.repeat(4)}`,
    'Release\u0000',
    'Release\u0085now',
    'Release \u2066now',
    'Re\u200Blease',
    'Release\u2028now',
    'Release \uD83D',
    'Release\u{E0100}',
    'Release\uE000',
    'Release\u3164',
    '\u2800\u2800',
    '\u00A0',
  ];

  it.each(texts.map((text) => ({ text, shown: JSON.stringify(text) })))(
    'are taken or refused alike: $shown',
    ({ text }) => {
      const reason = agentActionSchema.safeParse({
        action: 'tool.call',
        resource: 'https://mcp.example.com/',
        decision: 'allow',
        reason: text,
      });
      const purpose = parseAgentTaskPart(
        JSON.stringify([{ type: AGENT_TASK_TYPE, purpose: text }])
      );
      expect(reason.success).toBe('details' in purpose);
    }
  );
});
