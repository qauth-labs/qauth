import { describe, expect, it } from 'vitest';

import {
  AGENT_TASK_REQUEST_MAX_BYTES,
  AGENT_TASK_TYPE,
  type AgentTaskDetail,
  agentTaskDetailsSchema,
  agentTaskHolding,
  parseAgentTaskPart,
  parseAgentTaskRequest,
} from './agent-task';

/** The one type of `authorization_details` (ADR-014 §5, #1695). */

const type = AGENT_TASK_TYPE;
const RIGHTS = {
  locations: [
    'https://git.example.com/acme/widgets',
    'https://git.example.com/acme/gears',
  ],
  actions: ['contents:read', 'pull_requests:write'],
};

const read = (...objects: unknown[]) =>
  parseAgentTaskRequest(JSON.stringify(objects));

/** What is wrong with a request of `objects`. */
function problemOf(...objects: unknown[]): string {
  const result = read(...objects);
  if (!('problem' in result)) throw new Error('the request was taken');
  return result.problem;
}

describe('parseAgentTaskRequest', () => {
  it('reads every member, in an order of its own, and the strings as they came', () => {
    const sent = {
      actions: RIGHTS.actions,
      locations: RIGHTS.locations,
      task: 'pr-open',
      purpose: 'Open the release PR',
      type,
    };

    const result = read(sent);

    expect(result).toEqual({ asked: { details: [sent] } });
    expect(JSON.stringify(result)).toBe(
      JSON.stringify({
        asked: {
          details: [
            {
              type,
              purpose: 'Open the release PR',
              task: 'pr-open',
              ...RIGHTS,
            },
          ],
        },
      })
    );
  });

  it('takes the session_ref out, and drops an object that held nothing else', () => {
    expect(
      read(
        { type, session_ref: 'session 7' },
        { type, ...RIGHTS, session_ref: 'session 7' },
        { type, ...RIGHTS, actions: ['contents:read'] }
      )
    ).toEqual({
      asked: {
        sessionRef: 'session 7',
        details: [
          { type, ...RIGHTS },
          { type, ...RIGHTS, actions: ['contents:read'] },
        ],
      },
    });
    expect(read({ type, session_ref: 's' })).toEqual({
      asked: { sessionRef: 's' },
    });
  });

  it('takes eight objects of its one type (RFC 9396 §2)', () => {
    const eight = Array.from({ length: 8 }, (_, i) => ({
      type,
      locations: RIGHTS.locations,
      actions: [`action-${i}`],
    }));
    expect(read(...eight)).toEqual({ asked: { details: eight } });
  });

  it('takes a purpose beside an object that holds the session_ref alone', () => {
    expect(
      read({ type, purpose: 'Release' }, { type, session_ref: 's' })
    ).toEqual({
      asked: { sessionRef: 's', details: [{ type, purpose: 'Release' }] },
    });
  });

  it.each([
    ['another type', [{ type: 'payment_initiation' }], '[0].type'],
    ['no type', [{ ...RIGHTS }], '[0].type'],
    [
      'one good and one unknown object',
      [{ type, ...RIGHTS }, { type: 'other' }],
      '[1].type',
    ],
    ['an unknown member', [{ type, ...RIGHTS, datatypes: ['x'] }], '[0] has'],
    [
      'a caused_by',
      [{ type, caused_by: '0b0e4b6e-6f0a-4c7e-9f0e-5f0d1c6c2a11' }],
      '[0] has',
    ],
    ['a member named __proto__', `[{"type":"${type}","__proto__":{}}]`, '[0]'],
    ['a value that is no object', ['x'], '[0] must be an object'],
    ['actions without locations', [{ type, actions: ['a'] }], '[0] must have'],
    [
      'locations without actions',
      [{ type, locations: ['a'] }],
      '[0] must have',
    ],
    [
      'an empty list beside a full one',
      [{ type, ...RIGHTS, locations: [] }],
      '[0].locations',
    ],
    [
      'a repeated entry',
      [{ type, ...RIGHTS, actions: ['a', 'b', 'a'] }],
      '[0].actions',
    ],
    [
      'a 33rd entry',
      [
        {
          type,
          ...RIGHTS,
          actions: Array.from({ length: 33 }, (_, i) => `a${i}`),
        },
      ],
      '[0].actions',
    ],
    [
      'a location with a space',
      [{ type, ...RIGHTS, locations: ['a b'] }],
      '[0].locations',
    ],
    [
      'a location outside ASCII',
      [{ type, ...RIGHTS, locations: ['https://gît.example.com'] }],
      '[0].locations',
    ],
    [
      'a location of 513 bytes',
      [{ type, ...RIGHTS, locations: ['l'.repeat(513)] }],
      '[0].locations',
    ],
    [
      'an action of 129 bytes',
      [{ type, ...RIGHTS, actions: ['a'.repeat(129)] }],
      '[0].actions',
    ],
    [
      'an action that is a number',
      [{ type, ...RIGHTS, actions: [1] }],
      '[0].actions',
    ],
    [
      'a list that is a string',
      [{ type, ...RIGHTS, actions: 'a' }],
      '[0].actions',
    ],
    ['a task in capitals', [{ type, task: 'PR' }], '[0].task'],
    ['a task that starts with a hyphen', [{ type, task: '-pr' }], '[0].task'],
    ['a task of 65 bytes', [{ type, task: 't'.repeat(65) }], '[0].task'],
    ['a task that ends in a line break', [{ type, task: 'pr\n' }], '[0].task'],
    [
      'a session_ref of 129 bytes',
      [{ type, session_ref: 's'.repeat(129) }],
      '[0].session_ref',
    ],
    ['an empty session_ref', [{ type, session_ref: '' }], '[0].session_ref'],
    [
      'two different session_refs',
      [
        { type, ...RIGHTS, session_ref: 'a' },
        { type, session_ref: 'b' },
      ],
      'same session_ref',
    ],
    [
      'two different purposes',
      [
        { type, ...RIGHTS, purpose: 'a' },
        { type, ...RIGHTS, purpose: 'b' },
      ],
      'same purpose',
    ],
    [
      'a purpose in one of two objects',
      [
        { type, ...RIGHTS, purpose: 'a' },
        { type, ...RIGHTS },
      ],
      'same purpose',
    ],
    [
      'two different tasks',
      [
        { type, ...RIGHTS, task: 'a' },
        { type, ...RIGHTS, task: 'b' },
      ],
      'same task',
    ],
    ['an object with a type alone', [{ type }], '[0] asks for nothing'],
    ['no object', [], 'must be a JSON array of 1 to 8 objects'],
    [
      'a ninth object',
      Array.from({ length: 9 }, () => ({ type, ...RIGHTS })),
      'must be a JSON array of 1 to 8 objects',
    ],
    ['one object outside a list', `{"type":"${type}"}`, 'must be a JSON array'],
    ['null', 'null', 'must be a JSON array'],
    ['broken JSON', `[{"type":"${type}"`, 'is not valid JSON'],
  ])('refuses %s (RFC 9396 §2, §5)', (_what, sent, problem) => {
    const result =
      typeof sent === 'string' ? parseAgentTaskRequest(sent) : read(...sent);
    expect(result).toEqual({ problem: expect.stringContaining(problem) });
  });

  describe('a purpose', () => {
    const purposeOf = (purpose: string) => read({ type, purpose });

    it.each([
      ['of 200 bytes', 'p'.repeat(200)],
      ['of 200 bytes in 100 characters', 'é'.repeat(100)],
      ['in another script', '發布 2.0 版'],
      ['with markup', '<b>Release</b> & "more"'],
      ['with an emoji', 'Ship it 🚀'],
      ['in a script that puts marks on letters', 'မြို့ 2.0'],
      ['with four marks on one letter', `q${'\u0302'.repeat(4)}`],
    ])('is taken %s, unchanged', (_what, purpose) => {
      expect(purposeOf(purpose)).toEqual({
        asked: { details: [{ type, purpose }] },
      });
    });

    it.each([
      ['of 201 bytes', 'p'.repeat(201)],
      ['of 202 bytes in 101 characters', 'é'.repeat(101)],
      ['that is empty', ''],
      ['of spaces alone', '   '],
      ['with a line break', 'Release\nnow'],
      ['with NUL', 'Release\u0000'],
      ['with a C1 control', 'Release\u0085now'],
      ['with a bidi override', 'Release \u202Ewon'],
      ['with a bidi isolate', 'Release \u2066now'],
      ['with a zero-width space', 'Re\u200Blease'],
      ['with a line separator', 'Release\u2028now'],
      ['with a lone surrogate', 'Release \uD83D'],
      ['with a variation selector', 'Release \u26A0\uFE0F'],
      ['with a variation selector of the supplement', 'Release\u{E0100}'],
      ['with a Hangul filler', 'Release\u3164'],
      ['of blank Braille patterns', '\u2800\u2800'],
      ['with five marks on one letter', `q${'\u0302'.repeat(5)}`],
      // `é` as `e` and a combining accent: NFD.
      ['that is not in NFC', 'Cafe\u0301'],
    ])('is refused %s, and never repaired (RFC 9396 §12)', (_what, purpose) => {
      expect(purposeOf(purpose)).toEqual({
        problem: expect.stringContaining('[0].purpose'),
      });
    });
  });

  it('measures the request in bytes, before it reads it', () => {
    const empty = JSON.stringify([{ type, purpose: 'é' }]);
    const size = new TextEncoder().encode(empty).length;
    const padded = (bytes: number) => empty + ' '.repeat(bytes - size);

    expect(
      parseAgentTaskRequest(padded(AGENT_TASK_REQUEST_MAX_BYTES))
    ).toHaveProperty('asked');
    // One byte more, though no more than 4096 characters, and no JSON either.
    const tooLong = padded(AGENT_TASK_REQUEST_MAX_BYTES + 1).slice(0, -1) + '{';
    expect(tooLong).toHaveLength(AGENT_TASK_REQUEST_MAX_BYTES);
    expect(parseAgentTaskRequest(tooLong)).toEqual({
      problem:
        'authorization_details must be given once, in at most 4096 bytes',
    });
  });

  it.each([
    ['repeated', ['[]', '[]']],
    ['a number', 1],
    ['an object', { type }],
  ])('refuses a parameter that is %s', (_what, value) => {
    expect(parseAgentTaskRequest(value)).toEqual({
      problem:
        'authorization_details must be given once, in at most 4096 bytes',
    });
  });

  it('says what is wrong in the characters of an error_description, and repeats no value', () => {
    for (const problem of [
      problemOf({ type: 'evil"\\\n' }),
      problemOf({ type, evil: 1 }),
      problemOf({ type, purpose: 'evil\n' }),
      problemOf({ type, actions: ['evil'] }),
      problemOf(),
    ]) {
      expect(problem).not.toContain('evil');
      // rfc6749@rfc6749 §4.1.2.1.
      expect(problem).toMatch(/^[\x20-\x21\x23-\x5B\x5D-\x7E]+$/);
    }
  });
});

describe('parseAgentTaskPart (#1710)', () => {
  const part = (...objects: unknown[]) =>
    parseAgentTaskPart(JSON.stringify(objects));

  it('reads the objects of an exchange, each with its members in an order of their own', () => {
    const sent = { ...RIGHTS, task: 'review', purpose: 'Review it', type };
    const read = part(sent, { type, purpose: 'Review it', task: 'review' });

    expect(read).toEqual({
      details: [sent, { type, purpose: 'Review it', task: 'review' }],
    });
    expect(JSON.stringify(read)).toMatch(
      /^{"details":\[{"type":"[^"]+","purpose":"Review it","task":"review","locations"/
    );
  });

  it.each([
    ['a session_ref', [{ type, ...RIGHTS, session_ref: 's' }], '[0] has'],
    ['a session_ref alone', [{ type, session_ref: 's' }], '[0] has'],
    [
      'a caused_by',
      [{ type, ...RIGHTS, caused_by: '0b0e4b6e-6f0a-4c7e-9f0e-5f0d1c6c2a11' }],
      '[0] has',
    ],
    ['another type', [{ type, ...RIGHTS }, { type: 'other' }], '[1].type'],
    ['actions without locations', [{ type, actions: ['a'] }], '[0] must have'],
    ['an object with a type alone', [{ type }], '[0] asks for nothing'],
    ['no object', [], 'must be a JSON array of 1 to 8 objects'],
    [
      'two different purposes',
      [
        { type, ...RIGHTS, purpose: 'a' },
        { type, ...RIGHTS, purpose: 'b' },
      ],
      'same purpose',
    ],
    ['null', 'null', 'must be a JSON array'],
    ['broken JSON', '[', 'is not valid JSON'],
    ['more than 4096 bytes', '[]'.padEnd(4097), 'in at most 4096 bytes'],
  ])('refuses %s', (_what, sent, problem) => {
    expect(
      typeof sent === 'string' ? parseAgentTaskPart(sent) : part(...sent)
    ).toEqual({ problem: expect.stringContaining(problem) });
  });
});

describe('agentTaskHolding (#1710)', () => {
  const of = (
    locations: string[],
    actions: string[],
    words: Partial<AgentTaskDetail> = {}
  ): AgentTaskDetail => ({ type, ...words, locations, actions });
  const PLACE = 'https://git.example.com/acme/widgets';

  it('gives the object that holds every location and every action', () => {
    const a = of(['loc-1', 'loc-2'], ['read', 'write'], { purpose: 'Release' });
    const b = of(['loc-3'], ['read']);

    for (const asked of [
      a,
      of(['loc-2'], ['write']),
      of(['loc-2', 'loc-1'], ['write', 'read']),
      // No rule reads the words.
      of(['loc-1'], ['read'], { purpose: 'Review', task: 'review' }),
    ])
      expect(agentTaskHolding([b, a], asked)).toBe(a);
    expect(agentTaskHolding([b, a], of(['loc-3'], ['read']))).toBe(b);
  });

  it('never puts two objects together for one', () => {
    const held = [of(['loc-1'], ['read']), of(['loc-2'], ['write'])];
    for (const asked of [
      of(['loc-1'], ['write']),
      of(['loc-2'], ['read']),
      of(['loc-1', 'loc-2'], ['read']),
      of(['loc-1'], ['read', 'write']),
    ])
      expect(agentTaskHolding(held, asked)).toBeUndefined();
  });

  it.each([
    ['a slash at the end', `${PLACE}/`],
    ['another case', PLACE.toUpperCase()],
    ['a percent-encoded letter', PLACE.replace('widgets', '%77idgets')],
    ['a longer path', `${PLACE}/issues`],
    ['a shorter path', 'https://git.example.com/acme'],
    ['a default port', PLACE.replace('.com/', '.com:443/')],
  ])('takes no location that differs by %s', (_what, location) => {
    expect(
      agentTaskHolding([of([PLACE], ['read'])], of([location], ['read']))
    ).toBeUndefined();
  });

  it('takes no action that differs in case, and none the object has as a location', () => {
    const held = [of(['loc-1', 'write'], ['read'])];
    for (const action of ['Read', 'write'])
      expect(agentTaskHolding(held, of(['loc-1'], [action]))).toBeUndefined();
  });

  it('takes an object without rights as a part of any, and nothing as a part of none', () => {
    const words = { type, purpose: 'Look' } as const;
    const a = of(['loc-1'], ['read']);
    expect(agentTaskHolding([a], words)).toBe(a);
    expect(agentTaskHolding([words], words)).toBe(words);
    expect(agentTaskHolding([words], a)).toBeUndefined();
    for (const asked of [words, a])
      expect(agentTaskHolding([], asked)).toBeUndefined();
  });
});

describe('agentTaskDetailsSchema', () => {
  it('gives the members of a stored object in one order, caused_by among them', () => {
    const caused_by = '0b0e4b6e-6f0a-4c7e-9f0e-5f0d1c6c2a11';
    // As PostgreSQL gives the members of a `jsonb` object back.
    const stored = { task: 't', type, ...RIGHTS, purpose: 'p', caused_by };

    expect(JSON.stringify(agentTaskDetailsSchema.parse([stored]))).toBe(
      JSON.stringify([{ type, purpose: 'p', task: 't', caused_by, ...RIGHTS }])
    );
  });

  it.each([
    ['a session_ref', [{ type, session_ref: 's' }]],
    ['one list of rights alone', [{ type, actions: ['a'] }]],
    ['no object', []],
    ['another type', [{ type: 'other' }]],
  ])('refuses %s', (_what, value) => {
    expect(agentTaskDetailsSchema.safeParse(value).success).toBe(false);
  });
});
