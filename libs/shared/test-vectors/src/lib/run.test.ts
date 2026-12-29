import { describe, expect, it } from 'vitest';

import { VECTOR_SCHEMA_ID, type VectorFile } from './format';
import { describeFailures, jsonDifferences, runVectorFile } from './run';

const file: VectorFile = {
  schema: VECTOR_SCHEMA_ID,
  id: 'demo/sum',
  description: 'expected.sum is input.a + input.b; expected.parts lists them.',
  source: 'this test',
  cases: [
    {
      id: 'one-and-two',
      input: { a: 1, b: 2 },
      expected: { sum: 3, parts: [1, 2] },
    },
    {
      id: 'two-and-two',
      input: { a: 2, b: 2 },
      expected: { sum: 4, parts: [2, 2] },
    },
  ],
};

const correct = (input: Record<string, unknown>) => {
  const a = input['a'] as number;
  const b = input['b'] as number;
  return { sum: a + b, parts: [a, b] };
};

describe('jsonDifferences', () => {
  it('finds none between equal values, whatever the member order', () => {
    expect(
      jsonDifferences(
        { a: 1, b: [1, { c: null }] },
        { b: [1, { c: null }], a: 1 }
      )
    ).toEqual([]);
  });

  it('names each differing member by its path', () => {
    expect(
      jsonDifferences(
        { valid: false, claims: { aud: 'x', list: [1, 2] } },
        {
          valid: true,
          claims: { aud: 'y', list: [1, 3] },
        }
      )
    ).toEqual([
      { path: 'valid', expected: false, actual: true },
      { path: 'claims.aud', expected: 'x', actual: 'y' },
      { path: 'claims.list[1]', expected: 2, actual: 3 },
    ]);
  });

  it('reports a missing and an extra member', () => {
    expect(jsonDifferences({ reason: 'aud' }, { error: 'aud' })).toEqual([
      { path: 'reason', expected: 'aud', actual: undefined },
      { path: 'error', expected: undefined, actual: 'aud' },
    ]);
  });

  it('reports arrays of different lengths as one difference', () => {
    expect(jsonDifferences({ chain: ['a', 'b'] }, { chain: ['a'] })).toEqual([
      { path: 'chain', expected: ['a', 'b'], actual: ['a'] },
    ]);
  });

  it('quotes a member name that is not an identifier', () => {
    expect(jsonDifferences({ 'x-y': 1 }, { 'x-y': 2 })).toEqual([
      { path: '["x-y"]', expected: 1, actual: 2 },
    ]);
  });

  it('tells a number from the same text', () => {
    expect(jsonDifferences({ status: 401 }, { status: '401' })).toHaveLength(1);
  });
});

describe('runVectorFile', () => {
  it('passes every case of a correct adapter', async () => {
    const report = await runVectorFile(file, correct);
    expect(report.family).toBe('demo/sum');
    expect(report.cases.map((c) => [c.id, c.passed])).toEqual([
      ['one-and-two', true],
      ['two-and-two', true],
    ]);
    expect(describeFailures(report)).toEqual([]);
  });

  it('reports a failing adapter with the vector id and the difference', async () => {
    const offByOne = (input: Record<string, unknown>) => {
      const outcome = correct(input);
      return input['a'] === 2 ? { ...outcome, sum: outcome.sum + 1 } : outcome;
    };
    const report = await runVectorFile(file, offByOne);

    expect(report.cases[0]).toEqual({
      id: 'one-and-two',
      passed: true,
      differences: [],
    });
    expect(report.cases[1]).toEqual({
      id: 'two-and-two',
      passed: false,
      differences: [{ path: 'sum', expected: 4, actual: 5 }],
    });
    expect(describeFailures(report)).toEqual([
      'demo/sum two-and-two: sum: expected 4, got 5',
    ]);
  });

  it('reports a member the adapter left out, and one it added', async () => {
    const report = await runVectorFile(file, (input) => ({
      sum: correct(input).sum,
      extra: true,
    }));
    expect(describeFailures(report)).toContain(
      'demo/sum one-and-two: parts: expected [1,2], got (no member)'
    );
    expect(describeFailures(report)).toContain(
      'demo/sum one-and-two: extra: expected (no member), got true'
    );
  });

  it('fails a case whose adapter throws, and runs the next one', async () => {
    const report = await runVectorFile(file, (input) => {
      if (input['a'] === 1) throw new Error('no key for kid');
      return correct(input);
    });
    expect(report.cases[0]).toMatchObject({
      passed: false,
      error: 'no key for kid',
    });
    expect(report.cases[1]).toMatchObject({ passed: true });
    expect(describeFailures(report)).toEqual([
      'demo/sum one-and-two: no key for kid',
    ]);
  });

  it('fails a case whose adapter returns something that is not a JSON object', async () => {
    const report = await runVectorFile(
      file,
      () => [3] as unknown as Record<string, unknown>
    );
    expect(report.cases[0]).toMatchObject({
      passed: false,
      error: 'the adapter returned an array, not a JSON object',
    });
  });

  it('reads a member set to undefined as no member', async () => {
    const report = await runVectorFile(file, (input) => ({
      ...correct(input),
      reason: undefined,
    }));
    expect(describeFailures(report)).toEqual([]);
  });

  it('awaits an adapter that returns a promise', async () => {
    const report = await runVectorFile(file, async (input) => correct(input));
    expect(describeFailures(report)).toEqual([]);
  });

  it('gives each case its own copy of the input', async () => {
    const report = await runVectorFile(file, (input) => {
      const outcome = correct(input);
      input['a'] = 100;
      return outcome;
    });
    expect(describeFailures(report)).toEqual([]);
    expect(file.cases[0]?.input).toEqual({ a: 1, b: 2 });
  });

  it('runs one case at a time, in file order', async () => {
    const order: string[] = [];
    let running = 0;
    await runVectorFile(file, async (input) => {
      running += 1;
      expect(running).toBe(1);
      order.push(String(input['a']));
      await new Promise((resolve) => setTimeout(resolve, 5));
      running -= 1;
      return correct(input);
    });
    expect(order).toEqual(['1', '2']);
  });
});
