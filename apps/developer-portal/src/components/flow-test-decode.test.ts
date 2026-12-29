/** The flow test console's token decoding, failure explanations and steps (#715). */
import { describe, expect, it } from 'vitest';

import { explainFailure, isConsoleFailure } from './flow-test-errors';
import { stepStates } from './flow-test-steps';
import { decodeToken, numericDate } from './jwt-decode';

const part = (value: unknown) =>
  Buffer.from(JSON.stringify(value)).toString('base64url');

describe('decodeToken', () => {
  it('reads the header and claims of a JWS', () => {
    const token = `${part({ alg: 'ES256', kid: 'k1' })}.${part({ sub: 'u1', exp: 1 })}.c2ln`;
    expect(decodeToken(token)).toEqual({
      kind: 'jws',
      header: { alg: 'ES256', kid: 'k1' },
      payload: { sub: 'u1', exp: 1 },
    });
  });

  it('reads only the header of a JWE', () => {
    const token = `${part({ alg: 'RSA-OAEP', enc: 'A256GCM' })}.a.b.c.d`;
    expect(decodeToken(token)).toEqual({
      kind: 'jwe',
      header: { alg: 'RSA-OAEP', enc: 'A256GCM' },
    });
  });

  it.each([
    'opaque-token',
    'a.b.c',
    `${part([1])}.${part({})}.x`,
    `${part({ alg: 'none' })}.${Buffer.from([0xff, 0xfe]).toString('base64url')}.x`,
    `${part({ alg: 'none' })}.not+base64.x`,
  ])('calls %s no JWT', (token) => {
    expect(decodeToken(token)).toEqual({ kind: 'opaque' });
  });
});

describe('numericDate', () => {
  it('shows a NumericDate as a time', () => {
    expect(numericDate(0)).toBe('1970-01-01T00:00:00.000Z');
    expect(numericDate('0')).toBeUndefined();
    expect(numericDate(Number.NaN)).toBeUndefined();
    expect(numericDate(1e20)).toBeUndefined();
  });
});

describe('explainFailure', () => {
  it("explains the console's own refusals", () => {
    expect(isConsoleFailure('environment_refused')).toBe(true);
    const explanation = explainFailure({
      stage: 'console',
      error: 'environment_refused',
    });
    expect(explanation.hint).toMatch(/sandbox/i);
  });

  it('explains an OAuth error by the stage it came at', () => {
    expect(
      explainFailure({ stage: 'token', error: 'invalid_client' }).hint
    ).not.toBe(
      explainFailure({ stage: 'authorization', error: 'access_denied' }).hint
    );
    expect(
      explainFailure({ stage: 'callback', error: 'state_mismatch' }).title
    ).toMatch(/state/i);
  });

  it('names an error it does not know', () => {
    expect(
      explainFailure({ stage: 'token', error: 'made_up' }).title
    ).toContain('made_up');
  });
});

describe('stepStates', () => {
  it('follows a run that goes well', () => {
    expect(stepStates('authorizing', null)).toEqual({
      2: 'current',
      3: 'waiting',
      4: 'waiting',
      5: 'waiting',
    });
    expect(stepStates('code_received', null)).toEqual({
      2: 'done',
      3: 'done',
      4: 'current',
      5: 'waiting',
    });
    expect(stepStates('finished', null)).toEqual({
      2: 'done',
      3: 'done',
      4: 'done',
      5: 'done',
    });
  });

  it('marks the step a failure stopped, the ones before it done and the rest to come', () => {
    expect(
      stepStates('failed', { stage: 'callback', error: 'state_mismatch' })
    ).toEqual({
      2: 'done',
      3: 'stopped',
      4: 'waiting',
      5: 'waiting',
    });
    expect(
      stepStates('failed', {
        stage: 'authorization',
        error: 'access_denied',
      })[2]
    ).toBe('stopped');
    expect(
      stepStates('failed', { stage: 'token', error: 'invalid_client' })
    ).toEqual({
      2: 'done',
      3: 'done',
      4: 'stopped',
      5: 'waiting',
    });
  });
});
