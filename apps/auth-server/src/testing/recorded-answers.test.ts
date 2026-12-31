import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { authorityTreeFixture } from './authority-tree-cases';
import {
  type Answer,
  type Placeholder,
  recordedAnswer,
  recordedTexts,
  withAccessTokenPayload,
} from './recorded-answers';

/** How an answer is recorded and what fails the comparison (#1660). */

const USER = '0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b';
const PLACEHOLDERS: readonly Placeholder[] = [[`"${USER}"`, '"<user id>"']];

const encoded = (text: string) => Buffer.from(text).toString('base64url');

/** A token answer whose values are those of one run, `at` seconds in. */
function answer(at: number, jti: string): Answer {
  const token = [
    encoded(`{"alg":"EdDSA","kid":"${String(at % 10).repeat(43)}"}`),
    encoded(
      `{"sub":"${USER}","jti":"${jti}","aud":"app","iat":${at},"exp":${at + 900}}`
    ),
    encoded(`signature-${at}`),
  ].join('.');
  return {
    status: 200,
    body: `{"access_token":"${token}","expires_in":900}`,
  };
}

const first = answer(1_767_225_600, '6f1c2b1e-0b1d-4b7e-9c55-0f5a3c2d1e0f');
const recorded = recordedAnswer(first, PLACEHOLDERS);

describe('recordedAnswer', () => {
  it('shows the texts as sent, with a placeholder of its form for each value of a run', () => {
    expect(recorded).toBe(
      [
        'status 200',
        'body {"access_token":"<JWS, below>","expires_in":900}',
        'access_token header {"alg":"EdDSA","kid":"<JWK thumbprint>"}',
        'access_token payload {"sub":"<user id>","jti":"<uuid>","aud":"app","iat":<epoch seconds>,"exp":<iat + 900>}',
      ].join('\n')
    );
  });

  it('records another run of the same server alike', () => {
    expect(
      recordedAnswer(
        answer(1_767_312_007, 'a3bb189e-8bf9-4888-9912-ace4e6543002'),
        PLACEHOLDERS
      )
    ).toBe(recorded);
  });

  it.each<[string, (payload: string) => string]>([
    ['a claim more', (text) => text.replace(/}$/, ',"tree_id":"t"}')],
    ['a claim less', (text) => text.replace('"aud":"app",', '')],
    [
      'the same claims in another order',
      (text) => text.replace(/^{("sub":"[^"]*"),("jti":"[^"]*")/, '{$2,$1'),
    ],
    ['a claim of another form', (text) => text.replace(/"jti":"/, '$&x')],
    ['a longer life', (text) => text.replace(/"exp":1/, '"exp":2')],
    ['a space', (text) => text.replace(':', ': ')],
  ])('records a payload with %s differently', (_name, edit) => {
    expect(
      recordedAnswer(withAccessTokenPayload(first, edit), PLACEHOLDERS)
    ).not.toBe(recorded);
  });

  it('records another status, and a body with another member, differently', () => {
    expect(recordedAnswer({ ...first, status: 201 }, PLACEHOLDERS)).not.toBe(
      recorded
    );
    expect(
      recordedAnswer(
        { ...first, body: first.body.replace(/}$/, ',"act":1}') },
        PLACEHOLDERS
      )
    ).not.toBe(recorded);
  });
});

describe('the fixture of the Authority Tree cases', () => {
  const file = readFileSync(
    join(__dirname, '..', 'app', 'authority-tree-off.fixture.txt'),
    'utf8'
  );

  it('is read back as it was written, its own words included', () => {
    const texts = recordedTexts(file);
    expect(texts.size).toBeGreaterThan(0);
    expect(authorityTreeFixture(texts)).toBe(file);
  });

  it('holds no value of the run that recorded it', () => {
    expect(file).not.toMatch(/[0-9a-f]{8}-[0-9a-f]{4}-/);
    expect(file).not.toMatch(/"(?:iat|exp|auth_time)":[0-9]/);
    expect(file).not.toMatch(/eyJ/);
  });
});
