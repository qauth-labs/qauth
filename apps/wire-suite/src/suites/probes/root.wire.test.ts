import { describe, expect, it } from 'vitest';

import { call } from '../../helpers/operations';

/**
 * The root path answers, so a request to the server's bare origin finds it.
 * The document gives its `200` answer no schema, and the greeting it carries
 * is no contract a client relies on: the test checks the answer, not the
 * words in it.
 */

/** `application/json`, with or without parameters. */
const JSON_CONTENT_TYPE = /^application\/json\s*(?:;|$)/i;

describe('[GET /] the root answers on the realm host', () => {
  it('answers 200 with a JSON object', async () => {
    const response = await call('GET /');

    expect(response.status).toBe(200);
    expect(response.headers.get('content-type') ?? '').toMatch(
      JSON_CONTENT_TYPE
    );
    const body: unknown = await response.json();
    expect(
      typeof body === 'object' && body !== null && !Array.isArray(body)
    ).toBe(true);
  });
});
