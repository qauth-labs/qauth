import { describe, expect, it } from 'vitest';

import { wireConfig } from '../../config';
import { tokenRequest } from '../../fixtures/authorization';
import { basicAuthorization, confidentialClient } from '../../fixtures/clients';
import { expectOAuthError } from '../../helpers/error-shape';
import { call } from '../../helpers/operations';

const { baseUrl } = wireConfig();

const DEVICE_CODE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:device_code';

/** A device authorization request of the seeded client, which `seed/clients.json` gives the grant. */
async function startDeviceAuthorization(): Promise<Record<string, unknown>> {
  const response = await call('POST /oauth/device_authorization', {
    headers: { authorization: basicAuthorization(confidentialClient()) },
    form: { scope: 'openid' },
  });
  const text = await response.text();
  expect(response.status, text).toBe(200);
  return JSON.parse(text) as Record<string, unknown>;
}

describe('[POST /oauth/device_authorization] RFC 8628 §3.1 — the device authorization request', () => {
  it('answers both codes, the verification URIs, their lifetime and the interval, not cached (§3.2)', async () => {
    const response = await call('POST /oauth/device_authorization', {
      headers: { authorization: basicAuthorization(confidentialClient()) },
      form: { scope: 'openid' },
    });
    const text = await response.text();
    expect(response.status, text).toBe(200);
    expect(response.headers.get('content-type') ?? '').toMatch(
      /^application\/json\b/i
    );
    expect(response.headers.get('cache-control') ?? '').toMatch(/no-store/i);

    const body = JSON.parse(text) as Record<string, unknown>;
    const verificationUri = `${baseUrl.replace(/\/$/, '')}/device`;
    expect(body['device_code']).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(body['verification_uri']).toBe(verificationUri);
    expect(body['verification_uri_complete']).toBe(
      `${verificationUri}?user_code=${String(body['user_code'])}`
    );
    expect(body['expires_in']).toBe(300);
    expect(body['interval']).toBe(5);
  });

  it('draws the user code from the base-20 consonant set, in two groups of four (§6.1)', async () => {
    const body = await startDeviceAuthorization();
    expect(body['user_code']).toMatch(
      /^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/
    );
  });

  it('ignores a parameter it does not know (§3.1)', async () => {
    const response = await call('POST /oauth/device_authorization', {
      headers: { authorization: basicAuthorization(confidentialClient()) },
      form: { scope: 'openid', wire_suite_unknown_parameter: 'ignored' },
    });
    expect(response.status, await response.text()).toBe(200);
  });

  it('treats parameters sent without a value as omitted (§3.1)', async () => {
    const response = await call('POST /oauth/device_authorization', {
      headers: { authorization: basicAuthorization(confidentialClient()) },
      form: { scope: '', resource: '' },
    });
    expect(response.status, await response.text()).toBe(200);
  });

  it('refuses a client that does not authenticate with 401 invalid_client (§3.1)', async () => {
    const client = confidentialClient();
    await expectOAuthError(
      await call('POST /oauth/device_authorization', {
        form: {
          client_id: client.id,
          client_secret: `${client.secret}-wrong`,
          scope: 'openid',
        },
      }),
      { status: 401, error: 'invalid_client' }
    );
  });
});

describe('[POST /oauth/token] RFC 8628 §3.4 — the device access token request', () => {
  it('answers authorization_pending before the user decides, then slow_down to a poll that comes too soon (§3.5)', async () => {
    const started = await startDeviceAuthorization();
    const poll = () =>
      tokenRequest({
        grant_type: DEVICE_CODE_GRANT_TYPE,
        device_code: String(started['device_code']),
      });
    await expectOAuthError(await poll(), {
      status: 400,
      error: 'authorization_pending',
    });
    await expectOAuthError(await poll(), { status: 400, error: 'slow_down' });
  });

  it('refuses a device code the server never issued with invalid_grant (§3.5)', async () => {
    await expectOAuthError(
      await tokenRequest({
        grant_type: DEVICE_CODE_GRANT_TYPE,
        device_code: 'A'.repeat(43),
      }),
      { status: 400, error: 'invalid_grant' }
    );
  });
});
