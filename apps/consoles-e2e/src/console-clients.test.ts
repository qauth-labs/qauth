import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { parseManifest } from '@qauth-labs/infra-db/seed-manifest';
import {
  accountConsoleClientColumns,
  accountConsoleClientSpecSchema,
} from '@qauth-labs/infra-db/system-client';
import {
  ADMIN_API_AUDIENCE,
  ADMIN_API_SCOPES,
} from '@qauth-labs/shared-validation';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { WORKSPACE_ROOT } from './config';

/**
 * `scripts/console-clients.mjs`, run as the consoles page has it run: read
 * from stdin, since the auth server's image does not hold it.
 */

const ADMIN = 'https://admin.example.com';
const ACCOUNT = 'https://account.example.com';

interface Jwk {
  readonly kid: string;
  readonly d?: string;
}

describe('scripts/console-clients.mjs', () => {
  let directory = '';
  let manifestFile = '';

  beforeEach(() => {
    directory = mkdtempSync(join(tmpdir(), 'console-clients-'));
    manifestFile = join(directory, 'manifest.json');
  });

  afterEach(() => {
    rmSync(directory, { recursive: true, force: true });
  });

  function script(...args: string[]) {
    return spawnSync(process.execPath, ['--input-type=module', '-', ...args], {
      input: readFileSync(join(WORKSPACE_ROOT, 'scripts/console-clients.mjs')),
      encoding: 'utf8',
    });
  }

  const urls = ['--admin-url', ADMIN, '--account-url', ACCOUNT];

  it('writes a manifest that registers both consoles, and their keys as .env lines', () => {
    const { status, stdout, stderr } = script(
      ...urls,
      '--manifest',
      manifestFile
    );
    expect(stderr).toBe('');
    expect(status).toBe(0);

    const manifest = parseManifest(
      JSON.parse(readFileSync(manifestFile, 'utf8'))
    );
    expect(manifest.realm).toBe('master');
    const [admin, account] = manifest.clients ?? [];
    expect(admin).toMatchObject({
      client_id: 'admin-console',
      token_endpoint_auth_method: 'private_key_jwt',
      grant_types: ['authorization_code', 'refresh_token'],
      redirect_uris: [`${ADMIN}/auth/callback`],
      post_logout_redirect_uris: [`${ADMIN}/signed-out`],
      backchannel_logout_uri: `${ADMIN}/auth/backchannel-logout`,
      backchannel_logout_session_required: true,
      audience: [ADMIN_API_AUDIENCE],
      scopes: ['openid', ...ADMIN_API_SCOPES],
      require_pkce: true,
    });
    // The admin console is never first party: its admin sees the consent.
    expect(admin?.first_party_profile).toBeUndefined();

    // The migration runner writes the same client from ACCOUNT_CONSOLE_URL.
    const provisioned = accountConsoleClientColumns(
      accountConsoleClientSpecSchema.parse({
        url: ACCOUNT,
        jwks: account?.jwks,
      })
    );
    expect(account).toMatchObject({
      client_id: 'account-console',
      token_endpoint_auth_method: provisioned.tokenEndpointAuthMethod,
      grant_types: provisioned.grantTypes,
      redirect_uris: provisioned.redirectUris,
      post_logout_redirect_uris: provisioned.postLogoutRedirectUris,
      audience: provisioned.audience,
      scopes: provisioned.scopes,
      require_pkce: provisioned.requirePkce,
      first_party_profile: provisioned.firstPartyProfile,
      first_party_reason: provisioned.firstPartyReason,
    });

    // One line for each console, whose private key is the manifest's key.
    const lines = stdout.trimEnd().split('\n');
    const keys = lines.map((line) => /^([A-Z_]+)='(\{[^']+\})'$/.exec(line));
    expect(keys.map((match) => match?.[1])).toEqual([
      'ACCOUNT_CONSOLE_CLIENT_KEY',
      'ADMIN_CONSOLE_CLIENT_KEY',
    ]);
    const [accountKey, adminKey] = keys.map(
      (match) => JSON.parse(match?.[2] ?? '') as Jwk
    );
    const privateHalf = expect.stringMatching(/^[A-Za-z0-9_-]{43}$/);
    expect(accountKey).toEqual({ ...account?.jwks?.keys[0], d: privateHalf });
    expect(adminKey).toEqual({ ...admin?.jwks?.keys[0], d: privateHalf });
    expect(readFileSync(manifestFile, 'utf8')).not.toContain('"d"');
  });

  it('takes the realm by name, and http on this machine alone', () => {
    const local = [
      '--admin-url',
      'http://localhost:3004',
      '--account-url',
      'http://127.0.0.1:3003',
    ];
    expect(
      script(...local, '--manifest', manifestFile, '--realm', 'operators')
        .status
    ).toBe(0);
    const manifest = JSON.parse(readFileSync(manifestFile, 'utf8'));
    expect(manifest).toMatchObject({ realm: 'operators' });
    // The realm sends logout tokens over https alone.
    expect(manifest.clients[0]).not.toHaveProperty('backchannel_logout_uri');
  });

  it.each([
    [
      'plain http off this machine',
      ['--admin-url', 'http://admin.example.com'],
      '--admin-url',
    ],
    [
      'a URL with a path',
      ['--account-url', `${ACCOUNT}/console`],
      '--account-url',
    ],
    ['no manifest file', ['--manifest', ''], '--manifest'],
    ['an option it does not know', ['--unknown'], '--unknown'],
  ])('refuses %s, and prints no key', (_name, args, named) => {
    const { status, stdout, stderr } = script(
      ...urls,
      '--manifest',
      manifestFile,
      ...args
    );
    expect(status).toBe(2);
    expect(stdout).toBe('');
    expect(stderr).toContain(named);
  });
});
