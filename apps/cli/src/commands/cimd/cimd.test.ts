import { beforeEach, describe, expect, it, vi } from 'vitest';

const { fetchCimdDocument } = vi.hoisted(() => ({
  fetchCimdDocument: vi.fn(),
}));
vi.mock('./fetch-document', () => ({ fetchCimdDocument }));

import { runCli } from '../../cli';
import { EXIT } from '../../exit-codes';
import {
  CLIENT_ID,
  fakeServer,
  type Handler,
  json,
  problem,
  REALM_ID,
  serviceAccountKeyFile,
  testRuntime,
} from '../../testing/fake-server';

/**
 * `qauth cimd validate <url>` (#604): without a server it runs the rules that
 * need no realm's policy on its own guarded fetch; with `--realm` it asks the
 * admin API's `cimd.validate`. Either way it prints each finding with its
 * fix, never the document, and exits 1 on an error finding.
 */

const URL_OF_DOCUMENT = 'https://app.example.com/oauth/client.json';
const VALIDATE = `/admin/v1-rc.0/realms/${REALM_ID}/cimd/validate`;
const key = serviceAccountKeyFile();
const credentials = { QAUTH_KEY_FILE: key.path, QAUTH_CLIENT_ID: CLIENT_ID };

const document = (overrides: Record<string, unknown> = {}) => ({
  client_id: URL_OF_DOCUMENT,
  client_name: 'Example MCP client',
  redirect_uris: ['https://app.example.com/callback'],
  grant_types: ['authorization_code'],
  response_types: ['code'],
  token_endpoint_auth_method: 'none',
  ...overrides,
});

async function cli(argv: string[], routes: Record<string, Handler> = {}) {
  const server = fakeServer(routes);
  const io = testRuntime(server.fetch, credentials);
  const code = await runCli(argv, io.runtime);
  return { code, ...io, received: server.received };
}

beforeEach(() => {
  fetchCimdDocument.mockReset();
});

describe('qauth cimd validate, without a server', () => {
  it('exits 0 for a document every rule takes, and says no realm policy was applied', async () => {
    fetchCimdDocument.mockResolvedValueOnce({ ok: true, json: document() });
    const result = await cli(['cimd', 'validate', URL_OF_DOCUMENT]);
    expect(result.code).toBe(EXIT.ok);
    expect(fetchCimdDocument).toHaveBeenCalledWith(URL_OF_DOCUMENT);
    expect(result.stdout()).toContain('QAuth would accept the document');
    expect(result.stdout()).toContain("no realm's CIMD policy");
    expect(result.received).toEqual([]);
  });

  it('exits 1 on an error finding and prints its fix, its member and its code', async () => {
    fetchCimdDocument.mockResolvedValueOnce({
      ok: true,
      json: document({ redirect_uris: ['http://app.example.com/callback'] }),
    });
    const result = await cli(['cimd', 'validate', URL_OF_DOCUMENT]);
    expect(result.code).toBe(EXIT.error);
    expect(result.stdout()).toContain('QAuth would refuse the client');
    expect(result.stdout()).toContain('Errors (1)');
    expect(result.stdout()).toContain(
      '  redirect_uris[0]: The redirect URI uses plain http to a host that is not a loopback address.'
    );
    expect(result.stdout()).toContain(
      '    How to fix: Use https, or plain http only to 127.0.0.1, [::1] or localhost (RFC 8252 §7.3).'
    );
    expect(result.stdout()).toContain(
      '    Code: redirect_uri_http_not_loopback'
    );
  });

  it('exits 0 for warnings and notes alone', async () => {
    fetchCimdDocument.mockResolvedValueOnce({
      ok: true,
      json: document({ grant_types: ['authorization_code', 'implicit'] }),
    });
    const result = await cli(['cimd', 'validate', URL_OF_DOCUMENT]);
    expect(result.code).toBe(EXIT.ok);
    expect(result.stdout()).toMatch(/Notes \(1\)|Warnings \(1\)/);
  });

  it('refuses a URL that is no CIMD client_id before anything is fetched', async () => {
    const result = await cli([
      'cimd',
      'validate',
      'http://app.example.com/oauth/client.json',
    ]);
    expect(result.code).toBe(EXIT.error);
    expect(fetchCimdDocument).not.toHaveBeenCalled();
    expect(result.stdout()).toContain('Code: url_');
  });

  it('says why an address that is not public was not fetched', async () => {
    fetchCimdDocument.mockResolvedValueOnce({
      ok: false,
      problem: { kind: 'address' },
    });
    const result = await cli([
      'cimd',
      'validate',
      'https://intranet.example.com/client.json',
    ]);
    expect(result.code).toBe(EXIT.error);
    expect(result.stdout()).toContain('not even for a development client');
    expect(result.stdout()).toContain('Code: fetch_address_not_public');
  });

  it('exits 1 when the document cannot be read now, with the unavailable verdict', async () => {
    fetchCimdDocument.mockResolvedValueOnce({
      ok: false,
      problem: { kind: 'timeout' },
    });
    const result = await cli(['cimd', 'validate', URL_OF_DOCUMENT]);
    expect(result.code).toBe(EXIT.error);
    expect(result.stdout()).toContain('QAuth cannot read the document now');
  });

  it('prints the verdict and the findings as JSON with --json, and no part of the document', async () => {
    fetchCimdDocument.mockResolvedValueOnce({
      ok: true,
      json: document({
        client_name: 'SECRET-MARKER',
        redirect_uris: ['http://app.example.com/SECRET-MARKER'],
      }),
    });
    const result = await cli(['cimd', 'validate', URL_OF_DOCUMENT, '--json']);
    expect(result.code).toBe(EXIT.error);
    const printed = JSON.parse(result.stdout()) as Record<string, unknown>;
    expect(printed['verdict']).toBe('refused');
    expect(printed['policy']).toBe('none');
    expect(printed['findings']).toEqual([
      expect.objectContaining({
        code: 'redirect_uri_http_not_loopback',
        field: 'redirect_uris[0]',
      }),
    ]);
    expect(result.stdout()).not.toContain('SECRET-MARKER');
    expect(result.stdout()).not.toContain('reason');
  });

  it.each([
    [['cimd', 'validate'], 'Give the URL of the document.'],
    [
      ['cimd', 'validate', URL_OF_DOCUMENT, 'extra'],
      'Unexpected argument: extra.',
    ],
    [
      [
        'cimd',
        'validate',
        URL_OF_DOCUMENT,
        '--admin-url',
        'https://admin.example.test',
      ],
      '--admin-url is for the admin API: give --realm with it.',
    ],
    [
      ['cimd', 'validate', URL_OF_DOCUMENT, '--realm', 'acme'],
      '--realm must be a UUID',
    ],
  ])('exits 2 for %j, fetching nothing', async (argv, message) => {
    const result = await cli(argv);
    expect(result.code).toBe(EXIT.usage);
    expect(result.stderr()).toContain(message);
    expect(fetchCimdDocument).not.toHaveBeenCalled();
    expect(result.received).toEqual([]);
  });
});

describe('qauth cimd validate --realm, through the admin API', () => {
  const refused = {
    verdict: 'refused',
    findings: [
      {
        code: 'cimd_host_not_trusted',
        severity: 'error',
        field: 'url',
        message: 'The realm trusts no host of this name.',
        hint: 'Ask the realm’s operator to add the host to its allow list.',
      },
    ],
  };

  it('posts the URL to cimd.validate and exits 1 on an error finding', async () => {
    const result = await cli(
      ['cimd', 'validate', URL_OF_DOCUMENT, '--realm', REALM_ID],
      {
        [`POST ${VALIDATE}`]: () => json(200, refused),
      }
    );
    expect(result.code).toBe(EXIT.error);
    const call = result.received.find((request) =>
      request.url.endsWith(VALIDATE)
    );
    expect(call?.method).toBe('POST');
    expect(JSON.parse(call?.body ?? 'null')).toEqual({ url: URL_OF_DOCUMENT });
    expect(call?.headers['authorization']).toBe('DPoP admin-token');
    expect(fetchCimdDocument).not.toHaveBeenCalled();
    expect(result.stdout()).toContain('This realm would refuse the client');
    expect(result.stdout()).toContain(
      '  url: The realm trusts no host of this name.'
    );
    expect(result.stdout()).not.toContain("no realm's CIMD policy");
  });

  it('asks for qauth:admin:read only', async () => {
    const result = await cli(
      ['cimd', 'validate', URL_OF_DOCUMENT, '--realm', REALM_ID],
      {
        [`POST ${VALIDATE}`]: () =>
          json(200, { verdict: 'accepted', findings: [] }),
      }
    );
    expect(result.code).toBe(EXIT.ok);
    const token = result.received.find((request) =>
      request.url.endsWith('/oauth/token')
    );
    expect(new URLSearchParams(token?.body ?? '').get('scope')).toBe(
      'qauth:admin:read'
    );
    expect(result.stdout()).toBe('This realm would accept the client.\n');
  });

  it('exits 1 with the problem the admin API answered', async () => {
    const result = await cli(
      ['cimd', 'validate', URL_OF_DOCUMENT, '--realm', REALM_ID],
      {
        [`POST ${VALIDATE}`]: () =>
          problem(403, 'forbidden', 'Missing clients.read.'),
      }
    );
    expect(result.code).toBe(EXIT.error);
    expect(result.stderr()).toContain(
      'The validation was refused: Missing clients.read.'
    );
  });

  it('exits 1 for an answer that is not a validation, printing none of it', async () => {
    const result = await cli(
      ['cimd', 'validate', URL_OF_DOCUMENT, '--realm', REALM_ID],
      {
        [`POST ${VALIDATE}`]: () =>
          json(200, { verdict: 'accepted', findings: [{ code: 1 }] }),
      }
    );
    expect(result.code).toBe(EXIT.error);
    expect(result.stderr()).toBe(
      'qauth: The admin API answered something that is not a validation.\n'
    );
    expect(result.stdout()).toBe('');
  });

  it('prints control characters of an answer escaped', async () => {
    const result = await cli(
      ['cimd', 'validate', URL_OF_DOCUMENT, '--realm', REALM_ID],
      {
        [`POST ${VALIDATE}`]: () =>
          json(200, {
            verdict: 'refused',
            findings: [
              { ...refused.findings[0], message: 'Red\u001b[31m alert' },
            ],
          }),
      }
    );
    expect(result.stdout()).toContain('Red\\u{001B}[31m alert');
    expect(result.stdout()).not.toContain('\u001b');
  });
});
