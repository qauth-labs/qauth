import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { PNG } from 'pngjs';
import {
  afterAll,
  assert,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import {
  ADMIN_LISTENER_ENVIRONMENT,
  adminCallHeaders,
  signBoundAccessToken,
} from '../testing/admin-dpop';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import {
  chunkTypes,
  ihdr,
  OTHER_FORMATS,
  PNG_SIGNATURE,
  pngChunk,
  rgbaPng,
  textChunk,
} from '../testing/png-fixtures';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * THE LOGO OF A CLIENT (#1511, ADR-020 Appendix "Clients"), against a real
 * Postgres and Redis: an admin uploads it through
 * `PUT /admin/v1-rc.0/realms/{realmId}/clients/{clientId}/logo`; the server
 * refuses one of the wrong type or over the size limit, stores only a PNG it
 * re-encoded itself, and serves it from the realm's origin at a path that
 * names its SHA-256.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');

/** A marker the uploads carry beside their pixels: it must never be stored. */
const MARKER = 'qauth-client-logo-marker-4b81e2d7';

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair | undefined;
let dockerUp = false;

beforeAll(async () => {
  dockerUp = await requireDockerOrSkip();
  if (!dockerUp) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
}, 240_000);

afterAll(async () => {
  await infra?.teardown();
});

interface StoredRow {
  oauth_client_id: string;
  width: number;
  height: number;
  image: Buffer;
  sha256: string;
}

interface LogoBody {
  sha256: string;
  path: string;
  image?: string;
}

describe('the logo of a client (#1511, real containers)', () => {
  let booted: BootedAuthServer | undefined;
  let realm = { id: '', issuer: '' };
  let clientId = '';

  beforeAll(async () => {
    if (!dockerUp || !infra || !jwt) return;
    booted = await bootAuthServer(
      { ...baseEnvironment(infra, jwt), ...ADMIN_LISTENER_ENVIRONMENT },
      // The server's own operation registry and admin routes.
      { adminListener: async () => ({}) }
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || !booted) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
    const found = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!found?.issuer) throw new Error('default realm missing');
    realm = { id: found.id, issuer: found.issuer };
    clientId = await storedClient('invoices-web');
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  function admin(): FastifyInstance {
    if (!booted?.admin) throw new Error('admin listener not booted');
    return booted.admin;
  }

  /** An admin of the default realm with `role` on it. */
  async function adminWith(
    role: 'viewer' | 'editor' | 'security-admin',
    scope = ALL_ADMIN_SCOPES
  ) {
    const userId = (
      await app().repositories.users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      )
    ).id;
    await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: role },
      targetRealmId: realm.id,
      createdBy: null,
    });
    const token = await signBoundAccessToken(app(), realm, {
      sub: userId,
      clientId: 'admin-console',
      aud: ADMIN,
      scope,
    });
    return { userId, token };
  }

  const realmPath = () => `/admin/v1-rc.0/realms/${realm.id}`;

  /** A call with `token` under the `DPoP` scheme and a fresh proof of its key (#520). */
  async function send(
    method: 'GET' | 'PUT' | 'DELETE',
    url: string,
    token: string,
    payload?: unknown,
    headers: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    return admin().inject({
      method,
      url,
      headers: { ...(await adminCallHeaders(token, method, url)), ...headers },
      ...(payload === undefined
        ? {}
        : { payload: payload as Record<string, unknown> }),
    });
  }

  /** A client of the default realm, stored as another path stores it. */
  async function storedClient(
    id: string,
    overrides: Record<string, unknown> = {}
  ) {
    const row = await app().repositories.oauthClients.create({
      realmId: realm.id,
      clientId: id,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'Invoices web',
      redirectUris: ['https://client.example.com/callback'],
      grantTypes: ['authorization_code'],
      enabled: true,
      ...overrides,
    } as Parameters<
      FastifyInstance['repositories']['oauthClients']['create']
    >[0]);
    return row.id;
  }

  const logoPath = (client = clientId) =>
    `${realmPath()}/clients/${client}/logo`;

  /** Upload `bytes` as the client's logo, replacing what `ifMatch` names. */
  const upload = (
    token: string,
    bytes: Buffer,
    {
      client = clientId,
      ifMatch = '"none"',
    }: { client?: string; ifMatch?: string } = {}
  ) =>
    send(
      'PUT',
      logoPath(client),
      token,
      { image: bytes.toString('base64') },
      { 'if-match': ifMatch }
    );

  /** What a browser gets at `path` of the realm's origin, or of `host`. */
  const served = (path: string, host = new URL(realm.issuer).host) =>
    app().inject({ method: 'GET', url: path, headers: { host } });

  async function storedLogos(): Promise<StoredRow[]> {
    const { rows } = await app().dbPool.query<StoredRow>(
      'SELECT oauth_client_id, width, height, image, sha256 FROM oauth_client_logos'
    );
    return rows;
  }

  it('decodes an upload on a thread of its own, never on the one that serves requests', async () => {
    const editor = await adminWith('editor');
    const decoded = vi.spyOn(PNG.sync, 'read');
    try {
      const response = await upload(editor.token, rgbaPng(64, 64));
      expect(response.statusCode, response.body).toBe(200);
      expect(decoded).not.toHaveBeenCalled();
    } finally {
      decoded.mockRestore();
    }
  });

  it('stores a re-encoded PNG and serves it from the realm’s origin, at the path the admin API names', async () => {
    const editor = await adminWith('editor');
    const viewer = await adminWith('viewer', 'qauth:admin:read');
    const sent = rgbaPng(40, 24, {
      before: [textChunk('Comment', MARKER)],
      trailing: Buffer.from(`<script>${MARKER}</script>`, 'latin1'),
    });

    const response = await upload(editor.token, sent);

    expect(response.statusCode, response.body).toBe(200);
    const [row] = await storedLogos();
    assert.isDefined(row);
    expect(row).toMatchObject({
      oauth_client_id: clientId,
      width: 40,
      height: 24,
    });
    expect(row.image.equals(sent)).toBe(false);
    expect(chunkTypes(row.image)).toEqual(['IHDR', 'IDAT', 'IEND']);
    expect(row.image.includes(Buffer.from(MARKER, 'latin1'))).toBe(false);
    const logo = response.json<LogoBody>();
    expect(logo).toMatchObject({
      mediaType: 'image/png',
      width: 40,
      height: 24,
    });
    expect(response.headers['etag']).toBe(`"${row.sha256}"`);
    expect(logo.path).toBe(
      `/interaction/v1-rc.0/client/${clientId}/logo/${row.sha256}`
    );

    const read = await send('GET', logoPath(), viewer.token);
    expect(read.statusCode, read.body).toBe(200);
    expect(read.json<LogoBody>().image).toBe(row.image.toString('base64'));

    // The realm's origin serves the stored image, and says it runs nothing.
    const picture = await served(logo.path);
    expect(picture.statusCode).toBe(200);
    expect(picture.rawPayload.equals(row.image)).toBe(true);
    expect(picture.headers).toMatchObject({
      'content-type': 'image/png',
      'cache-control': 'public, max-age=31536000, immutable',
      'x-content-type-options': 'nosniff',
      'content-security-policy':
        "default-src 'none'; frame-ancestors 'none'; sandbox",
    });

    // Another realm's origin does not.
    await app().repositories.realms.createWithPrimaryHost(
      {
        name: 'elsewhere',
        issuer: 'https://elsewhere.example.com',
        enabled: true,
      },
      'elsewhere.example.com'
    );
    expect((await served(logo.path, 'elsewhere.example.com')).statusCode).toBe(
      404
    );
  });

  // Acceptance criterion of #1511: a logo of the wrong type is refused.
  it.each(['image/jpeg', 'image/gif', 'image/svg+xml', 'image/webp'] as const)(
    'refuses %s with 422 and stores nothing',
    async (type) => {
      const editor = await adminWith('editor');
      const response = await upload(editor.token, OTHER_FORMATS[type]);
      expect(response.statusCode, response.body).toBe(422);
      expect(response.json()).toMatchObject({
        code: 'unprocessable_content',
        errors: [{ pointer: '/image' }],
      });
      expect(response.body).toContain(type);
      expect(await storedLogos()).toEqual([]);
    }
  );

  // Acceptance criterion of #1511: a logo over the size limit is refused.
  it('refuses a logo over 256 KiB with 413, and one over 1024 pixels a side with 422, and stores nothing', async () => {
    const editor = await adminWith('editor');
    const small = rgbaPng(8, 8);
    const padded = Buffer.concat([
      small,
      Buffer.alloc(256 * 1024 + 1 - small.length),
    ]);
    // The first is over the image's limit, the second over the body's.
    for (const bytes of [padded, Buffer.alloc(400 * 1024, 1)]) {
      const refused = await upload(editor.token, bytes);
      expect(refused.statusCode, refused.body).toBe(413);
      expect(refused.json()).toMatchObject({ code: 'content_too_large' });
    }

    const wide = Buffer.concat([
      PNG_SIGNATURE,
      ihdr(1025, 8),
      pngChunk('IDAT', Buffer.alloc(16)),
      pngChunk('IEND'),
    ]);
    const tooWide = await upload(editor.token, wide);
    expect(tooWide.statusCode, tooWide.body).toBe(422);
    expect(tooWide.json()).toMatchObject({ errors: [{ pointer: '/image' }] });
    expect(await storedLogos()).toEqual([]);
  });

  it('replaces only the logo If-Match names, and stops serving one that is replaced or deleted', async () => {
    const editor = await adminWith('editor');
    const first = await upload(editor.token, rgbaPng(4, 4));
    expect(first.statusCode, first.body).toBe(200);
    // "none" no longer holds: a logo is stored.
    expect((await upload(editor.token, rgbaPng(5, 5))).statusCode).toBe(412);
    const second = await upload(editor.token, rgbaPng(6, 6), {
      ifMatch: String(first.headers['etag']),
    });
    expect(second.statusCode, second.body).toBe(200);
    expect((await served(first.json<LogoBody>().path)).statusCode).toBe(404);
    expect((await served(second.json<LogoBody>().path)).statusCode).toBe(200);

    const deleted = await send('DELETE', logoPath(), editor.token);
    expect(deleted.statusCode, deleted.body).toBe(204);
    expect((await served(second.json<LogoBody>().path)).statusCode).toBe(404);
    expect((await send('DELETE', logoPath(), editor.token)).statusCode).toBe(
      404
    );
    expect(await storedLogos()).toEqual([]);
  });

  it('refuses a viewer, a token without qauth:admin:write, and a client its metadata document describes', async () => {
    for (const caller of [
      await adminWith('viewer'),
      await adminWith('editor', 'qauth:admin:read'),
    ]) {
      expect((await upload(caller.token, rgbaPng(4, 4))).statusCode).toBe(403);
    }
    const document = 'https://app.example.com/oauth/client.json';
    const cimd = await storedClient(document, {
      metadata: { registrationType: 'cimd' },
    });
    const editor = await adminWith('editor');
    const refused = await upload(editor.token, rgbaPng(4, 4), { client: cimd });
    expect(refused.statusCode, refused.body).toBe(409);
    expect(refused.json<{ detail: string }>().detail).toContain(document);
    expect(await storedLogos()).toEqual([]);
  });

  it('records a logo in the audit log by its size and digest, never its bytes', async () => {
    const editor = await adminWith('editor');
    expect((await upload(editor.token, rgbaPng(12, 10))).statusCode).toBe(200);
    const [row] = await storedLogos();
    assert.isDefined(row);
    const { rows } = await app().dbPool.query<{
      operation_class: string;
      masked_diff: unknown;
    }>(
      `SELECT operation_class, masked_diff FROM admin_audit_log
        WHERE realm_id = $1 AND operation_id = 'clients.logo.put'`,
      [realm.id]
    );
    expect(rows).toEqual([
      {
        operation_class: 'write',
        masked_diff: expect.objectContaining({
          after: expect.objectContaining({
            logo: expect.objectContaining({
              width: 12,
              height: 10,
              sha256: row.sha256,
            }),
          }),
        }),
      },
    ]);
    expect(JSON.stringify(rows)).not.toContain(
      row.image.toString('base64').slice(0, 40)
    );
  });
});
