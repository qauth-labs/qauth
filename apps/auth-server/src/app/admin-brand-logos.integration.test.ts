import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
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
import type { TestApprovalFactor } from '../testing/approval-factor';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  provisionRealmKeys,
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
 * THE BRAND LOGO UPLOAD (#695), against a real Postgres and Redis: an admin
 * uploads a realm's logo for a colour scheme through
 * `PUT /admin/v1-rc.0/realms/{realmId}/brand/logos/{scheme}`; the server
 * refuses a logo of the wrong type or over the size cap, and stores only a
 * PNG it re-encoded itself. The audit row of an upload names the logo by its
 * dimensions, size and SHA-256, never by its bytes.
 *
 * The same suite holds the retention criterion of #695: an admin event
 * retention under 90 days is refused, and a longer one is stored once its
 * approval is given.
 *
 * The suite boots the real app with the admin listener and the server's own
 * operation registry, as `admin-realm-policy-preview.integration.test.ts`
 * does. Each test acts on a realm of its own.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const MERGE_PATCH = 'application/merge-patch+json';

/** A marker the uploads carry beside their pixels: it must never be stored. */
const MARKER = 'qauth-logo-marker-7d3a9c1e';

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
  scheme: string;
  media_type: string;
  width: number;
  height: number;
  image: Buffer;
  sha256: string;
}

interface AuditRow {
  operation_id: string;
  operation_class: string;
  outcome: string;
  masked_diff: unknown;
}

/** The RGBA pixels of a PNG. */
const pixelsOf = (png: Buffer) => {
  const decoded = PNG.sync.read(png);
  return {
    width: decoded.width,
    height: decoded.height,
    data: Buffer.from(decoded.data),
  };
};

describe('the brand logo upload and the admin event retention (#695, real containers)', () => {
  let booted: BootedAuthServer | undefined;
  let test: TestApprovalFactor;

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
    // Imported once the boot reset the modules, as the engine is.
    const { createTestApprovalFactor } =
      await import('../testing/approval-factor');
    test = createTestApprovalFactor();
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  function admin(): FastifyInstance {
    if (!booted?.admin) throw new Error('admin listener not booted');
    return booted.admin;
  }

  async function operatorRealm(): Promise<{ id: string; issuer: string }> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('default realm missing');
    return { id: realm.id, issuer: realm.issuer };
  }

  /** A realm of the test's own, with its keys. */
  async function tenant(name: string): Promise<{ id: string }> {
    const host = `${name}.example.com`;
    const { realm } = await app().repositories.realms.createWithPrimaryHost(
      { name, issuer: `https://${host}`, enabled: true },
      host
    );
    await provisionRealmKeys(app(), name);
    return { id: realm.id };
  }

  /** An operator-realm admin with `role` on `realmId`: its token and its account as an approver. */
  async function adminWith(
    realmId: string,
    role: 'viewer' | 'editor' | 'security-admin',
    scope = ALL_ADMIN_SCOPES
  ) {
    const operator = await operatorRealm();
    const userId = (
      await app().repositories.users.create(
        { realmId: operator.id },
        testPrimaryCredential()
      )
    ).id;
    await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: role },
      targetRealmId: realmId,
      createdBy: null,
    });
    const token = await signBoundAccessToken(app(), operator, {
      sub: userId,
      clientId: 'admin-console',
      aud: ADMIN,
      scope,
    });
    return {
      userId,
      token,
      approver: { realmId: operator.id, accountId: userId },
    };
  }

  const realmPath = (realmId: string) => `/admin/v1-rc.0/realms/${realmId}`;
  const logosPath = (realmId: string) => `${realmPath(realmId)}/brand/logos`;
  const logoPath = (realmId: string, scheme: string) =>
    `${logosPath(realmId)}/${scheme}`;

  /** A call with `token` under the `DPoP` scheme and a fresh proof of its key (#520). */
  async function send(
    method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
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

  /** Upload `bytes` as the logo of `scheme`, replacing what `ifMatch` names. */
  async function upload(
    realmId: string,
    token: string,
    bytes: Buffer,
    {
      scheme = 'light',
      ifMatch = '"none"',
    }: { scheme?: string; ifMatch?: string | null } = {}
  ) {
    return send(
      'PUT',
      logoPath(realmId, scheme),
      token,
      { image: bytes.toString('base64') },
      ifMatch === null ? {} : { 'if-match': ifMatch }
    );
  }

  async function storedLogos(realmId: string): Promise<StoredRow[]> {
    const { rows } = await app().dbPool.query<StoredRow>(
      `SELECT scheme, media_type, width, height, image, sha256
         FROM realm_brand_logos WHERE realm_id = $1 ORDER BY scheme`,
      [realmId]
    );
    return rows;
  }

  async function auditRows(realmId: string): Promise<AuditRow[]> {
    const { rows } = await app().dbPool.query<AuditRow>(
      `SELECT operation_id, operation_class, outcome, masked_diff
         FROM admin_audit_log WHERE realm_id = $1 ORDER BY seq`,
      [realmId]
    );
    return rows;
  }

  it('decodes an upload on a thread of its own, never on the one that serves requests', async () => {
    const realm = await tenant('logo-thread');
    const editor = await adminWith(realm.id, 'editor');
    const decoded = vi.spyOn(PNG.sync, 'read');
    try {
      const response = await upload(realm.id, editor.token, rgbaPng(64, 64));
      expect(response.statusCode, response.body).toBe(200);
      expect(decoded).not.toHaveBeenCalled();
    } finally {
      decoded.mockRestore();
    }
  });

  // Acceptance criterion of #695: a stored logo is re-encoded.
  it('stores a re-encoded PNG of the same pixels, without the text or the bytes after its end', async () => {
    const realm = await tenant('alpha');
    const editor = await adminWith(realm.id, 'editor');
    const sent = rgbaPng(40, 24, {
      before: [textChunk('Comment', MARKER)],
      trailing: Buffer.from(`<script>${MARKER}</script>`, 'latin1'),
    });

    const response = await upload(realm.id, editor.token, sent);

    expect(response.statusCode, response.body).toBe(200);
    const [row] = await storedLogos(realm.id);
    assert.isDefined(row);
    expect(row).toMatchObject({
      scheme: 'light',
      media_type: 'image/png',
      width: 40,
      height: 24,
    });
    expect(row.image.equals(sent)).toBe(false);
    expect(row.image.subarray(0, 8).equals(PNG_SIGNATURE)).toBe(true);
    expect(chunkTypes(row.image)).toEqual(['IHDR', 'IDAT', 'IEND']);
    expect(row.image.includes(Buffer.from(MARKER, 'latin1'))).toBe(false);
    expect(row.image.subarray(-12).equals(pngChunk('IEND'))).toBe(true);
    const withoutTrailing = sent.subarray(0, sent.indexOf('IEND') + 8);
    expect(pixelsOf(row.image)).toEqual(pixelsOf(withoutTrailing));
    expect(response.json()).toEqual({
      scheme: 'light',
      mediaType: 'image/png',
      width: 40,
      height: 24,
      size: row.image.length,
      sha256: row.sha256,
      updatedAt: expect.any(String),
    });
    expect(response.headers['etag']).toBe(`"${row.sha256}"`);

    // The list shows it without its bytes; the read gives the stored PNG back.
    const viewer = await adminWith(realm.id, 'viewer', 'qauth:admin:read');
    const listed = await send('GET', logosPath(realm.id), viewer.token);
    expect(listed.statusCode, listed.body).toBe(200);
    expect(listed.json()).toEqual({ light: response.json(), dark: null });
    const read = await send('GET', logoPath(realm.id, 'light'), viewer.token);
    expect(read.statusCode, read.body).toBe(200);
    expect(
      Buffer.from(read.json<{ image: string }>().image, 'base64').equals(
        row.image
      )
    ).toBe(true);
    expect(read.headers['etag']).toBe(`"${row.sha256}"`);
    expect(
      (await send('GET', logoPath(realm.id, 'dark'), viewer.token)).statusCode
    ).toBe(404);
  });

  // Acceptance criterion of #695: a logo of the wrong type is refused.
  it.each(['image/jpeg', 'image/gif', 'image/svg+xml', 'image/webp'] as const)(
    'refuses %s with 422 and stores nothing',
    async (type) => {
      const realm = await tenant('alpha');
      const editor = await adminWith(realm.id, 'editor');

      const response = await upload(
        realm.id,
        editor.token,
        OTHER_FORMATS[type]
      );

      expect(response.statusCode, response.body).toBe(422);
      expect(response.json()).toMatchObject({
        code: 'unprocessable_content',
        errors: [{ pointer: '/image' }],
      });
      expect(response.body).toContain(type);
      expect(await storedLogos(realm.id)).toEqual([]);
    }
  );

  // Acceptance criterion of #695: a logo over the size cap is refused.
  it('refuses an image over 256 KiB, and a body over the limit, with 413, and stores nothing', async () => {
    const realm = await tenant('alpha');
    const editor = await adminWith(realm.id, 'editor');
    const justOver = rgbaPng(8, 8);
    const padded = Buffer.concat([
      justOver,
      Buffer.alloc(256 * 1024 + 1 - justOver.length),
    ]);
    expect(padded.length).toBe(256 * 1024 + 1);

    const overCap = await upload(realm.id, editor.token, padded);
    expect(overCap.statusCode, overCap.body).toBe(413);
    expect(overCap.json()).toMatchObject({ code: 'content_too_large' });

    const overLimit = await upload(
      realm.id,
      editor.token,
      Buffer.alloc(400 * 1024, 1)
    );
    expect(overLimit.statusCode, overLimit.body).toBe(413);
    expect(overLimit.json()).toMatchObject({ code: 'content_too_large' });

    expect(await storedLogos(realm.id)).toEqual([]);
  });

  it('refuses a PNG whose IHDR claims 4096 by 4096 pixels, and a malformed one', async () => {
    const realm = await tenant('alpha');
    const editor = await adminWith(realm.id, 'editor');
    const huge = Buffer.concat([
      PNG_SIGNATURE,
      ihdr(4096, 4096),
      pngChunk('IDAT', Buffer.alloc(16)),
      pngChunk('IEND'),
    ]);

    const tooBig = await upload(realm.id, editor.token, huge);
    expect(tooBig.statusCode, tooBig.body).toBe(422);
    expect(tooBig.json()).toMatchObject({ errors: [{ pointer: '/image' }] });

    const broken = Buffer.from(rgbaPng(4, 4));
    broken.writeUInt8(
      broken.readUInt8(broken.length - 13) ^ 0xff,
      broken.length - 13
    );
    expect((await upload(realm.id, editor.token, broken)).statusCode).toBe(422);
    expect(await storedLogos(realm.id)).toEqual([]);
  });

  it('refuses an upload by a viewer, and one without the right scope', async () => {
    const realm = await tenant('alpha');
    const viewer = await adminWith(realm.id, 'viewer');
    const readOnly = await adminWith(realm.id, 'editor', 'qauth:admin:read');

    for (const caller of [viewer, readOnly]) {
      const response = await upload(realm.id, caller.token, rgbaPng(4, 4));
      expect(response.statusCode, response.body).toBe(403);
    }
    expect(await storedLogos(realm.id)).toEqual([]);
  });

  it('replaces only the logo If-Match names', async () => {
    const realm = await tenant('alpha');
    const editor = await adminWith(realm.id, 'editor');

    expect(
      (await upload(realm.id, editor.token, rgbaPng(4, 4), { ifMatch: null }))
        .statusCode
    ).toBe(428);
    const first = await upload(realm.id, editor.token, rgbaPng(4, 4));
    expect(first.statusCode, first.body).toBe(200);
    const etag = first.headers['etag'] as string;

    // "none" no longer holds: a logo is stored.
    expect(
      (await upload(realm.id, editor.token, rgbaPng(5, 5))).statusCode
    ).toBe(412);
    const second = await upload(realm.id, editor.token, rgbaPng(6, 6), {
      ifMatch: etag,
    });
    expect(second.statusCode, second.body).toBe(200);
    expect(
      (await upload(realm.id, editor.token, rgbaPng(7, 7), { ifMatch: etag }))
        .statusCode
    ).toBe(412);
    const any = await upload(realm.id, editor.token, rgbaPng(8, 8), {
      ifMatch: '*',
    });
    expect(any.statusCode, any.body).toBe(200);
    const [row] = await storedLogos(realm.id);
    assert.isDefined(row);
    expect([row.width, row.height]).toEqual([8, 8]);
  });

  it('deletes a logo, and answers 404 when none is stored', async () => {
    const realm = await tenant('alpha');
    const editor = await adminWith(realm.id, 'editor');
    await upload(realm.id, editor.token, rgbaPng(4, 4), { scheme: 'dark' });
    expect(await storedLogos(realm.id)).toHaveLength(1);

    const viewer = await adminWith(realm.id, 'viewer');
    expect(
      (await send('DELETE', logoPath(realm.id, 'dark'), viewer.token))
        .statusCode
    ).toBe(403);
    const deleted = await send(
      'DELETE',
      logoPath(realm.id, 'dark'),
      editor.token
    );
    expect(deleted.statusCode, deleted.body).toBe(204);
    expect(await storedLogos(realm.id)).toEqual([]);
    expect(
      (await send('DELETE', logoPath(realm.id, 'dark'), editor.token))
        .statusCode
    ).toBe(404);
  });

  it('keeps the logo out of the audit log: its dimensions, size and digest, never its bytes', async () => {
    const realm = await tenant('alpha');
    const editor = await adminWith(realm.id, 'editor');
    const sent = rgbaPng(12, 10, { before: [textChunk('Comment', MARKER)] });
    const uploaded = await upload(realm.id, editor.token, sent);
    expect(uploaded.statusCode, uploaded.body).toBe(200);
    const [row] = await storedLogos(realm.id);
    assert.isDefined(row);
    await send('DELETE', logoPath(realm.id, 'light'), editor.token);

    const rows = (await auditRows(realm.id)).filter((entry) =>
      entry.operation_id.startsWith('realms.brand.logos.')
    );
    expect(
      rows.map((entry) => [
        entry.operation_id,
        entry.operation_class,
        entry.outcome,
      ])
    ).toEqual([
      ['realms.brand.logos.put', 'write', 'succeeded'],
      ['realms.brand.logos.delete', 'write', 'succeeded'],
    ]);
    const logo = {
      scheme: 'light',
      mediaType: 'image/png',
      width: 12,
      height: 10,
      size: row.image.length,
      sha256: row.sha256,
    };
    expect(JSON.stringify(defined(rows[0]).masked_diff)).toContain(row.sha256);
    expect(rows[0]?.masked_diff).toMatchObject({ after: { logo } });
    expect(rows[1]?.masked_diff).toMatchObject({ before: { logo } });
    const text = JSON.stringify(await auditRows(realm.id));
    for (const bytes of [sent, row.image]) {
      expect(text).not.toContain(bytes.toString('base64').slice(0, 40));
      expect(text).not.toContain(bytes.toString('hex').slice(0, 40));
    }
    expect(text).not.toContain(MARKER);
  });

  /** The realm row's admin event retention, which the retention job reads. */
  async function retentionColumn(realmId: string): Promise<number> {
    const { rows } = await app().dbPool.query<{ days: number }>(
      'SELECT admin_event_retention_days AS days FROM realms WHERE id = $1',
      [realmId]
    );
    return defined(rows[0]).days;
  }

  // Acceptance criterion of #695: admin event retention under 90 is refused.
  it('refuses an admin event retention under 90 days, and stores 120 once approved', async () => {
    const realm = await tenant('alpha');
    const { token, approver } = await adminWith(realm.id, 'security-admin');
    const realmId = realm.id;
    const realmPath = `/admin/v1-rc.0/realms/${realmId}`;
    const read = await send('GET', realmPath, token);
    expect(read.statusCode, read.body).toBe(200);
    const etag = read.headers['etag'] as string;
    const before = await retentionColumn(realmId);
    expect(before).toBeGreaterThan(120);

    const short = { retention: { adminEventDays: 89 } };
    for (const [method, url] of [
      ['PATCH', `${realmPath}/policies`],
      ['POST', `${realmPath}/policies/preview`],
    ] as const) {
      const refused = await send(method, url, token, JSON.stringify(short), {
        'content-type': MERGE_PATCH,
        'if-match': etag,
      });
      expect(refused.statusCode, refused.body).toBe(422);
      expect(refused.json()).toMatchObject({ code: 'unprocessable_content' });
      expect(
        refused
          .json<{ errors: { pointer: string }[] }>()
          .errors.map((error) => error.pointer)
      ).toEqual(['/retention/adminEventDays']);
    }
    const filedShort = await send('POST', `${realmPath}/approvals`, token, {
      operation: 'realms.policies.update',
      body: short,
    });
    expect(filedShort.statusCode, filedShort.body).toBe(422);
    expect(await retentionColumn(realmId)).toBe(before);

    // 120 days shortens the retention: a security change, which runs once approved.
    const body = { retention: { adminEventDays: 120 } };
    const unapproved = await send(
      'PATCH',
      `${realmPath}/policies`,
      token,
      JSON.stringify(body),
      {
        'content-type': MERGE_PATCH,
        'if-match': etag,
      }
    );
    expect(unapproved.statusCode, unapproved.body).toBe(403);
    expect(unapproved.json()).toMatchObject({ code: 'approval_required' });
    expect(await retentionColumn(realmId)).toBe(before);

    const filed = await send('POST', `${realmPath}/approvals`, token, {
      operation: 'realms.policies.update',
      body,
    });
    expect(filed.statusCode, filed.body).toBe(201);
    const approvalId = filed.json<{ id: string }>().id;
    const engine = await import('./admin/approvals/engine');
    const decision = {
      realmId,
      approvalId,
      approver,
      sessionIssuedAtMs: Date.now(),
    };
    const { challenge } = await engine.startApproval(
      app(),
      test.factor,
      decision
    );
    await engine.completeApproval(app(), test.factor, {
      ...decision,
      response: test.answer(challenge, approver),
    });
    const saved = await send(
      'PATCH',
      `${realmPath}/policies`,
      token,
      JSON.stringify(body),
      {
        'content-type': MERGE_PATCH,
        'if-match': etag,
        'qauth-approval': approvalId,
      }
    );
    expect(saved.statusCode, saved.body).toBe(200);
    expect(saved.json()).toMatchObject({
      policies: { retention: { adminEventDays: 120 } },
    });
    expect(await retentionColumn(realmId)).toBe(120);
  });
});
