import { randomUUID } from 'node:crypto';

import { envelopeJsonSchema } from '@qauth-labs/shared-events';
import {
  describeErrors,
  strictValidator,
} from '@qauth-labs/shared-interaction-contract/src/testing/schema-validator';
import { requireDockerOrSkip, testPrimaryCredential } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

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
  provisionRealmKeys,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';

/**
 * THE CURSOR-BASED EVENT API (#539, ADR-018 §3, ADR-019 Decisions 7 and 8),
 * against a real Postgres and Redis: `GET /admin/v1-rc.0/realms/{realmId}/events`
 * answers a realm's events in stream order, each once, as envelopes the
 * published JSON Schema validates, an admin event with its secret masked; a
 * transaction still open holds back what commits after it; a cursor that
 * does not parse or belongs to another realm is 400 `invalid_cursor`, one
 * older than what retention deleted 410 `cursor_expired`; a token for realm A
 * cannot read realm B; and each call leaves one audit row.
 *
 * The suite boots the real app with the admin listener and the server's own
 * operation registry, as `admin-realm-export.integration.test.ts` does; each
 * test acts on a realm of its own.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const SIGNED_IN = 'urn:qauth:event:user.signed_in:v1-rc.0';
const SIGNED_OUT = 'urn:qauth:event:user.signed_out:v1-rc.0';

/** The SMTP password an admin event records a change of: it must never come back. */
const SMTP_PASSWORD = `smtp-password-${randomUUID()}`;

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

interface EventPage {
  items: Array<Record<string, unknown> & { id: string; type: string; category: string }>;
  nextCursor: string;
}

/** A promise and the function that settles it. */
function gate(): { promise: Promise<void>; open: () => void } {
  let open: () => void = () => undefined;
  const promise = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { promise, open };
}

describe('the cursor-based event API (#539, real containers)', () => {
  let booted: BootedAuthServer | undefined;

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

  /** An operator-realm viewer of `realmId` whose token holds only `qauth:admin:read`. */
  async function viewerOf(realmId: string): Promise<string> {
    const operator = await operatorRealm();
    const userId = (
      await app().repositories.users.create({ realmId: operator.id }, testPrimaryCredential())
    ).id;
    await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: 'viewer' },
      targetRealmId: realmId,
      createdBy: null,
    });
    return signBoundAccessToken(app(), operator, {
      sub: userId,
      clientId: 'admin-console',
      aud: ADMIN,
      scope: 'qauth:admin:read',
    });
  }

  function signedIn(realm: string, userId = randomUUID()) {
    return {
      type: SIGNED_IN,
      realm,
      actor: { type: 'user', id: userId },
      subject: { type: 'user', id: userId },
      data: { method: 'password' },
    } as const;
  }

  function signedOut(realm: string, userId = randomUUID()) {
    return {
      type: SIGNED_OUT,
      realm,
      actor: { type: 'user', id: userId },
      subject: { type: 'user', id: userId },
      data: {},
    } as const;
  }

  /** `count` user events in `realmId`, written `perTransaction` at a time. */
  async function writeUserEvents(realmId: string, count: number, perTransaction = 50) {
    for (let written = 0; written < count; written += perTransaction) {
      const batch = Math.min(perTransaction, count - written);
      await app().db.transaction(async (tx) => {
        for (let i = 0; i < batch; i += 1) {
          await app().repositories.events.emit(tx, signedIn(realmId));
        }
      });
    }
  }

  /** The realm's event ids in stream order, read as the owner. */
  async function idsInStreamOrder(realmId: string): Promise<string[]> {
    const { rows } = await app().dbPool.query<{ id: string }>(
      'SELECT id FROM events WHERE realm_id = $1 ORDER BY xid, seq',
      [realmId]
    );
    return rows.map((row) => row.id);
  }

  const eventsPath = (realmId: string) => `/admin/v1-rc.0/realms/${realmId}/events`;

  /** One read of `realmId`'s events, with `token` under the `DPoP` scheme (#520). */
  async function readEvents(
    realmId: string,
    token: string,
    query: Record<string, string | number | readonly string[]> = {}
  ): Promise<LightMyRequestResponse> {
    const path = eventsPath(realmId);
    const search = new URLSearchParams();
    for (const [name, value] of Object.entries(query)) {
      for (const one of Array.isArray(value) ? value : [value]) search.append(name, String(one));
    }
    const text = search.toString();
    return admin().inject({
      method: 'GET',
      url: text === '' ? path : `${path}?${text}`,
      headers: await adminCallHeaders(token, 'GET', path),
    });
  }

  async function page(
    realmId: string,
    token: string,
    query: Record<string, string | number | readonly string[]> = {}
  ): Promise<EventPage> {
    const response = await readEvents(realmId, token, query);
    expect(response.statusCode, response.body).toBe(200);
    return response.json<EventPage>();
  }

  /** Read on from `cursor` until a page comes back short; the ids and the calls it took. */
  async function drain(
    realmId: string,
    token: string,
    cursor: string,
    limit: number
  ): Promise<{ ids: string[]; calls: number; nextCursor: string }> {
    const ids: string[] = [];
    let at = cursor;
    for (let calls = 1; ; calls += 1) {
      const next = await page(realmId, token, { cursor: at, limit });
      ids.push(...next.items.map((item) => item.id));
      expect(typeof next.nextCursor).toBe('string');
      at = next.nextCursor;
      if (next.items.length < limit) return { ids, calls, nextCursor: at };
    }
  }

  // Acceptance criteria of #539: 250 events, limit 100, three calls, in
  // order, each once; every item validates against the envelope's JSON Schema.
  it('pages 250 events with limit=100 in three calls, in order, each once, each a valid envelope', async () => {
    const realm = await tenant('alpha');
    const other = await tenant('beta');
    await writeUserEvents(realm.id, 250);
    await writeUserEvents(other.id, 3);
    const token = await viewerOf(realm.id);

    const first = await readEvents(realm.id, token, { limit: 100 });
    expect(first.statusCode, first.body).toBe(200);
    expect(first.headers['cache-control']).toBe('no-store');
    const items: EventPage['items'] = [...first.json<EventPage>().items];
    let cursor = first.json<EventPage>().nextCursor;
    let calls = 1;
    for (; items.length < 250; calls += 1) {
      const next = await page(realm.id, token, { cursor, limit: 100 });
      items.push(...next.items);
      cursor = next.nextCursor;
      if (next.items.length === 0) break;
    }
    expect(calls).toBe(3);
    expect(items.map((item) => item.id)).toEqual(await idsInStreamOrder(realm.id));
    expect(new Set(items.map((item) => item.id)).size).toBe(250);

    const validate = strictValidator().compile(envelopeJsonSchema());
    for (const item of items) {
      expect(validate(item), describeErrors(validate)).toBe(true);
      expect(item).toMatchObject({ realm: realm.id, type: SIGNED_IN, category: 'user' });
    }

    // Past the end the cursor still answers, and waits for the next event.
    const empty = await page(realm.id, token, { cursor, limit: 100 });
    expect(empty).toEqual({ items: [], nextCursor: expect.any(String) });
    await writeUserEvents(realm.id, 1);
    const later = await page(realm.id, token, { cursor: empty.nextCursor });
    expect(later.items.map((item) => item.id)).toEqual(
      (await idsInStreamOrder(realm.id)).slice(250)
    );
  });

  // Acceptance criterion of #539: the EVT-02 test, through HTTP.
  it('never answers, before the cursor it hands back, an event a transaction still open commits later', async () => {
    const realm = await tenant('gamma');
    const token = await viewerOf(realm.id);
    const before = await app().repositories.events.emitInOwnTransaction(signedIn(realm.id));
    const wrote = gate();
    const release = gate();
    let held = '';
    const open = app().db.transaction(async (tx) => {
      held = await app().repositories.events.emit(tx, signedIn(realm.id));
      wrote.open();
      await release.promise;
    });
    await wrote.promise;
    try {
      const after = await app().repositories.events.emitInOwnTransaction(signedIn(realm.id));
      // `after` committed, but after the open transaction began: neither shows.
      const first = await drain(realm.id, token, 'earliest', 10);
      expect(first.ids).toEqual([before]);
      release.open();
      await open;
      // Both come after the cursor handed out while it was open.
      expect((await drain(realm.id, token, first.nextCursor, 10)).ids).toEqual([held, after]);
    } finally {
      release.open();
      await open;
    }
  });

  // Acceptance criterion of #539: an admin event shows its secret masked.
  it('answers an admin event with the secret it changed masked', async () => {
    const realm = await tenant('delta');
    const operator = await operatorRealm();
    await app().db.transaction((tx) =>
      app().repositories.events.emitAdminEvent(tx, {
        realm: realm.id,
        actor: { type: 'user', id: randomUUID() },
        operation: 'realms.policies.security',
        target: { type: 'realm', id: realm.id },
        before: { mail: { smtp: { host: 'smtp.example.com', password: null } } },
        after: { mail: { smtp: { host: 'smtp.example.com', password: SMTP_PASSWORD } } },
        secretFields: ['mail.smtp.password'],
      })
    );
    expect(operator.id).not.toBe(realm.id);
    const token = await viewerOf(realm.id);

    const response = await readEvents(realm.id, token, { category: 'admin' });
    expect(response.statusCode, response.body).toBe(200);
    expect(response.body).not.toContain(SMTP_PASSWORD);
    const [event] = response.json<EventPage>().items;
    expect(event).toMatchObject({
      category: 'admin',
      type: 'urn:qauth:event:admin.change_applied:v1-rc.0',
    });
    expect(JSON.stringify(event?.['data'])).toContain('***');
    const validate = strictValidator().compile(envelopeJsonSchema());
    expect(validate(event), describeErrors(validate)).toBe(true);
  });

  it('starts at latest after every event, and narrows by filters without moving the cursor', async () => {
    const realm = await tenant('epsilon');
    const token = await viewerOf(realm.id);
    const alice = randomUUID();
    const oldIn = await app().repositories.events.emitInOwnTransaction(signedIn(realm.id, alice));
    const latest = await page(realm.id, token, { cursor: 'latest' });
    expect(latest.items).toEqual([]);

    const out = await app().repositories.events.emitInOwnTransaction(signedOut(realm.id, alice));
    const newIn = await app().repositories.events.emitInOwnTransaction(signedIn(realm.id));
    expect((await drain(realm.id, token, latest.nextCursor, 10)).ids).toEqual([out, newIn]);

    expect((await page(realm.id, token, { type: SIGNED_OUT })).items.map((e) => e.id)).toEqual([
      out,
    ]);
    expect(
      (await page(realm.id, token, { type: [SIGNED_IN, SIGNED_OUT] })).items.map((e) => e.id)
    ).toEqual([oldIn, out, newIn]);
    expect((await page(realm.id, token, { subject: alice })).items.map((e) => e.id)).toEqual([
      oldIn,
      out,
    ]);
    expect((await page(realm.id, token, { category: 'admin' })).items).toEqual([]);
    expect(
      (await page(realm.id, token, { from: new Date(Date.now() + 60_000).toISOString() })).items
    ).toEqual([]);

    // A cursor read with one filter reads on with none.
    const filtered = await page(realm.id, token, { subject: alice, limit: 1 });
    expect(filtered.items.map((e) => e.id)).toEqual([oldIn]);
    expect((await drain(realm.id, token, filtered.nextCursor, 10)).ids).toEqual([out, newIn]);

    const invalid: Record<string, string | number>[] = [
      { limit: 201 },
      { category: 'system' },
      { type: 'user.signed_in' },
    ];
    for (const query of invalid) {
      const refused = await readEvents(realm.id, token, query);
      expect(refused.statusCode, JSON.stringify(query)).toBe(400);
    }
  });

  // Acceptance criteria of #539: an invalid cursor gives 400, an expired one
  // 410, and a token of realm A cannot read realm B.
  it('refuses a cursor that does not parse or belongs to another realm (400), and an expired one (410)', async () => {
    const realm = await tenant('zeta');
    const other = await tenant('eta');
    const token = await viewerOf(realm.id);
    const otherToken = await viewerOf(other.id);
    await writeUserEvents(realm.id, 3, 1);
    await writeUserEvents(other.id, 1, 1);

    for (const cursor of ['not-a-cursor', 'cDE6bm90LWEtcG9zaXRpb24']) {
      const refused = await readEvents(realm.id, token, { cursor });
      expect(refused.statusCode, refused.body).toBe(400);
      expect(refused.json()).toMatchObject({ code: 'invalid_cursor' });
    }
    const othersCursor = (await page(other.id, otherToken, { cursor: 'latest' })).nextCursor;
    const crossed = await readEvents(realm.id, token, { cursor: othersCursor });
    expect(crossed.statusCode, crossed.body).toBe(400);
    expect(crossed.json()).toMatchObject({ code: 'invalid_cursor' });

    // Retention deletes the realm's second event: a cursor before it is expired.
    const opening = await page(realm.id, token, { limit: 1 });
    const [, lost] = await idsInStreamOrder(realm.id);
    await app().dbPool.query(
      `INSERT INTO event_retention_marks (realm_id, category, xid, seq)
         SELECT realm_id, category, xid, seq FROM events WHERE id = $1`,
      [lost]
    );
    const expired = await readEvents(realm.id, token, { cursor: opening.nextCursor });
    expect(expired.statusCode, expired.body).toBe(410);
    expect(expired.json()).toMatchObject({ code: 'cursor_expired', status: 410 });
    // A read of admin events lost nothing, and earliest starts after the mark.
    expect(
      (await page(realm.id, token, { cursor: opening.nextCursor, category: 'admin' })).items
    ).toEqual([]);
    expect((await drain(realm.id, token, 'earliest', 10)).ids).toEqual(
      (await idsInStreamOrder(realm.id)).slice(2)
    );
  });

  it('answers 404 to a token for another realm, and reads it with an operator-realm grant on it', async () => {
    const realm = await tenant('theta');
    const other = await tenant('iota');
    await writeUserEvents(other.id, 2, 1);
    const token = await viewerOf(realm.id);

    const refused = await readEvents(other.id, token);
    expect(refused.statusCode, refused.body).toBe(404);
    expect(refused.body).not.toContain(SIGNED_IN);

    const granted = await viewerOf(other.id);
    expect((await page(other.id, granted)).items.map((e) => e.id)).toEqual(
      await idsInStreamOrder(other.id)
    );
  });

  it('leaves one audit row per call, recording a read and no change', async () => {
    const realm = await tenant('kappa');
    const token = await viewerOf(realm.id);
    const audit = async () =>
      (
        await app().dbPool.query<{
          operation_id: string;
          operation_class: string;
          outcome: string;
        }>(
          `SELECT operation_id, operation_class, outcome FROM admin_audit_log
            WHERE realm_id = $1 AND operation_id = 'events.list' ORDER BY seq`,
          [realm.id]
        )
      ).rows;
    await page(realm.id, token);
    await page(realm.id, token, { cursor: 'latest' });
    expect(await audit()).toEqual([
      { operation_id: 'events.list', operation_class: 'read', outcome: 'succeeded' },
      { operation_id: 'events.list', operation_class: 'read', outcome: 'succeeded' },
    ]);
  });
});
