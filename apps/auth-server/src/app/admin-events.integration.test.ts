import { randomUUID } from 'node:crypto';

import { envelopeJsonSchema, EVENT_TYPES } from '@qauth-labs/shared-events';
import {
  describeErrors,
  strictValidator,
} from '@qauth-labs/shared-interaction-contract/src/testing/schema-validator';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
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
 * and what the admin console's event viewers read of it (#706, ADR-020 §3):
 * every filter, the event types with their readable titles and the realm's
 * retention with its oldest events, against a real Postgres and Redis:
 * `GET /admin/v1-rc.0/realms/{realmId}/events`
 * answers a realm's events in stream order, each once, as envelopes the
 * published JSON Schema validates, an admin event with its secret masked; a
 * transaction still open holds back what commits after it; a cursor that
 * does not parse or belongs to another realm is 400 `invalid_cursor`, one
 * older than what retention deleted 410 `cursor_expired`; a cursor shows none
 * of the server's counters, and one in the plain form of an earlier release is
 * still read (#1868); a token for realm A cannot read realm B; and each call
 * leaves one audit row.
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
const USER_DISABLED = 'urn:qauth:event:user.disabled:v1-rc.0';

/** An event as the API answers it, with the members the event viewers' filters read (#706). */
type Envelope = Record<string, unknown> & {
  id: string;
  type: string;
  category: string;
  time: string;
  actor?: { id?: string };
  subject?: { id: string };
  client?: { id: string };
  request?: { ip?: string };
  data?: { target?: { id: string } };
};

/** A promise that settles after `ms` milliseconds: events written apart get times apart. */
const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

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
  items: Array<
    Record<string, unknown> & { id: string; type: string; category: string }
  >;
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
      await app().repositories.users.create(
        { realmId: operator.id },
        testPrimaryCredential()
      )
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
  async function writeUserEvents(
    realmId: string,
    count: number,
    perTransaction = 50
  ) {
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

  const eventsPath = (realmId: string) =>
    `/admin/v1-rc.0/realms/${realmId}/events`;

  /** One read of `realmId`'s events, with `token` under the `DPoP` scheme (#520). */
  async function readEvents(
    realmId: string,
    token: string,
    query: Record<string, string | number | readonly string[]> = {}
  ): Promise<LightMyRequestResponse> {
    const path = eventsPath(realmId);
    const search = new URLSearchParams();
    for (const [name, value] of Object.entries(query)) {
      for (const one of Array.isArray(value) ? value : [value])
        search.append(name, String(one));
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
    expect(items.map((item) => item.id)).toEqual(
      await idsInStreamOrder(realm.id)
    );
    expect(new Set(items.map((item) => item.id)).size).toBe(250);

    const validate = strictValidator().compile(envelopeJsonSchema());
    for (const item of items) {
      expect(validate(item), describeErrors(validate)).toBe(true);
      expect(item).toMatchObject({
        realm: realm.id,
        type: SIGNED_IN,
        category: 'user',
      });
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
    const before = await app().repositories.events.emitInOwnTransaction(
      signedIn(realm.id)
    );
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
      const after = await app().repositories.events.emitInOwnTransaction(
        signedIn(realm.id)
      );
      // `after` committed, but after the open transaction began: neither shows.
      const first = await drain(realm.id, token, 'earliest', 10);
      expect(first.ids).toEqual([before]);
      release.open();
      await open;
      // Both come after the cursor handed out while it was open.
      expect((await drain(realm.id, token, first.nextCursor, 10)).ids).toEqual([
        held,
        after,
      ]);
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
        before: {
          mail: { smtp: { host: 'smtp.example.com', password: null } },
        },
        after: {
          mail: { smtp: { host: 'smtp.example.com', password: SMTP_PASSWORD } },
        },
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
    const oldIn = await app().repositories.events.emitInOwnTransaction(
      signedIn(realm.id, alice)
    );
    const latest = await page(realm.id, token, { cursor: 'latest' });
    expect(latest.items).toEqual([]);

    const out = await app().repositories.events.emitInOwnTransaction(
      signedOut(realm.id, alice)
    );
    const newIn = await app().repositories.events.emitInOwnTransaction(
      signedIn(realm.id)
    );
    expect((await drain(realm.id, token, latest.nextCursor, 10)).ids).toEqual([
      out,
      newIn,
    ]);

    expect(
      (await page(realm.id, token, { type: SIGNED_OUT })).items.map((e) => e.id)
    ).toEqual([out]);
    expect(
      (
        await page(realm.id, token, { type: [SIGNED_IN, SIGNED_OUT] })
      ).items.map((e) => e.id)
    ).toEqual([oldIn, out, newIn]);
    expect(
      (await page(realm.id, token, { subject: alice })).items.map((e) => e.id)
    ).toEqual([oldIn, out]);
    expect((await page(realm.id, token, { category: 'admin' })).items).toEqual(
      []
    );
    expect(
      (
        await page(realm.id, token, {
          from: new Date(Date.now() + 60_000).toISOString(),
        })
      ).items
    ).toEqual([]);

    // A cursor read with one filter reads on with none.
    const filtered = await page(realm.id, token, { subject: alice, limit: 1 });
    expect(filtered.items.map((e) => e.id)).toEqual([oldIn]);
    expect((await drain(realm.id, token, filtered.nextCursor, 10)).ids).toEqual(
      [out, newIn]
    );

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

  /** The number of each event's transaction and its own, which grow with the whole server. */
  async function countersOf(realmId: string) {
    const { rows } = await app().dbPool.query<{ xid: string; seq: string }>(
      // By the numbers: a bare `xid` in ORDER BY would be the text it is answered as.
      'SELECT xid::text, seq::text FROM events WHERE realm_id = $1 ORDER BY events.xid, events.seq',
      [realmId]
    );
    return rows;
  }

  /** The event store's own text of a position, which releases before #1868 answered as the cursor. */
  const plainCursor = (realmId: string, at: { xid: string; seq: string }) =>
    Buffer.from(`p1:${realmId}:${at.xid}:${at.seq}`, 'utf8').toString(
      'base64url'
    );

  /** A cursor's text, and each part of it as the bytes it spells: all a reader can decode. */
  const decoded = (cursor: string) =>
    [
      cursor,
      Buffer.from(cursor, 'base64url').toString('latin1'),
      ...cursor
        .split('.')
        .map((part) => Buffer.from(part, 'base64url').toString('latin1')),
    ].join('\n');

  // Acceptance criteria of #1868: a cursor shows no counter of the server, and
  // paging with it answers each event once, in the stream's order.
  it('answers cursors that show no counter of the server, and pages with them in order, each event once', async () => {
    const realm = await tenant('omicron');
    const token = await viewerOf(realm.id);
    // Counters of a server long in use: no such number turns up in a ciphertext by chance.
    await app().dbPool.query(
      `SELECT setval(pg_get_serial_sequence('events', 'seq'), 7300000000001)`
    );
    await writeUserEvents(realm.id, 5, 2);
    const counters = await countersOf(realm.id);
    expect(counters).toHaveLength(5);

    const ids: string[] = [];
    const cursors: string[] = [];
    for (let cursor = 'earliest'; ids.length < 5;) {
      const next = await page(realm.id, token, { cursor, limit: 1 });
      expect(next.items).toHaveLength(1);
      ids.push(...next.items.map((item) => item.id));
      cursor = next.nextCursor;
      cursors.push(cursor);
    }
    expect(ids).toEqual(await idsInStreamOrder(realm.id));

    // The cursors of an empty page and of `latest` hold a transaction number
    // of the server's, and no event's.
    for (const cursor of ['latest', cursors.at(-1) as string])
      cursors.push((await page(realm.id, token, { cursor })).nextCursor);
    for (const cursor of cursors) {
      const shown = decoded(cursor);
      for (const { xid, seq } of counters) {
        expect(shown).not.toContain(seq);
        // A young database's transaction number is short: looked for as the store writes it.
        expect(shown).not.toContain(`:${xid}:`);
      }
      // Nor any other position of the store's: its plain text begins so.
      expect(shown).not.toContain('p1:');
      expect(shown).not.toContain(realm.id);
      // One length for every position, so it does not say how large the numbers are.
      expect(cursor).toHaveLength((cursors[0] as string).length);
    }
    expect(new Set(cursors).size).toBe(cursors.length);
  });

  /**
   * The last place a release before 0.4.2 could answer, at the transaction
   * that migrated this database: where a reader that had every event stood.
   */
  async function lastPlainPlace(): Promise<{ xid: string; seq: string }> {
    const { rows } = await app().dbPool.query<{ xid: string }>(
      'SELECT xid::text FROM event_plain_cursor_limits'
    );
    expect(rows).toHaveLength(1);
    return { xid: (rows[0] as { xid: string }).xid, seq: '0' };
  }

  // Acceptance criterion of #1868: a cursor a reader stored before the upgrade is read.
  it('reads on from a cursor in the plain form of an earlier release, and answers a sealed one', async () => {
    const realm = await tenant('pi');
    const token = await viewerOf(realm.id);
    await writeUserEvents(realm.id, 3, 1);
    const stored = plainCursor(realm.id, await lastPlainPlace());

    const next = await page(realm.id, token, { cursor: stored, limit: 1 });
    const inOrder = await idsInStreamOrder(realm.id);
    expect(next.items.map((item) => item.id)).toEqual(inOrder.slice(0, 1));
    expect(next.nextCursor).toMatch(/^v1(\.[A-Za-z0-9_-]+){3}$/);
    expect((await drain(realm.id, token, next.nextCursor, 10)).ids).toEqual(
      inOrder.slice(1)
    );
  });

  // Nothing authenticates the plain form: past the upgrade, a reader could
  // find the server's counters by trial, from what each made-up cursor answers.
  it('refuses a plain cursor from after the upgrade alike, wherever it lies between the events', async () => {
    const realm = await tenant('rho');
    const token = await viewerOf(realm.id);
    await writeUserEvents(realm.id, 3, 1);
    const limit = BigInt((await lastPlainPlace()).xid);
    const written = await countersOf(realm.id);
    const refusals = new Set<string>();
    for (const at of [
      { xid: String(limit + 1n), seq: '0' },
      ...written,
      { xid: String(2n ** 64n - 1n), seq: '0' },
    ]) {
      const refused = await readEvents(realm.id, token, {
        cursor: plainCursor(realm.id, at),
      });
      expect(refused.statusCode, `${at.xid}: ${refused.body}`).toBe(400);
      const { trace_id: _, ...body } = refused.json<Record<string, unknown>>();
      expect(body).toMatchObject({ code: 'invalid_cursor' });
      refusals.add(JSON.stringify(body));
    }
    expect(refusals.size).toBe(1);
  });

  // Acceptance criteria of #539 and #1868: an invalid cursor gives 400, a
  // changed one too, an expired one 410, and a token of realm A cannot read
  // realm B.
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
    const othersCursor = (
      await page(other.id, otherToken, { cursor: 'latest' })
    ).nextCursor;
    const plainPlace = await lastPlainPlace();
    const mine = (await page(realm.id, token, { limit: 1 })).nextCursor;
    // The cursor itself reads on: what is refused is the change.
    await page(realm.id, token, { cursor: mine });
    const flipped = mine.at(-1) === 'A' ? 'B' : 'A';
    for (const cursor of [
      othersCursor,
      plainCursor(other.id, plainPlace),
      `${mine.slice(0, -1)}${flipped}`,
      `${mine}A`,
      mine.slice(0, -1),
    ]) {
      const crossed = await readEvents(realm.id, token, { cursor });
      expect(crossed.statusCode, crossed.body).toBe(400);
      expect(crossed.json()).toMatchObject({ code: 'invalid_cursor' });
    }

    // Retention deletes the realm's second event: a cursor before it is
    // expired, sealed or in the plain form of an earlier release.
    const opening = await page(realm.id, token, { limit: 1 });
    const [, lost] = await idsInStreamOrder(realm.id);
    await app().dbPool.query(
      `INSERT INTO event_retention_marks (realm_id, category, xid, seq)
         SELECT realm_id, category, xid, seq FROM events WHERE id = $1`,
      [lost]
    );
    for (const cursor of [
      opening.nextCursor,
      plainCursor(realm.id, plainPlace),
    ]) {
      const expired = await readEvents(realm.id, token, { cursor });
      expect(expired.statusCode, expired.body).toBe(410);
      expect(expired.json()).toMatchObject({
        code: 'cursor_expired',
        status: 410,
      });
    }
    // A read of admin events lost nothing, and earliest starts after the mark.
    expect(
      (
        await page(realm.id, token, {
          cursor: opening.nextCursor,
          category: 'admin',
        })
      ).items
    ).toEqual([]);
    expect((await drain(realm.id, token, 'earliest', 10)).ids).toEqual(
      (await idsInStreamOrder(realm.id)).slice(2)
    );
  });

  // Acceptance criteria of #539 and #706: an admin of one realm never reads
  // another realm's events, filtered or not, nor how long it keeps them.
  it('answers 404 to a token for another realm, and reads it with an operator-realm grant on it', async () => {
    const realm = await tenant('theta');
    const other = await tenant('iota');
    await writeUserEvents(other.id, 2, 1);
    const token = await viewerOf(realm.id);

    const refused = await readEvents(other.id, token);
    expect(refused.statusCode, refused.body).toBe(404);
    expect(refused.body).not.toContain(SIGNED_IN);
    // Nor with the event viewers' filters, nor its retention (#706).
    const [written] = await idsInStreamOrder(other.id);
    const filters: Record<string, string>[] = [
      { category: 'user' },
      { client: 'notes-app' },
      { actor: 'someone' },
      { ip: '203.0.113.7' },
      { target: other.id },
      { to: '2100-01-01T00:00:00Z' },
      { category: 'admin', target: other.id, to: '2100-01-01T00:00:00Z' },
    ];
    for (const query of filters) {
      const filtered = await readEvents(other.id, token, query);
      expect(filtered.statusCode, JSON.stringify(query)).toBe(404);
      expect(filtered.body).not.toContain(written as string);
    }
    // Nor the event types under its path: the list is the registry's, but the path is the realm's.
    const typesPath = `/admin/v1-rc.0/realms/${other.id}/event-types`;
    const types = await admin().inject({
      method: 'GET',
      url: typesPath,
      headers: await adminCallHeaders(token, 'GET', typesPath),
    });
    expect(types.statusCode, types.body).toBe(404);
    expect(types.body).not.toContain('urn:qauth:event:');
    const retentionPath = `/admin/v1-rc.0/realms/${other.id}/event-retention`;
    const retention = await admin().inject({
      method: 'GET',
      url: retentionPath,
      headers: await adminCallHeaders(token, 'GET', retentionPath),
    });
    expect(retention.statusCode, retention.body).toBe(404);
    expect(retention.body).not.toContain('oldestEventTime');

    const granted = await viewerOf(other.id);
    expect((await page(other.id, granted)).items.map((e) => e.id)).toEqual(
      await idsInStreamOrder(other.id)
    );
  });

  /** Read on with `query` from earliest, `limit` events a call, until a page comes back short. */
  async function drainWith(
    realmId: string,
    token: string,
    query: Record<string, string | readonly string[]>,
    limit: number
  ): Promise<string[]> {
    const ids: string[] = [];
    let cursor = 'earliest';
    for (;;) {
      const next = await page(realmId, token, { ...query, cursor, limit });
      ids.push(...next.items.map((item) => item.id));
      cursor = next.nextCursor;
      if (next.items.length < limit) return ids;
    }
  }

  // Acceptance criterion of #706: each filter returns only the events it
  // matches, and paging by cursor, one event a call, skips none of them.
  it('returns only the events each filter matches, and pages through them one by one without a gap', async () => {
    const realm = await tenant('lambda');
    const token = await viewerOf(realm.id);
    const alice = randomUUID();
    const bob = randomUUID();
    const firstAdmin = randomUUID();
    const secondAdmin = randomUUID();
    const emit = app().repositories.events;
    await emit.emitInOwnTransaction({
      ...signedIn(realm.id, alice),
      client: { id: 'notes-app' },
      request: { ip: '203.0.113.7' },
    });
    await pause(5);
    await emit.emitInOwnTransaction({
      ...signedIn(realm.id, bob),
      client: { id: 'calendar' },
      request: { ip: '2001:db8::1' },
    });
    await pause(5);
    await emit.emitInOwnTransaction(signedOut(realm.id, alice));
    await pause(5);
    await app().db.transaction((tx) =>
      emit.emitAdminEvent(tx, {
        realm: realm.id,
        actor: { type: 'user', id: firstAdmin },
        operation: 'clients.update',
        target: { type: 'client', id: 'notes-app' },
        before: { name: 'Notes' },
        after: { name: 'Notes app' },
      })
    );
    await pause(5);
    await app().db.transaction((tx) =>
      emit.emitAdminEvent(tx, {
        realm: realm.id,
        actor: { type: 'user', id: secondAdmin },
        operation: 'realms.policies.update',
        target: { type: 'realm', id: realm.id },
        before: { brand: { name: 'Lambda' } },
        after: { brand: { name: 'Lambda Inc.' } },
      })
    );
    await pause(5);
    await app().db.transaction((tx) =>
      emit.emit(tx, {
        type: USER_DISABLED,
        realm: realm.id,
        actor: { type: 'user', id: secondAdmin },
        subject: { type: 'user', id: bob },
        data: {},
      })
    );
    // Another realm's events, alike in every member a filter reads, never come back.
    const other = await tenant('mu');
    await emit.emitInOwnTransaction({
      ...signedIn(other.id, alice),
      client: { id: 'notes-app' },
      request: { ip: '203.0.113.7' },
    });

    const all = (await page(realm.id, token, { limit: 100 }))
      .items as Envelope[];
    expect(all.map((event) => event.id)).toEqual(
      await idsInStreamOrder(realm.id)
    );
    expect(all).toHaveLength(6);
    const middle = all[3]?.time as string;
    const targetOf = (event: Envelope) =>
      event.category === 'admin'
        ? [event.data?.target?.id, event.subject?.id]
        : [];
    const cases: ReadonlyArray<{
      readonly query: Record<string, string | readonly string[]>;
      readonly matches: (event: Envelope) => boolean;
    }> = [
      {
        query: { type: SIGNED_IN },
        matches: (event) => event.type === SIGNED_IN,
      },
      {
        query: { type: [SIGNED_OUT, USER_DISABLED] },
        matches: (event) =>
          event.type === SIGNED_OUT || event.type === USER_DISABLED,
      },
      {
        query: { category: 'admin' },
        matches: (event) => event.category === 'admin',
      },
      {
        query: { category: 'user' },
        matches: (event) => event.category === 'user',
      },
      {
        query: { subject: alice },
        matches: (event) => event.subject?.id === alice,
      },
      {
        query: { client: 'notes-app' },
        matches: (event) => event.client?.id === 'notes-app',
      },
      {
        query: { ip: '203.0.113.7' },
        matches: (event) => event.request?.ip === '203.0.113.7',
      },
      // Another spelling of the same IPv6 address, and an IPv4-mapped one of the IPv4 address.
      {
        query: { ip: '2001:DB8:0:0::1' },
        matches: (event) => event.request?.ip === '2001:db8::1',
      },
      {
        query: { ip: '::ffff:203.0.113.7' },
        matches: (event) => event.request?.ip === '203.0.113.7',
      },
      {
        query: { actor: secondAdmin },
        matches: (event) => event.actor?.id === secondAdmin,
      },
      {
        query: { actor: alice },
        matches: (event) => event.actor?.id === alice,
      },
      {
        query: { target: 'notes-app' },
        matches: (event) => targetOf(event).includes('notes-app'),
      },
      {
        query: { target: bob },
        matches: (event) => targetOf(event).includes(bob),
      },
      {
        query: { from: middle },
        matches: (event) => Date.parse(event.time) >= Date.parse(middle),
      },
      {
        query: { to: middle },
        matches: (event) => Date.parse(event.time) < Date.parse(middle),
      },
      {
        query: {
          category: 'admin',
          actor: secondAdmin,
          target: realm.id,
          to: middle,
        },
        matches: () => false,
      },
      {
        query: {
          category: 'user',
          client: 'notes-app',
          ip: '203.0.113.7',
          actor: alice,
        },
        matches: (event) =>
          event.category === 'user' &&
          event.client?.id === 'notes-app' &&
          event.request?.ip === '203.0.113.7' &&
          event.actor?.id === alice,
      },
    ];
    for (const { query, matches } of cases) {
      const label = JSON.stringify(query);
      const expected = all.filter(matches).map((event) => event.id);
      expect(expected.length, label).toBeLessThan(all.length);
      // One call with room for all, then one event a call: the same events, in the same order.
      expect(
        (await page(realm.id, token, { ...query, limit: 100 })).items.map(
          (e) => e.id
        ),
        label
      ).toEqual(expected);
      expect(await drainWith(realm.id, token, query, 1), label).toEqual(
        expected
      );
    }
    expect(cases.filter(({ matches }) => all.some(matches))).toHaveLength(
      cases.length - 1
    );

    const refusedQueries: Record<string, string>[] = [
      { ip: 'not-an-address' },
      { ip: '203.0.113.300' },
      { to: '2026-12-01' },
      { actor: '' },
      { target: 't'.repeat(256) },
    ];
    for (const query of refusedQueries) {
      const refused = await readEvents(realm.id, token, query);
      expect(refused.statusCode, JSON.stringify(query)).toBe(400);
    }
  });

  // #706: what the event viewers show beside the events: each type's readable
  // title, and how long the realm keeps each category and how far back it reaches.
  it('lists every event type with its readable title, and the realm’s retention with its oldest events', async () => {
    const realm = await tenant('nu');
    const token = await viewerOf(realm.id);
    const get = async (path: string) => {
      const response = await admin().inject({
        method: 'GET',
        url: path,
        headers: await adminCallHeaders(
          token,
          'GET',
          path.split('?')[0] as string
        ),
      });
      expect(response.statusCode, response.body).toBe(200);
      expect(response.headers['cache-control']).toBe('no-store');
      return response.json<Record<string, unknown>>();
    };
    const typesPath = `/admin/v1-rc.0/realms/${realm.id}/event-types`;
    const listed: Array<{ type: string; title: string; category: string }> = [];
    let cursor: string | null = null;
    do {
      const query: string =
        cursor === null ? '?limit=50' : `?limit=50&cursor=${cursor}`;
      const next = await get(`${typesPath}${query}`);
      listed.push(...(next['items'] as typeof listed));
      cursor = next['nextCursor'] as string | null;
    } while (cursor !== null);
    expect(listed.map((type) => type.type)).toEqual(
      EVENT_TYPES.map((type) => type.type)
    );
    expect(listed.find((type) => type.type === SIGNED_IN)).toMatchObject({
      title: 'Signed in',
      category: 'user',
    });
    for (const type of listed) expect(type.title, type.type).not.toBe('');
    const adminTypes = (await get(`${typesPath}?category=admin&limit=200`))[
      'items'
    ] as typeof listed;
    expect(adminTypes.map((type) => type.type)).toEqual(
      EVENT_TYPES.filter((type) => type.category === 'admin').map(
        (type) => type.type
      )
    );

    const retentionPath = `/admin/v1-rc.0/realms/${realm.id}/event-retention`;
    // The days the realm was seeded with, as its row holds them.
    const seeded = (
      await app().dbPool.query<{ user: number; admin: number }>(
        'SELECT user_event_retention_days AS "user", admin_event_retention_days AS "admin" FROM realms WHERE id = $1',
        [realm.id]
      )
    ).rows[0];
    expect(await get(retentionPath)).toEqual({
      user: { retentionDays: seeded?.user, oldestEventTime: null },
      admin: { retentionDays: seeded?.admin, oldestEventTime: null },
    });
    await writeUserEvents(realm.id, 2, 1);
    await app().db.transaction((tx) =>
      app().repositories.events.emitAdminEvent(tx, {
        realm: realm.id,
        actor: { type: 'user', id: randomUUID() },
        operation: 'realms.policies.update',
        target: { type: 'realm', id: realm.id },
        before: { retention: { userEventDays: 90 } },
        after: { retention: { userEventDays: 120 } },
      })
    );
    await app().dbPool.query(
      'UPDATE realms SET user_event_retention_days = 120 WHERE id = $1',
      [realm.id]
    );
    const { rows } = await app().dbPool.query<{
      category: string;
      oldest: string;
    }>(
      'SELECT category, min(time)::text AS oldest FROM events WHERE realm_id = $1 GROUP BY category',
      [realm.id]
    );
    const oldest = Object.fromEntries(
      rows.map((row) => [
        row.category,
        new Date(Number(row.oldest)).toISOString(),
      ])
    );
    expect(await get(retentionPath)).toEqual({
      user: { retentionDays: 120, oldestEventTime: oldest['user'] },
      admin: { retentionDays: seeded?.admin, oldestEventTime: oldest['admin'] },
    });
  });

  // Acceptance criterion of #706: no operation updates or deletes an event.
  // The event routes take GET alone, so every other method is no route at
  // all, and the realm's events and their admin chain stay as they were.
  it('offers no way to change or delete an event: every other method on the event routes changes nothing', async () => {
    const realm = await tenant('xi');
    const token = await viewerOf(realm.id);
    await writeUserEvents(realm.id, 2, 1);
    await app().db.transaction((tx) =>
      app().repositories.events.emitAdminEvent(tx, {
        realm: realm.id,
        actor: { type: 'user', id: randomUUID() },
        operation: 'realms.policies.update',
        target: { type: 'realm', id: realm.id },
        before: { brand: { name: 'Xi' } },
        after: { brand: { name: 'Xi Ltd' } },
      })
    );
    const stored = async () =>
      (
        await app().dbPool.query(
          'SELECT id, type, time, data, hash FROM events WHERE realm_id = $1 ORDER BY xid, seq',
          [realm.id]
        )
      ).rows;
    const before = await stored();
    const [first] = (await page(realm.id, token)).items;
    const base = `/admin/v1-rc.0/realms/${realm.id}`;
    for (const path of [
      `${base}/events`,
      `${base}/events/${first?.id}`,
      `${base}/event-types`,
      `${base}/event-retention`,
    ]) {
      for (const method of ['POST', 'PUT', 'PATCH', 'DELETE'] as const) {
        const response = await admin().inject({
          method,
          url: path,
          headers: {
            ...(await adminCallHeaders(token, method, path)),
            'content-type': 'application/json',
          },
          payload: { data: {} },
        });
        expect(response.statusCode, `${method} ${path}`).toBe(404);
      }
    }
    expect(await stored()).toEqual(before);
    expect(await app().repositories.events.verifyChain(realm.id)).toMatchObject(
      { ok: true }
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
      {
        operation_id: 'events.list',
        operation_class: 'read',
        outcome: 'succeeded',
      },
      {
        operation_id: 'events.list',
        operation_class: 'read',
        outcome: 'succeeded',
      },
    ]);
  });
});
