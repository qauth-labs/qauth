/**
 * TEST SUPPORT: a realm's keys (#1510) as the fake operator realm
 * (`fake-operator-realm.ts`, through `fake-administration.ts`) answers them,
 * for the console's keys pages: `keys.list`, `keys.get` with the key's ETag,
 * `keys.rotate` and `keys.retire`. The operator realm holds a hybrid set that
 * signs tokens, a retired key and one retired in an emergency, an event key
 * whose next key waits, a cookie key and one webhook's key; every other realm
 * holds one token key, which a check rotates and retires on Acme. The dates
 * are fixed, so a screen reads the same on every run.
 *
 * The rules are the admin API's, kept to what a screen shows: a change needs
 * the key's version (428, 412) before it asks an approval; a rotation takes an
 * active key a schedule rotates and answers the next key that waits rather
 * than make a second one; a retirement takes a token key and the rest of its
 * set, puts a new key in the place of an active one, and signs out the
 * sessions the keys served. No answer holds a private key: the fake has none.
 * Erasable TypeScript only. Never shipped.
 */

import type { AdministrationRoute } from './fake-administration.ts';

type FakeKeyStatus = 'next' | 'active' | 'retired' | 'compromised';

/** A key, as `keys.list` answers it. */
interface FakeKey {
  readonly kid: string;
  readonly purpose: FakePurpose;
  readonly algorithm: string;
  status: FakeKeyStatus;
  readonly setId: string | null;
  readonly owner: string | null;
  readonly createdAt: string;
  readonly publishAt: string | null;
  activateAt: string | null;
  retireAt: string | null;
  unpublishAt: string | null;
  compromisedAt: string | null;
}

export interface FakeKeysOptions {
  readonly operatorRealmId: string;
  readonly tenantRealmId: string;
  /** What a retirement would end in the realm: its live sessions used since `since`. */
  readonly sessionsSince: (realmId: string, since: string) => number;
  /** Start the sign-out of a retirement (`fake-realm-sessions.ts`): its record, as it began. */
  readonly signOut: (
    realmId: string,
    kid: string,
    since: string
  ) => Record<string, unknown>;
}

export interface FakeKeys {
  /** The key request `method` `rest` is, on `realmId`, or `undefined`. */
  route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers
  ): AdministrationRoute | undefined;
}

/** The operator realm's keys: the hybrid set's two, the event key and its next, and the others. */
export const TOKEN_KEY_ID = 'es384-2026-10-k7Qm2ZrT9vYc';
export const TOKEN_KEY_PARTNER_ID = 'mldsa87-2026-10-k7Qm2ZrT9vYc';
export const RETIRED_KEY_ID = 'eddsa-2026-03-pL4xW8sNb1Ga';
export const COMPROMISED_KEY_ID = 'es384-2026-06-rE1tY3uIo7Pa';
export const EVENT_KEY_ID = 'es384-2026-09-hD3fV6jKq0Ue';
export const NEXT_EVENT_KEY_ID = 'es384-2026-12-tB5nX7wMz2Ri';
export const COOKIE_KEY_ID = 'hs256-2026-10-aS9dF1gHj3Lo';
export const WEBHOOK_KEY_ID = 'hs256-2026-11-qW2eR4tYu6Pi';
/** The key Acme signs its tokens with. */
export const ACME_TOKEN_KEY_ID = 'es384-2026-11-zC8vB0nMk5Jh';

/** What each purpose is for, as the key library says it, and whether a schedule rotates it. */
const PURPOSES = {
  token_signing: {
    description: 'Signs access tokens, ID tokens and logout tokens.',
    published: true,
    automaticRotation: true,
  },
  event_signing: {
    description: 'Signs Security Event Tokens.',
    published: true,
    automaticRotation: true,
  },
  cookie_hmac: {
    description: "Signs the realm's browser cookies.",
    published: false,
    automaticRotation: true,
  },
  webhook_signing: {
    description: 'Signs the payloads of one webhook subscription.',
    published: false,
    automaticRotation: false,
  },
} as const;

type FakePurpose = keyof typeof PURPOSES;

const PURPOSE_ORDER = Object.keys(PURPOSES) as FakePurpose[];

/** The deployment's rotation windows, in days. */
const WINDOWS = {
  periodDays: 90,
  prepublishDays: 7,
  retiredRetentionDays: 1,
} as const;

const DAY_MS = 86_400_000;

const STATUS_ORDER: Readonly<Record<FakeKeyStatus, number>> = {
  active: 0,
  next: 1,
  retired: 2,
  compromised: 3,
};

const TITLES: Readonly<Record<string, string>> = {
  'keys.rotate': 'Rotate a key of the realm before its rotation is due',
  'keys.retire': 'Retire a key of the realm in an emergency, at once',
};

const json = (
  status: number,
  body: unknown,
  headers: Record<string, string> = {}
): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json',
      'cache-control': 'no-store',
      ...headers,
    },
  });

const problem = (status: number, code: string, title: string): Response =>
  new Response(
    JSON.stringify({
      type: 'about:blank',
      title,
      status,
      code,
      traceId: 'fake-trace-0010',
    }),
    { status, headers: { 'content-type': 'application/problem+json' } }
  );

/** `at` plus `days`, RFC 3339. */
const later = (at: string, days: number): string =>
  new Date(Date.parse(at) + days * DAY_MS).toISOString();

const byStatus = (a: FakeKey, b: FakeKey): number =>
  STATUS_ORDER[a.status] - STATUS_ORDER[b.status] ||
  b.createdAt.localeCompare(a.createdAt);

/** An active key created and published at `createdAt`, unless `fields` say otherwise. */
const key = (
  kid: string,
  purpose: FakePurpose,
  algorithm: string,
  createdAt: string,
  fields: Partial<FakeKey> = {}
): FakeKey => ({
  kid,
  purpose,
  algorithm,
  status: 'active',
  setId: null,
  owner: null,
  createdAt,
  publishAt: PURPOSES[purpose].published ? createdAt : null,
  activateAt: createdAt,
  retireAt: null,
  unpublishAt: null,
  compromisedAt: null,
  ...fields,
});

/** A key as the JWKS shows it: a public half that is no real one. */
function jwkOf(entry: FakeKey): Record<string, string> {
  const common = { kid: entry.kid, alg: entry.algorithm, use: 'sig' };
  const publicPart = `ZmFrZS1wdWJsaWMta2V5LW9mLQ${entry.kid.replaceAll('-', '')}`;
  if (entry.algorithm === 'ES384') {
    return { kty: 'EC', ...common, crv: 'P-384', x: publicPart, y: publicPart };
  }
  if (entry.algorithm === 'EdDSA')
    return { kty: 'OKP', ...common, crv: 'Ed25519', x: publicPart };
  return { kty: 'AKP', ...common, pub: publicPart };
}

/** Every realm's keys, seeded with fixed dates. */
export function createFakeKeys(options: FakeKeysOptions): FakeKeys {
  const { operatorRealmId, tenantRealmId } = options;
  const SET_ID = 'f1000000-0000-4000-8000-000000000001';
  const realms = new Map<string, FakeKey[]>([
    [
      operatorRealmId,
      [
        key(
          TOKEN_KEY_ID,
          'token_signing',
          'ES384',
          '2026-10-20T08:00:00.000Z',
          { setId: SET_ID }
        ),
        key(
          TOKEN_KEY_PARTNER_ID,
          'token_signing',
          'ML-DSA-87',
          '2026-10-20T08:00:00.000Z',
          {
            setId: SET_ID,
          }
        ),
        key(
          RETIRED_KEY_ID,
          'token_signing',
          'EdDSA',
          '2026-03-01T08:00:00.000Z',
          {
            status: 'retired',
            retireAt: '2026-06-10T08:00:00.000Z',
            unpublishAt: '2026-06-11T08:00:00.000Z',
          }
        ),
        key(
          COMPROMISED_KEY_ID,
          'token_signing',
          'ES384',
          '2026-06-10T08:00:00.000Z',
          {
            status: 'compromised',
            retireAt: '2026-10-20T08:00:00.000Z',
            unpublishAt: '2026-10-20T08:00:00.000Z',
            compromisedAt: '2026-10-20T08:00:00.000Z',
          }
        ),
        key(EVENT_KEY_ID, 'event_signing', 'ES384', '2026-09-10T08:00:00.000Z'),
        key(
          NEXT_EVENT_KEY_ID,
          'event_signing',
          'ES384',
          '2026-12-02T08:00:00.000Z',
          {
            status: 'next',
            activateAt: null,
          }
        ),
        key(COOKIE_KEY_ID, 'cookie_hmac', 'HS256', '2026-10-20T08:00:00.000Z'),
        key(
          WEBHOOK_KEY_ID,
          'webhook_signing',
          'HS256',
          '2026-11-05T08:00:00.000Z',
          {
            owner: 'f2000000-0000-4000-8000-000000000001',
          }
        ),
      ],
    ],
    [
      tenantRealmId,
      [
        key(
          ACME_TOKEN_KEY_ID,
          'token_signing',
          'ES384',
          '2026-11-12T08:00:00.000Z'
        ),
      ],
    ],
  ]);
  const versions = new Map<string, number>();
  let made = 0;

  /** The realm's keys; a realm the seed does not name holds one token key. */
  function keysOf(realmId: string): FakeKey[] {
    const found = realms.get(realmId);
    if (found !== undefined) return found;
    const fresh = [
      key(
        `es384-2026-11-${realmId.slice(0, 8)}`,
        'token_signing',
        'ES384',
        '2026-11-20T08:00:00.000Z'
      ),
    ];
    realms.set(realmId, fresh);
    return fresh;
  }

  const etagOf = (realmId: string, kid: string) =>
    `"key-${kid}-${String(versions.get(realmId) ?? 0)}"`;

  const raise = (realmId: string): void => {
    versions.set(realmId, (versions.get(realmId) ?? 0) + 1);
  };

  /** The key and the rest of its hybrid set. */
  const setOf = (keys: readonly FakeKey[], entry: FakeKey): FakeKey[] =>
    entry.setId === null
      ? [entry]
      : keys.filter((other) => other.setId === entry.setId);

  /** The next planned rotation of an active key, or `null`. */
  function planOf(
    keys: readonly FakeKey[],
    entry: FakeKey
  ): Record<string, unknown> | null {
    if (entry.status !== 'active' || !PURPOSES[entry.purpose].automaticRotation)
      return null;
    const next = keys.filter(
      (other) => other.purpose === entry.purpose && other.status === 'next'
    );
    const due = later(entry.activateAt ?? entry.createdAt, WINDOWS.periodDays);
    const published = next[0]?.createdAt ?? later(due, -WINDOWS.prepublishDays);
    return {
      activeKids: setOf(keys, entry).map((other) => other.kid),
      nextKids: next.map((other) => other.kid),
      publishAt: published,
      signsAt: later(published, WINDOWS.prepublishDays),
    };
  }

  function list(realmId: string): Response {
    const keys = keysOf(realmId);
    const purposes = PURPOSE_ORDER.filter((purpose) =>
      keys.some((entry) => entry.purpose === purpose)
    );
    return json(200, {
      purposes: purposes.map((purpose) => {
        const held = keys
          .filter((entry) => entry.purpose === purpose)
          .sort(byStatus);
        const lead = held.find((entry) => entry.status === 'active');
        const plan = lead === undefined ? null : planOf(keys, lead);
        return {
          purpose,
          ...PURPOSES[purpose],
          rotations: plan === null ? [] : [plan],
          // The list shows a key under its purpose, never with it.
          keys: held.map((entry) => ({ ...entry, purpose: undefined })),
        };
      }),
      jwks: {
        keys: keys
          .filter(
            (entry) =>
              PURPOSES[entry.purpose].published &&
              (entry.status === 'active' || entry.status === 'next')
          )
          .map(jwkOf),
      },
      hybridSigning: {
        enabled: true,
        algorithmMode: 'ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f',
        tokenAlgorithms: keys
          .filter(
            (entry) =>
              entry.purpose === 'token_signing' && entry.status === 'active'
          )
          .map((entry) => entry.algorithm)
          .sort(),
      },
      rotationSettings: WINDOWS,
    });
  }

  /** What `keys.retire` would end, or `null` for a key it does not take. */
  function impactOf(
    realmId: string,
    entry: FakeKey
  ): Record<string, unknown> | null {
    const signsTokens = ['token_signing', 'ml_dsa_token_signing'].includes(
      entry.purpose
    );
    if (!signsTokens || entry.status === 'compromised') return null;
    const going = setOf(keysOf(realmId), entry);
    const since = entry.activateAt;
    const sessions = since === null ? 0 : options.sessionsSince(realmId, since);
    return {
      kids: going.map((other) => other.kid),
      replaced: going.some((other) => other.status === 'active'),
      signedSince: since,
      sessions,
      refreshFamilies: sessions,
    };
  }

  function rotate(realmId: string, entry: FakeKey): Response {
    const keys = keysOf(realmId);
    const active = keys.filter(
      (other) => other.purpose === entry.purpose && other.status === 'active'
    );
    let next = keys.filter(
      (other) => other.purpose === entry.purpose && other.status === 'next'
    );
    const created = next.length === 0;
    if (created) {
      made += 1;
      const now = new Date().toISOString();
      next = active.map((other) =>
        key(
          `${other.algorithm.toLowerCase()}-next-${made}`,
          other.purpose,
          other.algorithm,
          now,
          {
            status: 'next',
            activateAt: null,
          }
        )
      );
      keys.push(...next);
      raise(realmId);
    }
    return json(200, {
      purpose: entry.purpose,
      rotations: [
        {
          keys: next.map(({ kid, algorithm }) => ({ kid, algorithm })),
          created,
          signsAt: later(
            next[0]?.createdAt ?? entry.createdAt,
            WINDOWS.prepublishDays
          ),
        },
      ],
    });
  }

  function retire(realmId: string, entry: FakeKey): Response {
    const keys = keysOf(realmId);
    const now = new Date().toISOString();
    const going = setOf(keys, entry);
    const replacements = going
      .filter((other) => other.status === 'active')
      .map((other) => {
        made += 1;
        return key(
          `${other.algorithm.toLowerCase()}-new-${made}`,
          other.purpose,
          other.algorithm,
          now
        );
      });
    const since = entry.activateAt;
    for (const other of going) {
      other.status = 'compromised';
      other.retireAt = now;
      other.unpublishAt = now;
      other.compromisedAt = now;
    }
    keys.push(...replacements);
    raise(realmId);
    return json(200, {
      retired: going.map(({ kid, algorithm }) => ({ kid, algorithm })),
      retiredAt: now,
      replacements: replacements.map(({ kid, algorithm }) => ({
        kid,
        algorithm,
      })),
      signedSince: since,
      sessionRevocation:
        since === null ? null : options.signOut(realmId, entry.kid, since),
    });
  }

  function route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers
  ): AdministrationRoute | undefined {
    const [resource, id, action] = rest;
    if (resource !== 'keys') return undefined;
    const read = (
      operation: string,
      run: () => Response
    ): AdministrationRoute => ({
      operation,
      security: false,
      params: {},
      title: operation,
      run,
    });
    if (id === undefined)
      return method === 'GET'
        ? read('keys.list', () => list(realmId))
        : undefined;
    const kid = decodeURIComponent(id);
    const entry = keysOf(realmId).find((candidate) => candidate.kid === kid);
    const missing = () => problem(404, 'not_found', 'Not Found');
    if (action === undefined && method === 'GET') {
      return read('keys.get', () =>
        entry === undefined
          ? missing()
          : json(
              200,
              {
                ...entry,
                rotation: planOf(keysOf(realmId), entry),
                rotatable: planOf(keysOf(realmId), entry) !== null,
                retirement: impactOf(realmId, entry),
              },
              { etag: etagOf(realmId, kid) }
            )
      );
    }
    if (method !== 'POST' || (action !== 'rotate' && action !== 'retire'))
      return undefined;
    const operation = action === 'rotate' ? 'keys.rotate' : 'keys.retire';
    /** What refuses the change before an approval is asked, and again as it runs. */
    const check = (): Response | undefined => {
      if (entry === undefined) return missing();
      if (
        body !== undefined &&
        body !== null &&
        (typeof body !== 'object' || Object.keys(body).length > 0)
      ) {
        return problem(400, 'invalid_request', 'Bad Request');
      }
      const version = headers.get('if-match');
      if (version === null)
        return problem(428, 'precondition_required', 'Precondition Required');
      if (version !== '*' && version !== etagOf(realmId, kid)) {
        return problem(412, 'precondition_failed', 'Precondition Failed');
      }
      const refused =
        action === 'rotate'
          ? planOf(keysOf(realmId), entry) === null
          : impactOf(realmId, entry) === null;
      return refused ? problem(409, 'conflict', 'Conflict') : undefined;
    };
    return {
      operation,
      security: true,
      params: { kid },
      title: TITLES[operation] ?? operation,
      check,
      run: () => {
        const refused = check();
        if (refused !== undefined || entry === undefined)
          return refused ?? missing();
        return action === 'rotate'
          ? rotate(realmId, entry)
          : retire(realmId, entry);
      },
    };
  }

  return { route };
}

/** The approval page's title of a key operation, or `undefined` for any other. */
export function keysTitleOf(operation: string): string | undefined {
  return Object.hasOwn(TITLES, operation) ? TITLES[operation] : undefined;
}
