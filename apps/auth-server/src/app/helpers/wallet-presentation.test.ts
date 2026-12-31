import type { FastifyInstance } from 'fastify';
import { beforeEach, describe, expect, it, type Mock, vi } from 'vitest';

/**
 * The wallet AUTHENTICATION and LINKING seam (#238), at the app layer.
 *
 * ## What is mocked, and why that is honest
 *
 * The CRYPTOGRAPHY is mocked here and nowhere else: `verifyWalletPresentations`
 * (#234 + #236) and the subject-resolution strategies (#300) are exercised
 * against real signatures, real Disclosures and real branded issuers in
 * `libs/server/federation` — including the attack test where a genuine
 * credential from a trusted issuer asserts someone else's account, and the
 * #238 acceptance test where a linked wallet and the account's password
 * credential resolve to the same `users.id`.
 *
 * `apps/auth-server` is `scope:app` and may not import `scope:server` libraries,
 * so it cannot mint an SD-JWT VC; a fake one would be a fake `ValidatedIssuer`,
 * which is the exact object the nominal type exists to make unconstructible. So
 * this suite tests what only exists HERE: the order of the gates, what is read
 * from where, and what is written to the database.
 */

const { envMock } = vi.hoisted(() => ({
  envMock: {
    WALLET_FEDERATION_ENABLED: true,
    OID4VP_TRUSTED_ISSUERS: {} as Record<string, readonly string[]>,
    OID4VP_ISSUER_JWKS: {} as Record<
      string,
      readonly Record<string, unknown>[]
    >,
    OID4VP_ISSUER_ASSURANCE: {} as Record<string, Record<string, unknown>>,
  },
}));

vi.mock('../../config/env', () => ({ env: envMock }));

vi.mock('@qauth-labs/fastify-plugin-federation', async (importOriginal) => {
  const actual =
    await importOriginal<
      typeof import('@qauth-labs/fastify-plugin-federation')
    >();
  return {
    ...actual,
    verifyWalletPresentations: vi.fn(),
    createSubjectResolutionStrategy: vi.fn(),
    prepareWalletLink: vi.fn(),
  };
});

vi.mock('./wallet-issuer-trust', () => ({
  resolveRealmTrustRegistry: vi
    .fn()
    .mockResolvedValue({ isTrusted: () => true }),
}));

vi.mock('./wallet-verification', () => ({
  resolveWalletVerificationSetup: vi.fn(),
  // The status audit correlation (#378) is real behaviour under test elsewhere;
  // here it must simply be transparent, so the runner invokes its callback and
  // reports no ambient scope.
  hasCredentialStatusAuditContext: vi.fn().mockReturnValue(false),
  runWithCredentialStatusAuditContext: vi.fn(
    (_scope: unknown, fn: () => unknown) => fn()
  ),
}));

import {
  createSubjectResolutionStrategy,
  prepareWalletLink,
  type ValidatedCredential,
  ValidatedIssuer,
  verifyWalletPresentations,
} from '@qauth-labs/fastify-plugin-federation';
import {
  InvalidConfigurationError,
  UniqueConstraintError,
} from '@qauth-labs/shared-errors';

import type { createWalletAccountLookup } from './wallet-account-lookup';
import {
  linkWalletPresentation,
  previewWalletLink,
  resolveWalletPresentation,
} from './wallet-presentation';
import { resolveWalletVerificationSetup } from './wallet-verification';

const CREDENTIAL = {
  queryId: 'qauth_wallet_login',
  format: 'dc+sd-jwt',
  credentialType: 'https://credentials.example.com/pid',
  issuer: {
    identifier: 'https://issuer.example.com',
    keyResolution: 'issuer-metadata',
  },
  claims: { given_name: 'Alice' },
  // Carried even by the minimal stand-in, because the assurance step reads it
  // for real now (#379): `translateKeyStorageAssurance` turns #308's evidence
  // into `AssuranceEvidence.keyStorage`, so a fixture without an `assurance`
  // block would be testing a shape no adapter can produce.
  assurance: {
    keyStorageAssurance: { assurance: 'none' },
    statusChecked: 'not-required',
  },
} as never;

/**
 * The same credential carrying a GENUINE branded issuer.
 *
 * Needed wherever a credential must be good enough to be WRITTEN: the binding
 * and `credential_data` writers re-check `ValidatedIssuer.isValidated` and
 * refuse a hand-built stand-in (ADR-009 §2), which is exactly the property that
 * keeps a credential-asserted `iss` out of an account key. A sign-in that reaches
 * the attribute write needs it too, for `buildWalletAttributeProvenance`. The
 * refusal cases use it as well, so that a refusal can only come from the code
 * under test and not from an unbranded fixture.
 */
const BRANDED_CREDENTIAL: ValidatedCredential = {
  queryId: 'qauth_wallet_login',
  format: 'dc+sd-jwt',
  credentialType: 'https://credentials.example.com/pid',
  issuer: ValidatedIssuer.fromValidatedPresentation({
    identifier: 'https://issuer.example.com',
    keyResolution: 'issuer-metadata',
  }),
  claims: { given_name: 'Alice' },
  validity: {},
  assurance: {
    credentialType: 'https://credentials.example.com/pid',
    issuerKeyResolution: 'issuer-metadata',
    issuerSignatureAlgorithm: 'ES256',
    keyBindingAlgorithm: 'ES256',
    disclosedClaimCount: 1,
    // #297's evidence, widened off the literal `false` by #378. Nothing in this
    // fixture read a status list bit.
    statusChecked: 'not-required',
    keyStorageAssurance: { assurance: 'none' },
  },
};

const BINDING = `wb1:${'a'.repeat(64)}`;

const DCQL = {
  credentials: [
    {
      id: 'qauth_wallet_login',
      format: 'dc+sd-jwt',
      meta: { vct_values: ['https://credentials.example.com/pid'] },
    },
  ],
};

const REQUEST = {
  realmId: 'realm-1',
  stateHash: 'a'.repeat(64),
  nonce: 'n-0S6_WzA2Mj',
  clientId: 'redirect_uri:https://auth.example.com/oid4vp/response',
  dcqlQuery: DCQL,
};

/**
 * The request a LINK answers: {@link REQUEST} on a flow recorded as
 * same-device, the only kind a link is made for (ADR-013 as amended
 * 2026-11-07).
 */
const LINK = { ...REQUEST, sameDevice: true } as const;

interface CredentialRow {
  id: string;
  userId: string;
  realmId: string;
  providerType: string;
  externalSub: string;
  credentialData: Record<string, unknown>;
}

/** In-memory `user_credentials`, honouring the shipped unique index. */
function createCredentialStore(seed: CredentialRow[] = []) {
  const rows = [...seed];
  let nextId = seed.length + 1;

  return {
    rows,
    repository: {
      findAllByRealmAndExternalSub: vi.fn(
        async (realmId: string, externalSub: string) =>
          rows.filter(
            (row) => row.realmId === realmId && row.externalSub === externalSub
          )
      ),
      findByRealmProviderSub: vi.fn(
        async (realmId: string, providerType: string, externalSub: string) =>
          rows.find(
            (row) =>
              row.realmId === realmId &&
              row.providerType === providerType &&
              row.externalSub === externalSub
          )
      ),
      findByUserIdAndType: vi.fn(async (userId: string, providerType: string) =>
        rows.find(
          (row) => row.userId === userId && row.providerType === providerType
        )
      ),
      create: vi.fn(async (data: Omit<CredentialRow, 'id'>) => {
        const clash = rows.find(
          (row) =>
            row.realmId === data.realmId &&
            row.providerType === data.providerType &&
            row.externalSub === data.externalSub
        );
        if (clash)
          throw new UniqueConstraintError(
            'idx_user_credentials_realm_provider_sub_unique'
          );
        const created = { id: `cred-${nextId++}`, ...data };
        rows.push(created);
        return created;
      }),
      updateCredentialData: vi.fn(
        async (id: string, credentialData: Record<string, unknown>) => {
          const row = rows.find((candidate) => candidate.id === id);
          if (!row) throw new Error('not found');
          row.credentialData = credentialData;
          return row;
        }
      ),
    },
  };
}

function makeFastify(store = createCredentialStore()) {
  let nextUserId = 1;

  return {
    store,
    fastify: {
      repositories: {
        userCredentials: store.repository,
        // #237 reads the realm's NAME to find its assurance policy; #235 writes
        // attributes. `users.create` is here so a test can prove sign-in never
        // calls it (ADR-009 §1, amended 2026-10-19). None of this existed when
        // this harness was written for #238 alone.
        realms: {
          findById: vi.fn(async () => ({ id: 'realm-1', name: 'master' })),
        },
        userAttributes: {
          upsertMany: vi.fn(async () => []),
          findByUserIdAndSource: vi.fn(async () => []),
          setVerified: vi.fn(async () => undefined),
        },
        users: {
          create: vi.fn(async () => ({
            id: `enrolled-${nextUserId++}`,
            realmId: 'realm-1',
          })),
        },
      },
      db: {
        transaction: vi.fn(async (run: (tx: unknown) => unknown) =>
          run(undefined)
        ),
      },
      sessionUtils: {
        getSession: vi.fn().mockResolvedValue({
          presentations: [
            {
              queryId: 'qauth_wallet_login',
              format: 'dc+sd-jwt',
              presentation: 'opaque',
            },
          ],
          at: Date.now(),
        }),
        setSession: vi.fn(),
        deleteSession: vi.fn(),
      },
      log: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
    } as unknown as FastifyInstance,
  };
}

/**
 * A strategy stub standing in for `asserted-lookup`, using the REAL adapter.
 *
 * It answers the three outcomes the real strategy gives a holder who disclosed
 * every binding claim: `no-match` when the identifier has no account at all,
 * `matched` when an account carries `binding`, `rejected` otherwise. Until
 * ANT-2026-NCX3VXDP it never answered `no-match`, which is how "refuses
 * identically for a known and an unknown identifier" passed without ever
 * reaching the branch that enrolled.
 */
function assertedLookupStub(binding: string) {
  return {
    id: 'asserted-lookup' as const,
    deriveExternalSub: (
      _credential: unknown,
      context: { assertedIdentifier?: string }
    ) => context.assertedIdentifier ?? null,
    resolve: vi.fn(
      async (
        _credential: unknown,
        context: {
          realmId: string;
          assertedIdentifier?: string;
          lookup: ReturnType<typeof createWalletAccountLookup>;
        }
      ) => {
        const candidates = await context.lookup.byAssertedIdentifier(
          context.realmId,
          context.assertedIdentifier ?? ''
        );
        if (candidates.length === 0) return { kind: 'no-match' as const };
        const entitled = candidates.find(
          (candidate) => candidate.walletBinding === binding
        );
        return entitled === undefined
          ? { kind: 'rejected' as const }
          : { kind: 'matched' as const, userId: entitled.userId };
      }
    ),
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  // Reset explicitly: the assurance policy is the one env member a test here
  // sets to observe an `acr`, and a leaked policy would silently grant a level
  // to every case that follows.
  envMock.OID4VP_ISSUER_ASSURANCE = {};
  (resolveWalletVerificationSetup as unknown as Mock).mockReturnValue({
    profile: {
      id: 'oid4vp-1.0-base',
      credentialFormats: ['dc+sd-jwt'],
      signingAlgs: ['ES256'],
    },
    subjectResolution: {
      strategy: 'asserted-lookup',
      bindingClaims: ['given_name'],
    },
    resolveIssuerKey: async () => undefined,
  });
  (verifyWalletPresentations as unknown as Mock).mockResolvedValue([
    CREDENTIAL,
  ]);
  (createSubjectResolutionStrategy as unknown as Mock).mockReturnValue(
    assertedLookupStub(BINDING)
  );
});

describe('resolveWalletPresentation — the gates run, in order (#234/#236/#300)', () => {
  it('authenticates a presentation whose binding matches the asserted account', async () => {
    const store = createCredentialStore([
      {
        id: 'cred-w',
        userId: 'user-1',
        realmId: 'realm-1',
        providerType: 'wallet',
        externalSub: 'alice@example.com',
        credentialData: {
          wallet_binding: BINDING,
          issuer: 'https://issuer.example.com',
          vct: 'v',
        },
      },
    ]);
    const { fastify } = makeFastify(store);
    (verifyWalletPresentations as unknown as Mock).mockResolvedValue([
      BRANDED_CREDENTIAL,
    ]);

    await expect(
      resolveWalletPresentation(fastify, {
        ...REQUEST,
        assertedIdentifier: 'alice@example.com',
      })
    ).resolves.toEqual({
      status: 'authenticated',
      userId: 'user-1',
      externalSub: 'alice@example.com',
    });
  });

  it('passes the deployment gate objects through to verification, never omitting one', async () => {
    // #378 and #379 are the same defect twice: a gate that shipped complete,
    // exported and tested, with no production call site. Asserting the KEYS
    // rather than their values is the point — this catches a future edit that
    // drops one, which is exactly how both gates went missing.
    const store = createCredentialStore([]);
    const { fastify } = makeFastify(store);

    await resolveWalletPresentation(fastify, {
      ...REQUEST,
      assertedIdentifier: 'alice@example.com',
    });

    const options = (verifyWalletPresentations as unknown as Mock).mock
      .calls[0]?.[1] as Record<string, unknown>;

    expect(Object.keys(options)).toEqual(
      expect.arrayContaining(['credentialStatus', 'keyStorageAssurance'])
    );
  });

  it('records WHICH source established key-storage assurance, server-side (D1a)', async () => {
    // Inherited assurance (`issuer-attested` — an issuance chain the operator
    // recorded) and verified assurance (`key-attested` — an Appendix D
    // attestation QAuth checked against this credential's own key) can both read
    // as eIDAS `hardware`. The assurance policy deliberately cannot see the
    // difference, so the operator log is the only place it survives.
    (verifyWalletPresentations as unknown as Mock).mockResolvedValue([
      {
        ...(CREDENTIAL as unknown as Record<string, unknown>),
        assurance: {
          keyStorageAssurance: {
            assurance: 'issuer-attested',
            keyStorage: 'iso_18045_high',
          },
          statusChecked: 'not-required',
        },
      },
    ]);

    const store = createCredentialStore([
      {
        id: 'cred-w',
        userId: 'user-1',
        realmId: 'realm-1',
        providerType: 'wallet',
        externalSub: 'alice@example.com',
        credentialData: {
          wallet_binding: BINDING,
          issuer: 'https://issuer.example.com',
          vct: 'v',
        },
      },
    ]);
    const { fastify } = makeFastify(store);

    await resolveWalletPresentation(fastify, {
      ...REQUEST,
      assertedIdentifier: 'alice@example.com',
    });

    expect(fastify.log.info).toHaveBeenCalledWith(
      expect.objectContaining({
        keyStorageSource: 'issuer-attested',
        keyStorage: 'hardware',
      }),
      'wallet presentation carried key-storage assurance'
    );
  });

  it('logs nothing about key storage when no source established anything', async () => {
    const store = createCredentialStore([]);
    const { fastify } = makeFastify(store);

    await resolveWalletPresentation(fastify, {
      ...REQUEST,
      assertedIdentifier: 'alice@example.com',
    });

    expect(fastify.log.info).not.toHaveBeenCalledWith(
      expect.anything(),
      'wallet presentation carried key-storage assurance'
    );
  });

  /**
   * BREAK 2 of #379, at the exact line the issue names.
   *
   * `resolveAssurance` used to pass a literal `undefined` for its
   * `AssuranceEvidence`, which made `IssuerAssuranceEntry.requiresKeyStorage`
   * unsatisfiable by construction: an operator could demand hardware key storage
   * and receive `'low'` for every credential, forever. Nothing observed that
   * `undefined` — restoring it type-checks, and every other case in this file
   * passes with it back — so it is asserted here, through the OUTCOME rather
   * than through the call, because the level is what an operator experiences.
   *
   * The translation rule itself is tested once, in `key-storage-evidence.test.ts`,
   * and end to end over real signatures in `key-storage-policy.e2e.test.ts`.
   * What only exists HERE is that this call site fills the evidence at all, and
   * fills BOTH of its members.
   */
  describe('the key-storage evidence reaches the assurance policy (#379)', () => {
    /** A realm whose policy demands hardware key storage from this issuer. */
    function demandHardware(extra: Record<string, unknown> = {}): void {
      envMock.OID4VP_ISSUER_ASSURANCE = {
        master: {
          'https://issuer.example.com': {
            level: 'high',
            requiresKeyStorage: 'hardware',
            ...extra,
          },
        },
      };
    }

    /**
     * What a #308 gate established for the presented credential.
     *
     * Built on {@link BRANDED_CREDENTIAL} rather than the minimal stand-in: a
     * policy re-checks `ValidatedIssuer.isValidated` itself and answers `'low'`
     * for a hand-built issuer no matter what identifier it carries, so an
     * unbranded fixture would make every case below pass for the wrong reason.
     */
    function withEvidence(keyStorageAssurance: Record<string, unknown>): void {
      (verifyWalletPresentations as unknown as Mock).mockResolvedValue([
        {
          ...BRANDED_CREDENTIAL,
          assurance: { ...BRANDED_CREDENTIAL.assurance, keyStorageAssurance },
        },
      ]);
    }

    /** The linked account the asserted-lookup stub resolves to. */
    function authenticate() {
      const { fastify } = makeFastify(
        createCredentialStore([
          {
            id: 'cred-w',
            userId: 'user-1',
            realmId: 'realm-1',
            providerType: 'wallet',
            externalSub: 'alice@example.com',
            credentialData: {
              wallet_binding: BINDING,
              issuer: 'https://issuer.example.com',
              vct: 'v',
            },
          },
        ])
      );

      return resolveWalletPresentation(fastify, {
        ...REQUEST,
        assertedIdentifier: 'alice@example.com',
      });
    }

    it('GRANTS the demanded level when a source established storage at the strict floor', async () => {
      demandHardware();
      withEvidence({
        assurance: 'issuer-attested',
        keyStorage: 'iso_18045_high',
      });

      await expect(authenticate()).resolves.toEqual({
        status: 'authenticated',
        userId: 'user-1',
        externalSub: 'alice@example.com',
        assuranceLevel: 'high',
      });
    });

    it('grants NOTHING for the same entry when no source established anything', async () => {
      // The state every deployment was in before #379, and the one that must not
      // change for a deployment that provisions nothing: a successful login
      // carrying no `acr` at all. Asserted with `toEqual` rather than by probing
      // one key, so an `assuranceLevel: 'low'` leaking onto the wire would fail
      // — `'low'` is represented as ABSENCE all the way down to the NULL in
      // `authorization_codes.assurance_level`.
      demandHardware();
      withEvidence({ assurance: 'none' });

      await expect(authenticate()).resolves.toEqual({
        status: 'authenticated',
        userId: 'user-1',
        externalSub: 'alice@example.com',
      });
    });

    it('carries the SOURCE-FREE grade too, so an entry may state its own floor', async () => {
      // The second member of the evidence, which the first two cases cannot
      // observe: `keyStorage` alone is the reading at the DEFAULT floor, and an
      // entry stating a lower floor re-reads the grade. Dropping
      // `keyStorageAttackPotential` here would silently make every
      // operator-stated floor inert.
      withEvidence({
        assurance: 'issuer-attested',
        keyStorage: 'iso_18045_moderate',
      });

      demandHardware({
        requiresKeyStorageAttackPotential: 'iso_18045_moderate',
      });
      await expect(authenticate()).resolves.toMatchObject({
        assuranceLevel: 'high',
      });

      // The control: the SAME evidence read by an entry that states no floor.
      // A stated floor lowers the bar; it does not remove it.
      demandHardware();
      await expect(authenticate()).resolves.toEqual({
        status: 'authenticated',
        userId: 'user-1',
        externalSub: 'alice@example.com',
      });
    });
  });

  it('refuses when no presentation was parked — the transport signal is not a credential', async () => {
    const { fastify } = makeFastify();
    (fastify.sessionUtils.getSession as unknown as Mock).mockResolvedValue(
      null
    );

    await expect(
      resolveWalletPresentation(fastify, {
        ...REQUEST,
        assertedIdentifier: 'alice@example.com',
      })
    ).resolves.toEqual({ status: 'rejected' });
    expect(verifyWalletPresentations).not.toHaveBeenCalled();
  });

  it('refuses when the deployment serves no wallet flows', async () => {
    (resolveWalletVerificationSetup as unknown as Mock).mockReturnValue(
      undefined
    );
    const { fastify } = makeFastify();

    await expect(
      resolveWalletPresentation(fastify, {
        ...REQUEST,
        assertedIdentifier: 'alice@example.com',
      })
    ).resolves.toEqual({ status: 'rejected' });
  });

  it('refuses — rather than 500s — when the deployment is HALF-configured', async () => {
    // A distinct status here would be a signal an anonymous caller can drive.
    (resolveWalletVerificationSetup as unknown as Mock).mockImplementation(
      () => {
        throw new InvalidConfigurationError(
          'OID4VP_SUBJECT_BINDING_CLAIMS must list at least one credential claim'
        );
      }
    );
    const { fastify } = makeFastify();

    await expect(
      resolveWalletPresentation(fastify, {
        ...REQUEST,
        assertedIdentifier: 'alice@example.com',
      })
    ).resolves.toEqual({ status: 'rejected' });
    expect(fastify.log.error).toHaveBeenCalled();
  });

  it('keeps the half-configured refusal INDISTINGUISHABLE from a forged credential', async () => {
    // REGRESSION-CRITICAL (#379). The boot gate added in `app.ts` replaces the
    // operator's discovery channel and must not change one byte of what an
    // anonymous caller can observe. A deployment that somehow reaches the
    // request path half-configured — configuration edited under a running
    // process, or a per-realm strategy once `realms.subject_resolution` exists —
    // must still be unable to tell a misconfiguration from a rejection.
    const { fastify: forgedServer } = makeFastify();
    (verifyWalletPresentations as unknown as Mock).mockRejectedValueOnce(
      new Error('refused')
    );
    const forged = await resolveWalletPresentation(forgedServer, {
      ...REQUEST,
      assertedIdentifier: 'alice@example.com',
    });

    (resolveWalletVerificationSetup as unknown as Mock).mockImplementation(
      () => {
        throw new InvalidConfigurationError(
          'OID4VP_SUBJECT_BINDING_CLAIMS must list at least one credential claim'
        );
      }
    );
    const { fastify: brokenServer } = makeFastify();
    const misconfigured = await resolveWalletPresentation(brokenServer, {
      ...REQUEST,
      assertedIdentifier: 'alice@example.com',
    });

    // The same object, not merely the same shape: one uniform refusal, and no
    // member an attacker could probe for the difference.
    expect(misconfigured).toEqual(forged);
    expect(misconfigured).toEqual({ status: 'rejected' });
    expect(Object.keys(misconfigured)).toEqual(Object.keys(forged));

    // Loud server-side, silent on the wire — the split the design depends on.
    expect(brokenServer.log.error).toHaveBeenCalled();
  });

  it('refuses when validation or issuer trust refuses', async () => {
    (verifyWalletPresentations as unknown as Mock).mockRejectedValue(
      new Error('refused')
    );
    const { fastify } = makeFastify();

    await expect(
      resolveWalletPresentation(fastify, {
        ...REQUEST,
        assertedIdentifier: 'alice@example.com',
      })
    ).resolves.toEqual({ status: 'rejected' });
    expect(createSubjectResolutionStrategy).not.toHaveBeenCalled();
  });

  it('checks the presentation against the REQUEST’s nonce and client_id, not the wallet’s', async () => {
    const { fastify } = makeFastify();
    await resolveWalletPresentation(fastify, {
      ...REQUEST,
      assertedIdentifier: 'a@example.com',
    });

    expect(verifyWalletPresentations).toHaveBeenCalledWith(
      expect.anything(),
      expect.objectContaining({
        nonce: REQUEST.nonce,
        clientId: REQUEST.clientId,
      })
    );
  });

  it('refuses when the response carries more than one credential', async () => {
    // QAuth requests exactly one Credential Query, so picking one of several
    // would make WHICH credential authenticates depend on wallet-chosen order.
    (verifyWalletPresentations as unknown as Mock).mockResolvedValue([
      CREDENTIAL,
      CREDENTIAL,
    ]);
    const { fastify } = makeFastify();

    await expect(
      resolveWalletPresentation(fastify, {
        ...REQUEST,
        assertedIdentifier: 'alice@example.com',
      })
    ).resolves.toEqual({ status: 'rejected' });
  });

  it.each([['no-match'], ['ambiguous'], ['rejected']] as const)(
    'renders a %s outcome as a refusal that writes NOTHING',
    async (kind) => {
      // ADR-009 §1, as amended on 2026-10-19: a wallet sign-in signs in an
      // account the credential is already bound to, and nothing else. `no-match`
      // (no account for the identifier) used to enrol one, bound to whoever
      // presented — an account oracle and a way to claim someone else's
      // identifier (ANT-2026-NCX3VXDP). `rejected` carries an account that
      // exists without a matching binding; `ambiguous` fails closed. A branded,
      // fully disclosed credential, so nothing but the rule can refuse it.
      (createSubjectResolutionStrategy as unknown as Mock).mockReturnValue({
        id: 'asserted-lookup',
        deriveExternalSub: () => 'alice@example.com',
        resolve: async () => ({ kind }),
      });
      (verifyWalletPresentations as unknown as Mock).mockResolvedValue([
        BRANDED_CREDENTIAL,
      ]);
      const { fastify, store } = makeFastify();

      await expect(
        resolveWalletPresentation(fastify, {
          ...REQUEST,
          assertedIdentifier: 'alice@example.com',
        })
      ).resolves.toEqual({ status: 'rejected' });

      expect(fastify.repositories.users.create).not.toHaveBeenCalled();
      expect(store.repository.create).not.toHaveBeenCalled();
      expect(
        fastify.repositories.userAttributes.upsertMany
      ).not.toHaveBeenCalled();
      expect(fastify.db.transaction).not.toHaveBeenCalled();
    }
  );

  it('refuses identically for a known and an unknown identifier', async () => {
    // The same branded, fully disclosed credential on an identifier whose
    // wallet account is bound to someone else, and on one with no account at
    // all. The stub answers `rejected` for the first and `no-match` for the
    // second, as the real strategy does.
    (verifyWalletPresentations as unknown as Mock).mockResolvedValue([
      BRANDED_CREDENTIAL,
    ]);
    const store = createCredentialStore([
      {
        id: 'cred-w',
        userId: 'user-1',
        realmId: 'realm-1',
        providerType: 'wallet',
        externalSub: 'alice@example.com',
        credentialData: {
          wallet_binding: 'wb1:other',
          issuer: 'https://i',
          vct: 'v',
        },
      },
    ]);
    const { fastify } = makeFastify(store);

    const known = await resolveWalletPresentation(fastify, {
      ...REQUEST,
      assertedIdentifier: 'alice@example.com',
    });
    const unknown = await resolveWalletPresentation(fastify, {
      ...REQUEST,
      assertedIdentifier: 'nobody@example.com',
    });

    expect(unknown).toEqual({ status: 'rejected' });
    expect(known).toEqual(unknown);
    expect(Object.keys(known)).toEqual(Object.keys(unknown));
    // Nothing was created for the unknown identifier.
    expect(store.rows).toHaveLength(1);
    expect(fastify.repositories.users.create).not.toHaveBeenCalled();
    expect(
      fastify.repositories.userAttributes.upsertMany
    ).not.toHaveBeenCalled();
  });

  it('refuses an account that exists with only a password credential (ADR-009 bootstrap 2)', async () => {
    const store = createCredentialStore([
      {
        id: 'cred-p',
        userId: 'user-1',
        realmId: 'realm-1',
        providerType: 'password',
        externalSub: 'alice@example.com',
        credentialData: { password_hash: 'x', email_verified: true },
      },
    ]);
    const { fastify } = makeFastify(store);

    await expect(
      resolveWalletPresentation(fastify, {
        ...REQUEST,
        assertedIdentifier: 'alice@example.com',
      })
    ).resolves.toEqual({ status: 'rejected' });
  });
});

describe('linkWalletPresentation — bound to the session, never to the presentation (#238)', () => {
  const PASSWORD_ROW: CredentialRow = {
    id: 'cred-p',
    userId: 'user-1',
    realmId: 'realm-1',
    providerType: 'password',
    externalSub: 'alice@example.com',
    credentialData: { password_hash: 'x', email_verified: true },
  };

  beforeEach(() => {
    (prepareWalletLink as unknown as Mock).mockImplementation(
      async (
        _credential: unknown,
        _config: unknown,
        context: { accountIdentifier: string }
      ) => ({
        kind: 'linkable',
        userId: 'user-1',
        externalSub: context.accountIdentifier,
        subjectSource: 'asserted-lookup',
        credentialData: {
          wallet_binding: BINDING,
          issuer: 'https://issuer.example.com',
          vct: 'v',
        },
      })
    );
  });

  it('writes a SECOND user_credentials row under the same users.id', async () => {
    // ADR-004's account-linking model, in one assertion.
    const store = createCredentialStore([PASSWORD_ROW]);
    const { fastify } = makeFastify(store);

    const result = await linkWalletPresentation(fastify, {
      ...LINK,
      authenticatedUserId: 'user-1',
    });

    expect(result).toMatchObject({ status: 'linked', rebound: false });
    expect(store.rows).toHaveLength(2);
    expect(store.rows[1]).toMatchObject({
      userId: 'user-1',
      providerType: 'wallet',
      externalSub: 'alice@example.com',
    });
  });

  it('(ADR-013 as amended 2026-11-07) refuses a cross-device flow before reading the presentation, and writes nothing', async () => {
    // Linking is same-device only. The writer refuses a cross-device flow on
    // its own, whatever its caller checked.
    const store = createCredentialStore([PASSWORD_ROW]);
    const { fastify } = makeFastify(store);

    await expect(
      linkWalletPresentation(fastify, {
        ...LINK,
        sameDevice: false,
        authenticatedUserId: 'user-1',
      })
    ).resolves.toEqual({ status: 'rejected' });

    expect(verifyWalletPresentations).not.toHaveBeenCalled();
    expect(prepareWalletLink).not.toHaveBeenCalled();
    expect(store.repository.create).not.toHaveBeenCalled();
    expect(store.rows).toHaveLength(1);
    expect(fastify.log.warn).toHaveBeenCalledWith(
      { userId: 'user-1' },
      'cannot link a wallet credential: the flow is not same-device'
    );
  });

  it('refuses a caller that states no device mode at all, as a cross-device one', async () => {
    // A caller that reached the writer around its types (a missing field
    // reads as `undefined`) is refused exactly as `false` is: only `true` links.
    const { fastify } = makeFastify(createCredentialStore([PASSWORD_ROW]));
    const { sameDevice: _omitted, ...withoutMode } = LINK;

    await expect(
      linkWalletPresentation(fastify, {
        ...withoutMode,
        authenticatedUserId: 'user-1',
      } as unknown as Parameters<typeof linkWalletPresentation>[1])
    ).resolves.toEqual({ status: 'rejected' });
    expect(verifyWalletPresentations).not.toHaveBeenCalled();
  });

  describe('previewWalletLink (ADR-013 as amended 2026-12-26)', () => {
    const input = { ...LINK, authenticatedUserId: 'user-1' };

    it('says what would be added to which account, without the claims about the credential, and writes nothing', async () => {
      (verifyWalletPresentations as unknown as Mock).mockResolvedValue([
        {
          ...(CREDENTIAL as object),
          claims: {
            given_name: 'Alice',
            exp: 1,
            iat: 1,
            vct: 'v',
            status: { status_list: {} },
          },
        },
      ]);
      const store = createCredentialStore([PASSWORD_ROW]);
      const { fastify } = makeFastify(store);

      await expect(previewWalletLink(fastify, input)).resolves.toEqual({
        issuer: 'https://issuer.example.com',
        credentialType: 'https://credentials.example.com/pid',
        claims: [['given_name', 'Alice']],
        accountIdentifier: 'alice@example.com',
      });
      expect(store.rows).toHaveLength(1);
      expect(prepareWalletLink).not.toHaveBeenCalled();

      // The presentation is still parked: the link validates it again.
      await expect(
        linkWalletPresentation(fastify, input)
      ).resolves.toMatchObject({
        status: 'linked',
      });
    });

    it('shows nothing the link would refuse', async () => {
      const { fastify } = makeFastify(createCredentialStore([PASSWORD_ROW]));
      await expect(
        previewWalletLink(fastify, { ...input, sameDevice: false })
      ).resolves.toBeUndefined();
      expect(verifyWalletPresentations).not.toHaveBeenCalled();

      const { fastify: noIdentifier } = makeFastify(createCredentialStore());
      await expect(
        previewWalletLink(noIdentifier, input)
      ).resolves.toBeUndefined();

      (verifyWalletPresentations as unknown as Mock).mockRejectedValue(
        new Error('refused')
      );
      await expect(previewWalletLink(fastify, input)).resolves.toBeUndefined();
    });
  });

  it('takes external_sub from the ACCOUNT’s existing credential row', async () => {
    // ADR-009 §1: the same column `PasswordProvider` fills. Reading it from the
    // account rather than from user input is what makes a later wallet login
    // resolve back to this account rather than miss it.
    const store = createCredentialStore([PASSWORD_ROW]);
    const { fastify } = makeFastify(store);

    await linkWalletPresentation(fastify, {
      ...LINK,
      authenticatedUserId: 'user-1',
    });

    expect(prepareWalletLink).toHaveBeenCalledWith(
      CREDENTIAL,
      expect.objectContaining({ strategy: 'asserted-lookup' }),
      expect.objectContaining({
        authenticatedUserId: 'user-1',
        accountIdentifier: 'alice@example.com',
      })
    );
  });

  it('refuses when the account carries no identifier-bearing credential', async () => {
    const { fastify } = makeFastify(createCredentialStore());

    await expect(
      linkWalletPresentation(fastify, {
        ...LINK,
        authenticatedUserId: 'user-1',
      })
    ).resolves.toEqual({ status: 'rejected' });
    expect(prepareWalletLink).not.toHaveBeenCalled();
  });

  it('refuses when validation or issuer trust refuses, before touching the account', async () => {
    (verifyWalletPresentations as unknown as Mock).mockRejectedValue(
      new Error('refused')
    );
    const store = createCredentialStore([PASSWORD_ROW]);
    const { fastify } = makeFastify(store);

    await expect(
      linkWalletPresentation(fastify, {
        ...LINK,
        authenticatedUserId: 'user-1',
      })
    ).resolves.toEqual({ status: 'rejected' });
    expect(store.rows).toHaveLength(1);
  });

  it('reports a conflict — and writes nothing — when the plan says so', async () => {
    (prepareWalletLink as unknown as Mock).mockResolvedValue({
      kind: 'conflict',
    });
    const store = createCredentialStore([PASSWORD_ROW]);
    const { fastify } = makeFastify(store);

    await expect(
      linkWalletPresentation(fastify, {
        ...LINK,
        authenticatedUserId: 'user-1',
      })
    ).resolves.toEqual({ status: 'conflict' });
    expect(store.rows).toHaveLength(1);
  });

  it('never overwrites a wallet row owned by a DIFFERENT account', async () => {
    const store = createCredentialStore([
      PASSWORD_ROW,
      {
        id: 'cred-other',
        userId: 'user-2',
        realmId: 'realm-1',
        providerType: 'wallet',
        externalSub: 'alice@example.com',
        credentialData: {
          wallet_binding: 'wb1:someone-else',
          issuer: 'https://i',
          vct: 'v',
        },
      },
    ]);
    const { fastify } = makeFastify(store);

    await expect(
      linkWalletPresentation(fastify, {
        ...LINK,
        authenticatedUserId: 'user-1',
      })
    ).resolves.toEqual({ status: 'conflict' });
    expect(store.rows[1]?.credentialData['wallet_binding']).toBe(
      'wb1:someone-else'
    );
  });

  it('re-binds the caller’s OWN wallet row instead of failing on the unique index', async () => {
    // A re-issued credential must not lock a user out of wallet login. Safe
    // here in a way it never is on the login path: the caller has proven they
    // hold the account with a session (ADR-009 §5).
    const store = createCredentialStore([
      PASSWORD_ROW,
      {
        id: 'cred-w',
        userId: 'user-1',
        realmId: 'realm-1',
        providerType: 'wallet',
        externalSub: 'alice@example.com',
        credentialData: {
          wallet_binding: 'wb1:stale',
          issuer: 'https://i',
          vct: 'v',
        },
      },
    ]);
    const { fastify } = makeFastify(store);

    await expect(
      linkWalletPresentation(fastify, {
        ...LINK,
        authenticatedUserId: 'user-1',
      })
    ).resolves.toMatchObject({
      status: 'linked',
      rebound: true,
      credentialId: 'cred-w',
    });
    expect(store.rows).toHaveLength(2);
    expect(store.rows[1]?.credentialData['wallet_binding']).toBe(BINDING);
  });

  it('turns a lost unique-index race into a conflict, not a 500', async () => {
    const store = createCredentialStore([PASSWORD_ROW]);
    store.repository.findByRealmProviderSub.mockResolvedValue(undefined);
    store.repository.create.mockRejectedValue(
      new UniqueConstraintError(
        'idx_user_credentials_realm_provider_sub_unique'
      )
    );
    const { fastify } = makeFastify(store);

    await expect(
      linkWalletPresentation(fastify, {
        ...LINK,
        authenticatedUserId: 'user-1',
      })
    ).resolves.toEqual({ status: 'conflict' });
  });

  it('lets a genuine database fault propagate rather than reporting a conflict', async () => {
    const boom = new Error('connection reset');
    const store = createCredentialStore([PASSWORD_ROW]);
    store.repository.create.mockRejectedValue(boom);
    const { fastify } = makeFastify(store);

    await expect(
      linkWalletPresentation(fastify, {
        ...LINK,
        authenticatedUserId: 'user-1',
      })
    ).rejects.toBe(boom);
  });

  it('runs onLinked in the link transaction, with the linked result, before returning it', async () => {
    const store = createCredentialStore([PASSWORD_ROW]);
    const { fastify } = makeFastify(store);
    const tx = { name: 'link-transaction' };
    (fastify.db.transaction as unknown as Mock).mockImplementationOnce(
      async (run: (tx: unknown) => unknown) => run(tx)
    );
    const onLinked = vi.fn(async () => {
      // The credential row is written by the time the hook runs.
      expect(store.rows).toHaveLength(2);
    });

    const result = await linkWalletPresentation(fastify, {
      ...LINK,
      authenticatedUserId: 'user-1',
      onLinked,
    });

    expect(result).toMatchObject({ status: 'linked', rebound: false });
    expect(onLinked).toHaveBeenCalledExactlyOnceWith(tx, result);
  });

  it('does not run onLinked for a conflict, and a throwing onLinked fails the link', async () => {
    const onLinked = vi.fn(async () => {
      throw new Error('event refused');
    });

    (prepareWalletLink as unknown as Mock).mockResolvedValueOnce({
      kind: 'conflict',
    });
    const conflict = makeFastify(createCredentialStore([PASSWORD_ROW]));
    await expect(
      linkWalletPresentation(conflict.fastify, {
        ...LINK,
        authenticatedUserId: 'user-1',
        onLinked,
      })
    ).resolves.toEqual({ status: 'conflict' });
    expect(onLinked).not.toHaveBeenCalled();

    // Thrown inside the transaction, so the real one rolls the row back.
    const { fastify } = makeFastify(createCredentialStore([PASSWORD_ROW]));
    await expect(
      linkWalletPresentation(fastify, {
        ...LINK,
        authenticatedUserId: 'user-1',
        onLinked,
      })
    ).rejects.toThrow('event refused');
    expect(onLinked).toHaveBeenCalledTimes(1);
  });
});

describe('#238 AC3 — after linking, both credentials name the same users.id', () => {
  it('links, then authenticates the SAME account the password credential belongs to', async () => {
    // The password row is what the engine's password step resolves: keyed on
    // (realm, 'password', normalized email) → user-1. Linking writes a wallet
    // row on the SAME identifier, and the wallet login below resolves through
    // the real account-store adapter to the same `users.id` — which is the value
    // that becomes `sub` in every token minted from either session.
    const store = createCredentialStore([
      {
        id: 'cred-p',
        userId: 'user-1',
        realmId: 'realm-1',
        providerType: 'password',
        externalSub: 'alice@example.com',
        credentialData: { password_hash: 'x', email_verified: true },
      },
    ]);
    const { fastify } = makeFastify(store);
    (verifyWalletPresentations as unknown as Mock).mockResolvedValue([
      BRANDED_CREDENTIAL,
    ]);

    (prepareWalletLink as unknown as Mock).mockImplementation(
      async (
        _credential: unknown,
        _config: unknown,
        context: { accountIdentifier: string }
      ) => ({
        kind: 'linkable',
        userId: 'user-1',
        externalSub: context.accountIdentifier,
        subjectSource: 'asserted-lookup',
        credentialData: {
          wallet_binding: BINDING,
          issuer: 'https://issuer.example.com',
          vct: 'v',
        },
      })
    );

    const linked = await linkWalletPresentation(fastify, {
      ...LINK,
      authenticatedUserId: 'user-1',
    });
    expect(linked.status).toBe('linked');

    const passwordRow = await store.repository.findByRealmProviderSub(
      'realm-1',
      'password',
      'alice@example.com'
    );
    const walletRow = await store.repository.findByRealmProviderSub(
      'realm-1',
      'wallet',
      'alice@example.com'
    );

    // One identifier, one account, two credentials.
    expect(walletRow?.externalSub).toBe(passwordRow?.externalSub);
    expect(walletRow?.userId).toBe(passwordRow?.userId);

    const walletLogin = await resolveWalletPresentation(fastify, {
      ...REQUEST,
      assertedIdentifier: 'alice@example.com',
    });

    expect(walletLogin).toEqual({
      status: 'authenticated',
      userId: passwordRow?.userId,
      externalSub: 'alice@example.com',
    });
  });
});
