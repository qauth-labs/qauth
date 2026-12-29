import {
  ADDRESS_PROVED_PROVENANCE,
  UPSTREAM_PRESET_PROVENANCE,
} from '@qauth-labs/fastify-plugin-federation';
import type { FastifyInstance } from 'fastify';
import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  type Mock,
  vi,
} from 'vitest';

// Whether a wallet row's issuer is still trusted is `wallet-verification.test.ts`'s
// subject; here it is a lever.
vi.mock('./wallet-verification', () => ({
  isWalletAttributeIssuerStillTrusted: vi.fn(),
}));

import {
  resolveEmailClaims,
  resolveEmailClaimsForScopes,
} from './email-claims';
import { isWalletAttributeIssuerStillTrusted } from './wallet-verification';

const PROVENANCE = {
  issuer: 'https://issuer.example.com',
  issuer_key_resolution: 'x5c',
};
/** The account, as the caller read it in the request's realm (#489). */
const USER = { id: 'user-1', realmId: 'realm-1' };

/**
 * The verified switches of the realm's providers by type; one the realm does
 * not have is left out.
 */
function fastifyStub(rows: unknown[], switches: Record<string, boolean> = {}) {
  return {
    repositories: {
      realmUpstreamProviders: {
        findSummary: vi.fn(async (_realmId: string, type: string) =>
          type in switches ? { type, marksVerified: switches[type] } : undefined
        ),
      },
      realmAuthMethodPlugins: {
        findVerifiedSwitch: vi.fn(
          async (_realmId: string, type: string) => switches[type]
        ),
      },
      userAttributes: {
        findVerifiedByUserIdAndKey: vi.fn().mockResolvedValue(rows),
      },
    },
  } as unknown as FastifyInstance;
}

function attrRow(
  source: string,
  attrValue: string,
  expiresAt: number | null = null
) {
  return {
    id: `attr-${source}`,
    userId: 'user-1',
    source,
    attrKey: 'email',
    attrValue,
    verified: true,
    expiresAt,
    provenance: source === 'wallet' ? PROVENANCE : null,
    createdAt: 1,
    updatedAt: 1,
  };
}

describe("resolveEmailClaims: a preset plugin's rank (#671)", () => {
  beforeEach(() => {
    (isWalletAttributeIssuerStillTrusted as unknown as Mock)
      .mockReset()
      .mockResolvedValue(true);
  });

  /** A row of a method the plugin loader built from a preset, as the upstream sign-in writes it. */
  function presetRow(source: string, attrValue: string) {
    return {
      ...attrRow(source, attrValue),
      provenance: { ...UPSTREAM_PRESET_PROVENANCE },
    };
  }

  // The stub has no plugin runtime, as a process of the `api` role, which
  // serves the token and userinfo endpoints and loads no plugin: the rank
  // comes from the row alone.
  it("asserts a preset-built method's verified email over a self-reported one, on a process that loads no plugin", async () => {
    const rows = [
      attrRow('self_reported', 'self@example.com'),
      presetRow('sdk_idp', 'p@example.com'),
    ];
    expect(await resolveEmailClaims(fastifyStub(rows), USER)).toEqual({
      email: 'p@example.com',
      email_verified: true,
    });
  });

  it("leaves a plain plugin's row unknown, below self_reported", async () => {
    const rows = [
      attrRow('self_reported', 'self@example.com'),
      attrRow('corp_sso', 'c@example.com'),
    ];
    expect(await resolveEmailClaims(fastifyStub(rows), USER)).toEqual({
      email: 'self@example.com',
      email_verified: true,
    });
  });

  it('ranks it below a wallet row, and falls back to it when the wallet issuer is no longer trusted', async () => {
    (isWalletAttributeIssuerStillTrusted as unknown as Mock).mockResolvedValue(
      false
    );
    const rows = [
      attrRow('wallet', 'wallet@example.com'),
      attrRow('self_reported', 'self@example.com'),
      presetRow('sdk_idp', 'p@example.com'),
    ];
    expect(await resolveEmailClaims(fastifyStub(rows), USER)).toEqual({
      email: 'p@example.com',
      email_verified: true,
    });
  });
});

describe("resolveEmailClaims: the provider's verified switch (#714)", () => {
  const oidc = attrRow('oidc_google', 'g@example.com');
  const plugin = {
    ...attrRow('sdk_idp', 'p@example.com'),
    provenance: { ...UPSTREAM_PRESET_PROVENANCE },
  };
  const own = attrRow('self_reported', 'self@example.com');

  it.each([
    ['a generic provider', oidc],
    ['a plugin', plugin],
  ])(
    'asserts the email of %s while the switch is on, or the realm has it no more',
    async (_name, row) => {
      const claims = { email: row.attrValue, email_verified: true };
      expect(
        await resolveEmailClaims(
          fastifyStub([row], { [row.source]: true }),
          USER
        )
      ).toEqual(claims);
      expect(await resolveEmailClaims(fastifyStub([row]), USER)).toEqual(
        claims
      );
    }
  );

  it.each([
    ['a generic provider', oidc],
    ['a plugin', plugin],
  ])('asserts no email of %s once the switch is off', async (_name, row) => {
    const stub = fastifyStub([row], { [row.source]: false });
    expect(await resolveEmailClaims(stub, USER)).toEqual({});
  });

  it.each([
    ['a generic provider', oidc],
    ['a plugin', plugin],
  ])(
    'keeps the email of %s that the person proved by a code, whatever the switch says',
    async (_name, row) => {
      const proved = {
        ...row,
        provenance: { ...row.provenance, ...ADDRESS_PROVED_PROVENANCE },
      };
      const stub = fastifyStub([proved], { [row.source]: false });
      expect(await resolveEmailClaims(stub, USER)).toEqual({
        email: row.attrValue,
        email_verified: true,
      });
    }
  );

  it('lets the next source in the order answer, as often as one is skipped', async () => {
    const rows = [own, plugin, oidc];
    expect(
      await resolveEmailClaims(fastifyStub(rows, { oidc_google: false }), USER)
    ).toEqual({
      email: 'p@example.com',
      email_verified: true,
    });
    expect(
      await resolveEmailClaims(
        fastifyStub(rows, { oidc_google: false, sdk_idp: false }),
        USER
      )
    ).toEqual({ email: 'self@example.com', email_verified: true });
  });

  it("reads no provider for a source of QAuth's own", async () => {
    const stub = fastifyStub([own]);
    await resolveEmailClaims(stub, USER);
    expect(
      stub.repositories.realmUpstreamProviders.findSummary
    ).not.toHaveBeenCalled();
    expect(
      stub.repositories.realmAuthMethodPlugins.findVerifiedSwitch
    ).not.toHaveBeenCalled();
  });
});

describe('resolveEmailClaims', () => {
  beforeEach(() => {
    (isWalletAttributeIssuerStillTrusted as unknown as Mock)
      .mockReset()
      .mockResolvedValue(true);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('returns the literal-true pair for the trust-order winner', async () => {
    const fastify = fastifyStub([
      attrRow('self_reported', 'self@example.com'),
      attrRow('wallet', 'wallet@example.com'),
    ]);

    const claims = await resolveEmailClaims(fastify, USER);

    expect(claims).toEqual({
      email: 'wallet@example.com',
      email_verified: true,
    });
    expect(
      fastify.repositories.userAttributes.findVerifiedByUserIdAndKey
    ).toHaveBeenCalledWith('user-1', 'email');
  });

  it('returns an empty object — no keys at all — when no verified row exists', async () => {
    const claims = await resolveEmailClaims(fastifyStub([]), USER);

    // Omitted means the keys are ABSENT, not undefined-valued.
    expect(claims).toEqual({});
    expect('email' in claims).toBe(false);
    expect('email_verified' in claims).toBe(false);
  });

  it('passes the current wall clock to the selector (expired rows drop out)', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(1_700_000_000_000);
    const fastify = fastifyStub([
      attrRow('wallet', 'expired@example.com', 1_700_000_000_000 - 1),
      attrRow('self_reported', 'live@example.com'),
    ]);

    const claims = await resolveEmailClaims(fastify, USER);

    expect(claims).toEqual({ email: 'live@example.com', email_verified: true });
    // Already out on expiry, so nothing is asked about it.
    expect(isWalletAttributeIssuerStillTrusted).not.toHaveBeenCalled();
  });

  describe('a wallet row is asserted only while its issuer is still trusted (ANT-2026-ULJIA4P4)', () => {
    it('asks about the provenance the winning wallet row recorded', async () => {
      const fastify = fastifyStub([attrRow('wallet', 'wallet@example.com')]);

      await resolveEmailClaims(fastify, USER);

      expect(isWalletAttributeIssuerStillTrusted).toHaveBeenCalledWith(
        fastify,
        USER,
        PROVENANCE
      );
    });

    it('falls to the next source when the issuer is no longer trusted', async () => {
      (
        isWalletAttributeIssuerStillTrusted as unknown as Mock
      ).mockResolvedValue(false);
      const fastify = fastifyStub([
        attrRow('self_reported', 'self@example.com'),
        attrRow('wallet', 'withdrawn@example.com'),
      ]);

      const claims = await resolveEmailClaims(fastify, USER);

      expect(claims).toEqual({
        email: 'self@example.com',
        email_verified: true,
      });
    });

    it('omits both claims when that wallet row was the only verified one', async () => {
      (
        isWalletAttributeIssuerStillTrusted as unknown as Mock
      ).mockResolvedValue(false);

      const claims = await resolveEmailClaims(
        fastifyStub([attrRow('wallet', 'withdrawn@example.com')]),
        USER
      );

      expect(claims).toEqual({});
    });

    it('asks nothing when no wallet row wins', async () => {
      await resolveEmailClaims(
        fastifyStub([attrRow('self_reported', 'self@example.com')]),
        USER
      );

      expect(isWalletAttributeIssuerStillTrusted).not.toHaveBeenCalled();
    });
  });
});

describe('resolveEmailClaimsForScopes — release only under the email scope (ANT-2026-2O0T72HY)', () => {
  beforeEach(() => {
    (isWalletAttributeIssuerStillTrusted as unknown as Mock)
      .mockReset()
      .mockResolvedValue(true);
  });

  it('releases nothing, and looks nothing up, without the email scope', async () => {
    const fastify = fastifyStub([attrRow('self_reported', 'self@example.com')]);

    for (const scopes of [
      [],
      ['openid'],
      ['openid', 'profile', 'offline_access'],
      ['emails'],
    ]) {
      expect(await resolveEmailClaimsForScopes(fastify, USER, scopes)).toEqual(
        {}
      );
    }
    expect(
      fastify.repositories.userAttributes.findVerifiedByUserIdAndKey
    ).not.toHaveBeenCalled();
  });

  it('resolves the trust-ordered pair under the email scope, from an array or a set', async () => {
    const fastify = fastifyStub([attrRow('self_reported', 'self@example.com')]);

    expect(
      await resolveEmailClaimsForScopes(fastify, USER, ['openid', 'email'])
    ).toEqual({
      email: 'self@example.com',
      email_verified: true,
    });
    expect(
      await resolveEmailClaimsForScopes(fastify, USER, new Set(['email']))
    ).toEqual({
      email: 'self@example.com',
      email_verified: true,
    });
  });
});
