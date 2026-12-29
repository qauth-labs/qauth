import { createHash } from 'node:crypto';

import { UPSTREAM_CLIENT_SECRET_CONTEXT_PREFIX } from '@qauth-labs/server-keys';
import { z } from 'zod';

import {
  UPSTREAM_ASSERTION_ALGORITHMS,
  upstreamClientSecretSchema,
  upstreamEndpointsSchema,
  type UpstreamOidcConfig,
  type UpstreamOidcConfigInput,
  upstreamOidcConfigSchema,
  type UpstreamOidcSettings,
  upstreamOidcSettingsSchema,
} from './config';

/**
 * A provider's config as it is stored (#601): the client secret encrypted
 * with the realm's data-at-rest key, through the signer role (ADR-019
 * Decision 9), and never returned.
 *
 * - {@link sealUpstreamOidcConfig} parses an admin's config and replaces
 *   `clientSecret` with `clientSecretSealed`, the signer's ciphertext. Its
 *   `context` names the realm, the provider and where the secret is sent
 *   (its issuer, and its token endpoint when set by hand), so a ciphertext
 *   copied to another provider's row, or another realm's, does not decrypt,
 *   and neither does one whose config was pointed at another host.
 * - {@link openUpstreamOidcConfig} decrypts it again, for the context the
 *   host builds a method's context from (`createAuthMethodContext`).
 * - {@link describeUpstreamOidcConfig} is the view an API or an event may
 *   carry: the secret is neither there nor its ciphertext, only whether one
 *   is set.
 * - {@link storeUpstreamOidcSettings} and {@link sealUpstreamClientSecret}
 *   are the two halves of a write by the admin API (#714), whose settings and
 *   secret arrive apart: the settings keep the secret stored for the same
 *   destination, and drop one stored for another.
 *
 * A stored config that authenticates with a client secret may hold none yet:
 * a provider a realm file created, whose secret no file carries. It does not
 * open ({@link UpstreamClientSecretMissingError}) until the secret is set.
 *
 * The stored form lives in the realm's provider rows
 * (`realm_upstream_providers`), which the admin API writes.
 */

/**
 * The start of every client secret's ciphertext context:
 * `upstream-oidc:client-secret:<realm id>:<provider type>:<destination>`.
 * The signer's policy defines it (`@qauth-labs/server-keys`): the `api` role
 * may decrypt a context under it, and `web` and `delivery` may not, so the
 * host opens a stored config as `api`, or as `local` in a single deployment.
 */
export { UPSTREAM_CLIENT_SECRET_CONTEXT_PREFIX };

/** A destination digest: SHA-256, lower-case hex. */
const DESTINATION_DIGEST = /^[0-9a-f]{64}$/;

/**
 * Where a provider's client secret is sent, as a SHA-256 hex digest: the
 * issuer, and the token endpoint when the config sets the endpoints by
 * hand, as a JSON pair (`null` for a discovered token endpoint), so no two
 * pairs share an encoding. A discovered token endpoint is not part of it:
 * discovery reads the configured issuer's own document, whose `issuer` must
 * match. An admin who cannot read the write-only secret therefore cannot
 * send it to another host by changing either value: the stored secret no
 * longer opens, and must be entered again.
 */
export function upstreamClientSecretDestination(config: {
  readonly issuer: string;
  readonly endpoints?: { readonly token: string };
}): string {
  return createHash('sha256')
    .update(
      JSON.stringify([config.issuer, config.endpoints?.token ?? null]),
      'utf8'
    )
    .digest('hex');
}

/**
 * The ciphertext context of one provider's client secret in one realm, for
 * one destination ({@link upstreamClientSecretDestination}).
 */
export function upstreamClientSecretContext(
  realmId: string,
  providerId: string,
  destination: string
): string {
  if (typeof realmId !== 'string' || realmId === '' || realmId.includes(':')) {
    throw new TypeError('realmId must be a non-empty id without ":"');
  }
  if (
    typeof providerId !== 'string' ||
    providerId === '' ||
    providerId.includes(':')
  ) {
    throw new TypeError(
      'providerId must be a non-empty provider type without ":"'
    );
  }
  if (
    typeof destination !== 'string' ||
    !DESTINATION_DIGEST.test(destination)
  ) {
    throw new TypeError('destination must be a SHA-256 hex digest');
  }
  return `${UPSTREAM_CLIENT_SECRET_CONTEXT_PREFIX}${realmId}:${providerId}:${destination}`;
}

/**
 * The two operations of the signer role the codec uses (`Signer.encrypt`
 * and `Signer.decrypt` of `@qauth-labs/server-keys`), each naming its caller
 * role, as the signer's do.
 */
export interface UpstreamSecretCipher {
  encrypt(
    caller: string,
    request: {
      readonly realmId: string;
      readonly plaintext: Uint8Array;
      readonly context?: string;
    }
  ): Promise<string>;
  decrypt(
    caller: string,
    request: {
      readonly realmId: string;
      readonly ciphertext: string;
      readonly context?: string;
    }
  ): Promise<Uint8Array>;
}

/** Which realm and provider a stored config belongs to, and who asks. */
export interface UpstreamSecretOwner {
  readonly realmId: string;
  /** The provider's `type`, `oidc_<alias>`. */
  readonly providerId: string;
  /** The signer caller role the call is made for, such as `api`. */
  readonly caller: string;
}

/** A ciphertext as `Signer.encrypt` returns it: `v1.<kid>.<iv>.<ciphertext>`. */
const sealedSecret = z
  .string()
  .max(16 * 1024)
  .regex(/^v1\.[A-Za-z0-9_.-]+$/);

/**
 * The destination a secret was sealed for ({@link upstreamClientSecretDestination}).
 * Kept so a changed issuer or token endpoint is told apart from a broken
 * ciphertext; the context binds it either way.
 */
const sealedDestination = z.string().regex(DESTINATION_DIGEST);

/** The members of a stored client secret: both set, or neither while none is. */
const storedSecretMembers = {
  clientSecretSealed: sealedSecret.optional(),
  clientSecretDestination: sealedDestination.optional(),
};

/** Whether a stored client secret has both of its members, or neither. */
function secretWhole(authentication: {
  readonly clientSecretSealed?: string | undefined;
  readonly clientSecretDestination?: string | undefined;
}): boolean {
  return (
    (authentication.clientSecretSealed === undefined) ===
    (authentication.clientSecretDestination === undefined)
  );
}

const SECRET_NOT_WHOLE = {
  message: 'a stored client secret names its destination',
};

/** The schema of a stored config: the parsed config with the secret sealed. */
export const storedUpstreamOidcConfigSchema = z.strictObject({
  issuer: z.string(),
  clientId: z.string(),
  clientAuthentication: z.discriminatedUnion('method', [
    z
      .strictObject({
        method: z.literal('client_secret_basic'),
        ...storedSecretMembers,
      })
      .refine(secretWhole, SECRET_NOT_WHOLE),
    z
      .strictObject({
        method: z.literal('client_secret_post'),
        ...storedSecretMembers,
      })
      .refine(secretWhole, SECRET_NOT_WHOLE),
    z.strictObject({
      method: z.literal('private_key_jwt'),
      signingAlgorithm: z.enum(UPSTREAM_ASSERTION_ALGORITHMS),
    }),
  ]),
  scopes: z.array(z.string()),
  endpoints: upstreamEndpointsSchema.optional(),
  responseMode: z.enum(['query', 'form_post']),
  idTokenSigningAlgorithms: z.array(z.string()),
  fetchUserinfo: z.boolean(),
});

/** A provider's config as stored. */
export type StoredUpstreamOidcConfig = z.output<
  typeof storedUpstreamOidcConfigSchema
>;

/** A provider's config as an API may show it: no secret, no ciphertext. */
export type UpstreamOidcConfigView = Omit<
  StoredUpstreamOidcConfig,
  'clientAuthentication'
> & {
  readonly clientAuthentication:
    | {
        readonly method: 'client_secret_basic' | 'client_secret_post';
        readonly clientSecretSet: boolean;
      }
    | { readonly method: 'private_key_jwt'; readonly signingAlgorithm: string };
};

/**
 * A stored client secret opened under a config that sends it elsewhere: the
 * issuer, or the token endpoint set by hand, is not the one the secret was
 * sealed for. It does not decrypt; the secret must be entered again with the
 * new config.
 */
export class UpstreamClientSecretDestinationChangedError extends Error {
  constructor() {
    super(
      'the client secret was stored for another issuer or token endpoint: enter it again'
    );
    this.name = 'UpstreamClientSecretDestinationChangedError';
    Object.setPrototypeOf(
      this,
      UpstreamClientSecretDestinationChangedError.prototype
    );
  }
}

/**
 * A stored config that authenticates with a client secret and holds none
 * (#714): the provider cannot be used until an admin sets it.
 */
export class UpstreamClientSecretMissingError extends Error {
  constructor() {
    super('the provider has no client secret yet: set it');
    this.name = 'UpstreamClientSecretMissingError';
    Object.setPrototypeOf(this, UpstreamClientSecretMissingError.prototype);
  }
}

/**
 * Whether a stored config authenticates with a client secret it does not
 * hold yet: nobody can sign in through such a provider. Reads the two members
 * alone, so a caller may ask it of any row.
 */
export function upstreamClientSecretMissing(stored: unknown): boolean {
  const authentication = (
    stored as { readonly clientAuthentication?: unknown } | null | undefined
  )?.clientAuthentication;
  if (typeof authentication !== 'object' || authentication === null)
    return false;
  const { method, clientSecretSealed } = authentication as Record<
    string,
    unknown
  >;
  return (
    (method === 'client_secret_basic' || method === 'client_secret_post') &&
    clientSecretSealed === undefined
  );
}

/** A config that does not parse; `issues` names members, never their values. */
export class UpstreamOidcConfigError extends Error {
  readonly issues: readonly string[];

  constructor(issues: readonly string[]) {
    super('the upstream OIDC provider config does not parse');
    this.name = 'UpstreamOidcConfigError';
    this.issues = Object.freeze([...issues]);
    Object.setPrototypeOf(this, UpstreamOidcConfigError.prototype);
  }
}

function parsed<T>(schema: z.ZodType<T>, value: unknown): T {
  const result = schema.safeParse(value);
  if (!result.success) {
    throw new UpstreamOidcConfigError(
      result.error.issues.map(
        (issue) => `${issue.path.join('.') || '(root)'}: ${issue.code}`
      )
    );
  }
  return result.data;
}

/**
 * Parse an admin's config, an {@link UpstreamOidcConfigInput} once it parses,
 * and encrypt its client secret, for storage.
 *
 * @throws UpstreamOidcConfigError when the config does not parse
 * @throws whatever `cipher.encrypt` throws (no data-at-rest key, a caller
 *   role that may not encrypt)
 */
export async function sealUpstreamOidcConfig(
  cipher: UpstreamSecretCipher,
  owner: UpstreamSecretOwner,
  config: unknown
): Promise<StoredUpstreamOidcConfig> {
  const parsedConfig = parsed(upstreamOidcConfigSchema, config);
  const authentication = parsedConfig.clientAuthentication;
  if (authentication.method === 'private_key_jwt') {
    return parsed(storedUpstreamOidcConfigSchema, parsedConfig);
  }
  return sealUpstreamClientSecret(
    cipher,
    owner,
    {
      ...parsedConfig,
      clientAuthentication: { method: authentication.method },
    },
    authentication.clientSecret
  );
}

/**
 * Encrypt `clientSecret` for the provider a stored config describes, in place
 * of the one it holds: the write of a secret that arrived apart from the
 * settings (#714).
 *
 * @throws UpstreamOidcConfigError when the stored config does not parse or
 *   authenticates with no client secret, or the secret is empty or too long
 * @throws whatever `cipher.encrypt` throws
 */
export async function sealUpstreamClientSecret(
  cipher: UpstreamSecretCipher,
  owner: UpstreamSecretOwner,
  stored: unknown,
  clientSecret: string
): Promise<StoredUpstreamOidcConfig> {
  const storedConfig = parsed(storedUpstreamOidcConfigSchema, stored);
  const { method } = storedConfig.clientAuthentication;
  if (method === 'private_key_jwt') {
    throw new UpstreamOidcConfigError([
      'clientAuthentication.clientSecret: unrecognized_keys',
    ]);
  }
  const secret = upstreamClientSecretSchema.safeParse(clientSecret);
  if (!secret.success) {
    throw new UpstreamOidcConfigError(
      secret.error.issues.map(
        (issue) => `clientAuthentication.clientSecret: ${issue.code}`
      )
    );
  }
  const destination = upstreamClientSecretDestination(storedConfig);
  return parsed(storedUpstreamOidcConfigSchema, {
    ...storedConfig,
    clientAuthentication: {
      method,
      clientSecretSealed: await cipher.encrypt(owner.caller, {
        realmId: owner.realmId,
        plaintext: Buffer.from(secret.data, 'utf8'),
        context: upstreamClientSecretContext(
          owner.realmId,
          owner.providerId,
          destination
        ),
      }),
      clientSecretDestination: destination,
    },
  });
}

/**
 * The stored form of `settings` (#714), with the client secret `previous`
 * holds when `settings` still sends it to where it was sealed for: the same
 * issuer, and the same token endpoint set by hand. A secret stored for
 * another destination is dropped rather than kept where it cannot open, and
 * so is one no method needs any longer.
 *
 * @throws UpstreamOidcConfigError when the settings do not parse, or
 *   `previous` does not
 */
export function storeUpstreamOidcSettings(
  settings: unknown,
  previous?: unknown
): StoredUpstreamOidcConfig {
  const { clientAuthentication, ...rest } = parsed(
    upstreamOidcSettingsSchema,
    settings
  );
  const kept =
    previous === undefined || clientAuthentication.method === 'private_key_jwt'
      ? undefined
      : keptSecretOf(parsed(storedUpstreamOidcConfigSchema, previous), rest);
  return parsed(storedUpstreamOidcConfigSchema, {
    ...rest,
    clientAuthentication: { ...clientAuthentication, ...kept },
  });
}

/** The stored secret of `previous`, while `next` sends it to the same destination. */
function keptSecretOf(
  previous: StoredUpstreamOidcConfig,
  next: {
    readonly issuer: string;
    readonly endpoints?: { readonly token: string };
  }
): { clientSecretSealed: string; clientSecretDestination: string } | undefined {
  const authentication = previous.clientAuthentication;
  if (
    authentication.method === 'private_key_jwt' ||
    authentication.clientSecretSealed === undefined ||
    authentication.clientSecretDestination !==
      upstreamClientSecretDestination(next)
  ) {
    return undefined;
  }
  return {
    clientSecretSealed: authentication.clientSecretSealed,
    clientSecretDestination: authentication.clientSecretDestination,
  };
}

/**
 * The settings of a stored config (#714): all of it but the client secret.
 *
 * @throws UpstreamOidcConfigError when the stored config does not parse
 */
export function upstreamOidcSettingsOf(stored: unknown): UpstreamOidcSettings {
  const storedConfig = parsed(storedUpstreamOidcConfigSchema, stored);
  const { method } = storedConfig.clientAuthentication;
  return parsed(upstreamOidcSettingsSchema, {
    ...storedConfig,
    clientAuthentication:
      method === 'private_key_jwt'
        ? storedConfig.clientAuthentication
        : { method },
  });
}

/**
 * Decrypt a stored config's client secret: the config a method's context is
 * built from.
 *
 * @throws UpstreamOidcConfigError when the stored config, or the config it
 *   opens to, does not parse
 * @throws UpstreamClientSecretMissingError when the config authenticates with
 *   a client secret and holds none
 * @throws UpstreamClientSecretDestinationChangedError when the config's
 *   issuer, or its token endpoint set by hand, is not the one the secret was
 *   sealed for; nothing is decrypted
 * @throws whatever `cipher.decrypt` throws (a ciphertext of another realm,
 *   provider or destination, a changed one, a caller role that may not
 *   decrypt)
 */
export async function openUpstreamOidcConfig(
  cipher: UpstreamSecretCipher,
  owner: UpstreamSecretOwner,
  stored: unknown
): Promise<UpstreamOidcConfig> {
  const storedConfig = parsed(storedUpstreamOidcConfigSchema, stored);
  const authentication = storedConfig.clientAuthentication;
  let clientAuthentication: UpstreamOidcConfigInput['clientAuthentication'];
  if (authentication.method === 'private_key_jwt') {
    clientAuthentication =
      authentication as UpstreamOidcConfigInput['clientAuthentication'];
  } else {
    if (authentication.clientSecretSealed === undefined) {
      throw new UpstreamClientSecretMissingError();
    }
    // The context is built from the config as it is now: a recorded
    // destination edited to match a changed config still does not decrypt.
    const destination = upstreamClientSecretDestination(storedConfig);
    if (authentication.clientSecretDestination !== destination) {
      throw new UpstreamClientSecretDestinationChangedError();
    }
    const plaintext = await cipher.decrypt(owner.caller, {
      realmId: owner.realmId,
      ciphertext: authentication.clientSecretSealed,
      context: upstreamClientSecretContext(
        owner.realmId,
        owner.providerId,
        destination
      ),
    });
    clientAuthentication = {
      method: authentication.method,
      clientSecret: new TextDecoder('utf-8', { fatal: true }).decode(plaintext),
    };
  }
  return parsed(upstreamOidcConfigSchema, {
    ...storedConfig,
    clientAuthentication,
  });
}

/**
 * The view of a stored config an API, an event or a diff may carry: the
 * secret's ciphertext is left out, and only `clientSecretSet` says whether
 * one is set.
 *
 * @throws UpstreamOidcConfigError when the stored config does not parse
 */
export function describeUpstreamOidcConfig(
  stored: unknown
): UpstreamOidcConfigView {
  const storedConfig = parsed(storedUpstreamOidcConfigSchema, stored);
  const authentication = storedConfig.clientAuthentication;
  return {
    ...storedConfig,
    clientAuthentication:
      authentication.method === 'private_key_jwt'
        ? {
            method: 'private_key_jwt',
            signingAlgorithm: authentication.signingAlgorithm,
          }
        : {
            method: authentication.method,
            clientSecretSet: authentication.clientSecretSealed !== undefined,
          },
  };
}
