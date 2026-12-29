import { base32Decode, base32Encode } from '@qauth-labs/shared-validation';
import { z } from 'zod';

import type { KeycloakCredential } from './export-model';

/**
 * A Keycloak `otp` credential as the TOTP secret `db:import-users` reads
 * (#1343). Keycloak keeps it in two JSON texts: `credentialData`, with the
 * parameters of the codes, and `secretData`, with the key
 * (`OTPCredentialData`, `OTPSecretData`).
 *
 * QAuth's parameters are fixed (ADR-020 §3), so an app with others cannot go
 * on: its codes would never match.
 *
 * Nothing here says why a text could not be read: a parser's message may quote
 * the key.
 */

const credentialDataModel = z.looseObject({
  subType: z.literal('totp'),
  digits: z.literal(6),
  period: z.literal(30),
  algorithm: z.literal('HmacSHA1'),
  secretEncoding: z.string().nullish(),
});
const secretDataModel = z.looseObject({ value: z.string() });

/** The bytes of a key QAuth takes: what it makes itself, and what Keycloak makes. */
const KEY_BYTES = 20;

const jsonOf = (text: string | null | undefined): unknown => {
  try {
    return JSON.parse(text ?? '');
  } catch {
    return undefined;
  }
};

/** The key of `value`: its own text, unless `encoding` says it is base32. */
function keyOf(
  value: string,
  encoding: string | null | undefined
): Uint8Array | undefined {
  if (encoding === null || encoding === undefined)
    return new TextEncoder().encode(value);
  if (encoding.toUpperCase() !== 'BASE32') return undefined;
  return base32Decode(value.toUpperCase().replace(/=+$/, ''));
}

/** The secret of `credential` in base32, or `undefined` when QAuth cannot use it as it is. */
export function totpSecretOf(
  credential: KeycloakCredential
): string | undefined {
  const data = credentialDataModel.safeParse(jsonOf(credential.credentialData));
  const secret = secretDataModel.safeParse(jsonOf(credential.secretData));
  if (!data.success || !secret.success) return undefined;
  const key = keyOf(secret.data.value, data.data.secretEncoding);
  return key?.length === KEY_BYTES ? base32Encode(key) : undefined;
}
